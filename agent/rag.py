"""
Recuperação semântica sobre o corpus MITRE ATT&CK via FAISS (RAG).

=====================================================================
QUAL O PAPEL DESTE MÓDULO
=====================================================================
A ferramenta `search_knowledge` (tools.py) usa este módulo para achar as
técnicas do MITRE ATT&CK mais relevantes para uma consulta em linguagem
natural (ex.: "brute force SSH").

É um RAG (Retrieval-Augmented Generation) simplificado:
    1. O corpus `mitre_attack.json` é baixado por `scripts/build_rag.py`.
    2. Cada "attack-pattern" é dividido em chunks (pedaços de texto).
    3. Cada chunk vira um embedding (vetor) com `all-MiniLM-L6-v2`.
    4. Os vetores são indexados no FAISS (busca por similaridade L2).
    5. Na busca, a query é convertida em vetor e o FAISS retorna os
       chunks mais próximos.

O índice é cacheado em disco (`data/faiss_index/`), então ele é construído
apenas uma vez; nas execuções seguintes é só carregado.
=====================================================================
"""

import json
import os
from pathlib import Path

import faiss
import numpy as np
from sentence_transformers import SentenceTransformer

# Caminhos fixos relativos a este arquivo.
DATA_DIR = Path(__file__).parent / "data"
MITRE_JSON = DATA_DIR / "mitre_attack.json"
INDEX_PATH = DATA_DIR / "faiss_index" / "index.faiss"
TEXTS_PATH = DATA_DIR / "faiss_index" / "texts.json"

# Parâmetros do RAG (alinhados com o capítulo 4 da monografia).
EMBED_MODEL = "sentence-transformers/all-MiniLM-L6-v2"  # 384 dims, rápido
CHUNK_SIZE = 512     # palavras por chunk
CHUNK_OVERLAP = 64   # palavras sobrepostas entre chunks vizinhos
TOP_K = int(os.environ.get("RAG_TOP_K", "3"))  # chunks retornados por busca


def _chunk(text: str) -> list[str]:
    """Divide um texto longo em pedaços de CHUNK_SIZE palavras, com
    sobreposição de CHUNK_OVERLAP para não cortar contexto no limite."""
    words = text.split()
    chunks, i = [], 0
    while i < len(words):
        chunks.append(" ".join(words[i : i + CHUNK_SIZE]))
        i += CHUNK_SIZE - CHUNK_OVERLAP
    return chunks


class RAGRetriever:
    """Carrega (ou constrói) o índice FAISS e expõe o método search()."""

    def __init__(self):
        # Carrega o modelo de embeddings. Por padrão usa CPU; para o projeto
        # basta (o all-MiniLM-L6-v2 é pequeno e rápido).
        self._model = SentenceTransformer(EMBED_MODEL)
        self._index: faiss.Index | None = None
        self._texts: list[str] = []
        self._load_or_build()

    def _load_or_build(self) -> None:
        """Se o índice já existe em disco, carrega; senão constrói e salva."""
        # 1) Cache existe -> carrega direto (rápido).
        if INDEX_PATH.exists() and TEXTS_PATH.exists():
            self._index = faiss.read_index(str(INDEX_PATH))
            with open(TEXTS_PATH, encoding="utf-8") as f:
                self._texts = json.load(f)
            return

        # 2) Corpus não baixado -> instrui a rodar build_rag.py.
        if not MITRE_JSON.exists():
            raise FileNotFoundError(
                f"Corpus MITRE não encontrado: {MITRE_JSON}\n"
                "Execute: python agent/scripts/build_rag.py"
            )

        # 3) Constrói do zero: extrai chunks, gera embeddings, indexa, salva.
        print("[RAG] Construindo índice FAISS (primeira execução)...")
        chunks = self._extract_chunks()
        embeddings = self._model.encode(
            chunks, show_progress_bar=True, convert_to_numpy=True
        ).astype(np.float32)

        # IndexFlatL2 = índice "plano" que faz busca exaustiva por distância
        # L2 (simples e determinístico; suficiente para o tamanho do corpus).
        index = faiss.IndexFlatL2(embeddings.shape[1])
        index.add(embeddings)

        # Salva índice + textos para reuso.
        INDEX_PATH.parent.mkdir(parents=True, exist_ok=True)
        faiss.write_index(index, str(INDEX_PATH))
        with open(TEXTS_PATH, "w", encoding="utf-8") as f:
            json.dump(chunks, f, ensure_ascii=False)

        self._index = index
        self._texts = chunks
        print(f"[RAG] Índice salvo: {len(chunks)} chunks.")

    def _extract_chunks(self) -> list[str]:
        """Lê o JSON do MITRE e gera chunks a partir das técnicas
        (attack-pattern). Cada chunk é "ATT&CK_ID: Nome\nDescrição"."""
        with open(MITRE_JSON, encoding="utf-8") as f:
            data = json.load(f)

        chunks = []
        for obj in data.get("objects", []):
            # Ignora tudo que não for técnica de ataque.
            if obj.get("type") != "attack-pattern":
                continue
            name = obj.get("name", "")
            desc = obj.get("description", "")
            refs = obj.get("external_references", [])
            # Extrai o ID externo (ex.: T1021.004) das referências.
            attack_id = next(
                (r.get("external_id", "") for r in refs if r.get("source_name") == "mitre-attack"),
                "",
            )
            full = f"{attack_id}: {name}\n{desc}"
            chunks.extend(_chunk(full))

        return chunks

    def search(self, query: str, k: int = TOP_K) -> list[str]:
        """Converte a query em vetor e retorna os k chunks mais próximos."""
        vec = self._model.encode([query], convert_to_numpy=True).astype(np.float32)
        _, indices = self._index.search(vec, k)
        # Filtra índices inválidos (-1) e devolve os textos correspondentes.
        return [self._texts[i] for i in indices[0] if i < len(self._texts)]


# Singleton: evita recarregar o índice a cada chamada da ferramenta.
_retriever: RAGRetriever | None = None


def get_retriever() -> RAGRetriever:
    """Retorna o RAGRetriever global, criando-o na primeira chamada."""
    global _retriever
    if _retriever is None:
        _retriever = RAGRetriever()
    return _retriever
