"""
Baixa o corpus MITRE ATT&CK Enterprise e constrói o índice FAISS.

Uso:
    python agent/scripts/build_rag.py

O script faz o download de enterprise-attack.json (~24 MB) do repositório oficial
MITRE CTI e salva em agent/data/mitre_attack.json. Em seguida constrói e cacheia
o índice FAISS em agent/data/faiss_index/.

Na execução subsequente do agente, o índice é carregado do cache (sem download).
"""

import sys
import urllib.request
from pathlib import Path

DATA_DIR = Path(__file__).parent.parent / "data"
MITRE_JSON = DATA_DIR / "mitre_attack.json"

MITRE_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)


def download_mitre() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    if MITRE_JSON.exists():
        print(f"[download] {MITRE_JSON.name} já existe — pulando download.")
        return

    print(f"[download] Baixando MITRE ATT&CK Enterprise (~24 MB)...")
    print(f"  URL: {MITRE_URL}")

    def _progress(count, block_size, total_size):
        if total_size > 0:
            pct = min(count * block_size / total_size * 100, 100)
            print(f"\r  {pct:.1f}%", end="", flush=True)

    urllib.request.urlretrieve(MITRE_URL, MITRE_JSON, reporthook=_progress)
    print(f"\n[download] Salvo em {MITRE_JSON} ({MITRE_JSON.stat().st_size / 1e6:.1f} MB)")


def build_index() -> None:
    # Importar aqui para que o script falhe cedo se as dependências não
    # estiverem instaladas (e só depois do download do corpus).
    sys.path.insert(0, str(Path(__file__).parent.parent))
    from rag import RAGRetriever  # noqa: PLC0415

    print("[index] Construindo índice FAISS...")
    # RAGRetriever carrega o índice se existir, senão constrói e salva.
    # Depois disso, o agente passa a usar o cache (sem refazer embeddings).
    retriever = RAGRetriever()
    print(f"[index] Índice pronto: {len(retriever._texts)} chunks indexados.")


def main() -> None:
    download_mitre()
    build_index()
    print("\nConcluído. O agente está pronto para usar RAG MITRE ATT&CK.")


if __name__ == "__main__":
    main()
