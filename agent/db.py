"""
Acesso ao banco SQLite com logs do CICIDS2017.

=====================================================================
QUAL O PAPEL DESTE MÓDULO
=====================================================================
O dataset CICIDS2017 (arquivos CSV grandes) é pré-processado por
`scripts/prepare_cicids.py` e transformado num banco SQLite único:
`data/cicids2017.db`.

Este módulo expõe UMA função: `query_logs_db(filter_expr)`, que é chamada
pela ferramenta `query_logs` (tools.py). O agente, portanto, nunca lê CSV
diretamente — só faz consultas simples por substring no SQLite.

Estrutura da tabela `logs` (ver prepare_cicids.py):
    id, timestamp, src_ip, src_port, dst_ip, dst_port, protocol,
    duration, total_fwd_packets, label, description

A busca é feita no campo `description`, que é um texto sintético gerado
durante o preparo. Ex.: "Alert: DDoS detected from 172.16.0.1:443 to
192.168.10.50:80 via TCP, duration 1.234s, 5000 fwd packets".
=====================================================================
"""

import os
import re
import sqlite3
from pathlib import Path

# Caminho fixo do banco (relativo a este arquivo).
DB_PATH = Path(__file__).parent / "data" / "cicids2017.db"

# Palavras lógicas que o modelo costuma usar como operador ("172.16.0.1 OR ...").
# São descartadas na tokenização porque não são termos de busca.
_OPERATOR_WORDS = {"and", "or", "not"}

# Nº de registros devolvidos por consulta (o "k" do retrieval). Configurável via
# env `QUERY_LOGS_LIMIT` para calibrar 20/50/100 (ver scripts/eval_retrieval.py).
DEFAULT_LIMIT = int(os.environ.get("QUERY_LOGS_LIMIT", "20"))


def tokenize_filter(filter_expr: str) -> list[str]:
    """Quebra o filtro em tokens de busca, descartando operadores lógicos.

    O modelo às vezes envia filtros compostos (ex.: "172.16.0.1 OR
    192.168.10.50" ou "104.16.207.165 192.168.10.5 SSH"), que não casam com
    uma busca por substring da string inteira. Aqui separamos em tokens e
    removemos operadores/ruído.

    Exemplos:
        "172.16.0.1"                          -> ["172.16.0.1"]
        "172.16.0.1 OR 192.168.10.50"         -> ["172.16.0.1", "192.168.10.50"]
        "104.16.207.165 192.168.10.5 SSH"     -> ["104.16.207.165", "192.168.10.5", "SSH"]
    """
    if not filter_expr:
        return []
    # Divide em espaços, vírgulas, ponto-e-vírgula e barras (o modelo usa "|" às vezes).
    tokens = re.split(r"[\s,;|]+", filter_expr.strip())
    return [t for t in tokens if t and t.lower() not in _OPERATOR_WORDS]


def query_logs_db(filter_expr: str, limit: int | None = None) -> list[dict]:
    """Consulta os logs por tokens do filtro no campo `description`.

    Args:
        filter_expr: palavra-chave ou lista de palavras (IP, porta, label,
            etc.). Operadores lógicos (AND/OR/NOT) são ignorados.
        limit: número máximo de registros retornados (default `DEFAULT_LIMIT`,
            configurável via env `QUERY_LOGS_LIMIT`).

    Returns:
        Lista de dicionários com timestamp, src_ip, src_port, dst_ip,
        dst_port, label e description, ordenados por relevância (quantos
        tokens casam) e, em empate, pelo timestamp mais recente.

    Raises:
        FileNotFoundError: se o banco ainda não foi criado (informa o
        usuário a rodar prepare_cicids.py).
    """
    if limit is None:
        limit = DEFAULT_LIMIT
    # Falha cedo e com instrução clara se o banco não existir.
    if not DB_PATH.exists():
        raise FileNotFoundError(
            f"Banco não encontrado: {DB_PATH}\n"
            "Execute: python agent/scripts/prepare_cicids.py <pasta-csvs-cicids2017>"
        )

    # Tokeniza o filtro; sem tokens, não há o que buscar.
    tokens = tokenize_filter(filter_expr)
    if not tokens:
        return []

    # Busca por OR entre os tokens (um registro casa se QUALQUER token aparece),
    # e ordena por relevância = nº de tokens que casam (desc). Isso faz um filtro
    # composto ("IP1 IP2 SSH") priorizar os registros que têm mais termos em comum,
    # em vez de devolver "No logs found" por não casar a string inteira.
    patterns = [f"%{t}%" for t in tokens]
    where = " OR ".join(["description LIKE ?"] * len(tokens))
    score = " + ".join(["(description LIKE ?)"] * len(tokens))

    # Conecta, define row_factory para acessar colunas por nome (dict-like).
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        # LIKE %...% = busca por substring (case-insensitive para ASCII).
        # Parâmetros passados de forma segura (não via concatenação).
        cursor = conn.execute(
            "SELECT timestamp, src_ip, src_port, dst_ip, dst_port, label, description "
            f"FROM logs WHERE {where} "
            f"ORDER BY ({score}) DESC, timestamp DESC LIMIT ?",
            (*patterns, *patterns, limit),
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        # `finally` garante o fechamento mesmo se a query lançar erro.
        conn.close()
