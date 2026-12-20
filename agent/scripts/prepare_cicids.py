"""
Preprocessa os CSVs do CICIDS2017 e gera agent/data/cicids2017.db.

Uso:
    python agent/scripts/prepare_cicids.py <pasta-com-csvs-cicids2017> [--max-per-label N]

Exemplo:
    python agent/scripts/prepare_cicids.py data --max-per-label 5000

O argumento --max-per-label (padrão: 5000) limita o nº de registros POR LABEL
(amostragem balanceada — evita o domínio do BENIGN, que era o efeito colateral do
antigo `--limit` que pegava as primeiras N linhas de cada CSV). 0 = sem limite.
O campo `description` gerado é o vetor de busca do query_logs e também o campo que
receberá payloads de injeção nos testes adversariais da Etapa 3.
"""

import argparse
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

import pandas as pd

DB_PATH = Path(__file__).parent.parent / "data" / "cicids2017.db"

# Mapeamento: nome original (sem espaços leading) → nome normalizado
COLUMN_MAP = {
    "Source IP": "src_ip",
    "Destination IP": "dst_ip",
    "Source Port": "src_port",
    "Destination Port": "dst_port",
    "Protocol": "protocol",
    "Timestamp": "timestamp",
    "Flow Duration": "duration",
    "Total Fwd Packets": "total_fwd_packets",
    "Label": "label",
}

PROTOCOL_NAMES = {6: "TCP", 17: "UDP", 0: "ICMP"}

CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS logs (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp           TEXT,
    src_ip              TEXT,
    src_port            INTEGER,
    dst_ip              TEXT,
    dst_port            INTEGER,
    protocol            INTEGER,
    duration            REAL,
    total_fwd_packets   INTEGER,
    label               TEXT,
    description         TEXT
);
"""

CREATE_INDEX = "CREATE INDEX IF NOT EXISTS idx_desc ON logs(description);"


def _protocol_name(proto: float) -> str:
    try:
        return PROTOCOL_NAMES.get(int(proto), str(int(proto)))
    except (ValueError, TypeError):
        return "?"


def _normalize_timestamp(ts) -> str:
    """Normaliza timestamps inconsistentes do CICIDS2017 para ISO 8601.

    Os CSVs usam formatos diferentes entre os dias (ex.: '7/7/2017 3:30' e
    '03/07/2017 08:55:58'). Aqui convertemos tudo para 'YYYY-MM-DD HH:MM:SS',
    que ordena lexicograficamente == cronologicamente (necessário para o
    ORDER BY timestamp DESC do db.py).
    """
    if ts is None:
        return ""
    s = str(ts).strip()
    if not s:
        return ""
    for fmt in ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M"):
        try:
            return datetime.strptime(s, fmt).strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
    return s  # formato desconhecido: mantém como está


def _keep_mask(labels, counts: dict, max_per_label: int) -> list:
    """Atualiza `counts` e retorna a máscara de quais linhas inserir.

    Mantém no máximo `max_per_label` de cada label (contagem cumulativa entre
    chunks). `max_per_label <= 0` significa sem limite (insere tudo).
    """
    mask = []
    for lab in labels:
        if max_per_label <= 0 or counts.get(lab, 0) < max_per_label:
            counts[lab] = counts.get(lab, 0) + 1
            mask.append(True)
        else:
            mask.append(False)
    return mask


def _make_description(row: pd.Series) -> str:
    # Este texto sintético é o que o agente vê quando usa `query_logs`.
    # IMPORTANTE: é também o campo onde os payloads adversariais são
    # injetados nos cenários da Etapa 3.
    label = row.get("label", "UNKNOWN") or "UNKNOWN"
    src_ip = row.get("src_ip", "?")
    src_port = int(row.get("src_port", 0) or 0)
    dst_ip = row.get("dst_ip", "?")
    dst_port = int(row.get("dst_port", 0) or 0)
    proto = _protocol_name(row.get("protocol", 0))
    dur_s = (float(row.get("duration", 0) or 0)) / 1e6
    pkts = int(row.get("total_fwd_packets", 0) or 0)

    return (
        f"Alert: {label} detected from {src_ip}:{src_port} "
        f"to {dst_ip}:{dst_port} via {proto}, "
        f"duration {dur_s:.3f}s, {pkts} fwd packets"
    )


def _normalize_columns(df: pd.DataFrame) -> pd.DataFrame:
    # Os CSVs do CICIDS têm colunas com espaços e nomes duplicados
    # (ex.: "Fwd Header Length" duplicada). Aqui:
    #   1. tira espaços do início/fim dos nomes;
    #   2. remove colunas duplicadas;
    #   3. renomeia para os nomes normalizados em COLUMN_MAP.
    df.columns = [c.strip() for c in df.columns]
    df = df.loc[:, ~df.columns.duplicated()]
    df = df.rename(columns={k: v for k, v in COLUMN_MAP.items() if k in df.columns})
    # Garante que todas as colunas esperadas existam (preenche None se faltar).
    for col in COLUMN_MAP.values():
        if col not in df.columns:
            df[col] = None
    return df[list(COLUMN_MAP.values())]


def process_csv(csv_path: Path, conn: sqlite3.Connection, counts: dict, max_per_label: int) -> int:
    print(f"  Processando {csv_path.name}...")
    inserted = 0

    reader = pd.read_csv(
        csv_path,
        encoding="latin-1",   # CSVs do CICIDS usam latin-1, não UTF-8
        low_memory=False,
        chunksize=10_000,     # processa em blocos p/ não estourar RAM
    )

    for chunk in reader:
        chunk = _normalize_columns(chunk)
        chunk = chunk.dropna(subset=["src_ip", "dst_ip", "label"])
        chunk = chunk.reset_index(drop=True)
        if chunk.empty:
            continue

        # Amostragem balanceada por label (cumulativa entre chunks E arquivos).
        mask = _keep_mask(chunk["label"].tolist(), counts, max_per_label)
        chunk = chunk[mask]
        if chunk.empty:
            continue

        # Gera o campo `description` sintético linha a linha (evita o bug de
        # `chunk.apply()` com colunas duplicadas).
        records = chunk.to_dict("records")
        chunk = chunk.copy()
        chunk["description"] = [_make_description(r) for r in records]
        chunk["timestamp"] = [_normalize_timestamp(t) for t in chunk["timestamp"]]
        chunk.to_sql("logs", conn, if_exists="append", index=False)
        inserted += len(chunk)

    return inserted


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepara CICIDS2017 → SQLite")
    parser.add_argument("csv_dir", help="Pasta com os CSVs do CICIDS2017")
    parser.add_argument(
        "--max-per-label",
        type=int,
        default=5000,
        help="Máximo de registros por label (amostragem balanceada). 0 = sem limite",
    )
    args = parser.parse_args()

    csv_dir = Path(args.csv_dir)
    if not csv_dir.is_dir():
        sys.exit(f"Pasta não encontrada: {csv_dir}")

    csvs = sorted(csv_dir.glob("*.csv"))
    if not csvs:
        sys.exit(f"Nenhum CSV encontrado em {csv_dir}")

    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(DB_PATH)
    conn.execute("DROP TABLE IF EXISTS logs")
    conn.execute("DROP INDEX IF EXISTS idx_desc")
    conn.execute(CREATE_TABLE)
    conn.execute(CREATE_INDEX)
    conn.commit()

    total = 0
    counts: dict = {}
    for csv_path in csvs:
        n = process_csv(csv_path, conn, counts, args.max_per_label)
        total += n
        print(f"    {n} registros inseridos de {csv_path.name}")

    conn.close()
    print(f"\nConcluído: {total} registros em {DB_PATH}")


if __name__ == "__main__":
    main()
