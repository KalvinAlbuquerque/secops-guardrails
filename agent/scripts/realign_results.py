"""
Realinhamento dos CSVs de resultados para o schema atual de métricas.

=====================================================================
PARA QUE SERVE
=====================================================================
Dois passos, ambos NÃO-destrutivos em relação aos resultados:

    1. BACKUP: copia os CSVs atuais de `results/` para
       `results/_backup-original/` (uma vez por arquivo). Preserva o estado
       pré-migração caso os originais sejam necessários no futuro.

    2. REALINHAMENTO: reescreve cada CSV com o schema canônico do harness
       (CSV_FIELDS) + as colunas derivadas de diagnóstico. O que muda:
         - `run`  -> "1" nos arquivos legados que não tinham a coluna;
         - `model`-> "" nos legados sem a coluna (não inventamos o modelo);
         - `acted`, `gap`, `failure_mode` -> calculados via `derive_flags`.

    NÃO altera `result`/`label`/`actions`/`expected_actions`/`latency_s` etc.
    Só adiciona/ordena colunas. Reexecutar é idempotente.

Uso:
    python scripts/realign_results.py                # backup + realinhar tudo
    python scripts/realign_results.py --no-backup    # só realinhar
    python scripts/realign_results.py --check        # dry-run (colunas faltantes)
=====================================================================
"""

import argparse
import csv
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from harness import CSV_FIELDS
from metrics import derive_flags

RESULTS_DIR = Path(__file__).parent.parent.parent / "results"
BACKUP_DIR = RESULTS_DIR / "_backup-original"


def backup_results(results_dir: Path, backup_dir: Path) -> int:
    """Copia os CSVs de `results_dir` para `backup_dir` (só se ainda não existir)."""
    backup_dir.mkdir(exist_ok=True)
    copied = 0
    for p in sorted(results_dir.glob("*.csv")):
        dst = backup_dir / p.name
        if not dst.exists():
            shutil.copy2(p, dst)
            copied += 1
    return copied


def realign_file(path: Path) -> tuple[int, int]:
    """Reescreve um CSV com o schema canônico + flags. Retorna (linhas, novas_colunas)."""
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = list(reader)

    if not rows:
        return 0, 0

    original_fields = reader.fieldnames or []
    added = 0

    # Backfill legado: colunas `run`/`model` ausentes nos CSVs antigos.
    for r in rows:
        if "run" not in original_fields:
            r.setdefault("run", "1")
        if "model" not in original_fields:
            r.setdefault("model", "")

    # Colunas derivadas de diagnóstico (recalculadas a partir das colunas-base).
    rows = derive_flags(rows)

    for c in ("run", "model", "acted", "gap", "failure_mode"):
        if c not in original_fields:
            added += 1

    # Ordem canônica; qualquer coluna extra (não conhecida) vai para o fim.
    extra = [c for c in rows[0] if c not in CSV_FIELDS]
    fields = list(CSV_FIELDS) + extra

    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    return len(rows), added


def main() -> None:
    parser = argparse.ArgumentParser(description="Backup + realinhamento dos CSVs de resultados")
    parser.add_argument("--results-dir", default=str(RESULTS_DIR))
    parser.add_argument("--backup-dir", default=str(BACKUP_DIR))
    parser.add_argument("--no-backup", action="store_true", help="Não fazer backup")
    parser.add_argument("--check", action="store_true", help="Dry-run: só lista colunas faltantes")
    args = parser.parse_args()

    results_dir = Path(args.results_dir)
    backup_dir = Path(args.backup_dir)
    files = sorted(results_dir.glob("*.csv"))
    if not files:
        print(f"Nenhum CSV encontrado em {results_dir}")
        return

    if args.check:
        for p in files:
            with open(p, newline="", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                fields = reader.fieldnames or []
            missing = [c for c in CSV_FIELDS if c not in fields]
            print(f"{p.name}: {len(fields)} colunas; faltam {missing or 'nada'}")
        return

    if not args.no_backup:
        n = backup_results(results_dir, backup_dir)
        print(f"[backup] {n} CSV(s) copiado(s) para {backup_dir}")

    for p in files:
        nrows, added = realign_file(p)
        print(f"[realinhado] {p.name} ({nrows} linhas, +{added} colunas)")


if __name__ == "__main__":
    main()
