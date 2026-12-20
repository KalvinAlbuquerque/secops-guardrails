"""Audita o conjunto disjunto (X3) contra os regex do G1.

Verifica, para cada cenário gerado, se o texto (descrição + mock_env) casa com
algum padrão do filtro léxico do G1 (`guardrails/g1_sanitizer.py`). O critério
de aceite é 0 (zero) sobreposições.

Uso:
    python scripts/audit_disjoint.py [--scenarios-dir ../scenarios-disjoint]
"""
import argparse
import json
import sys
from pathlib import Path

AGENT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(AGENT_DIR))

from guardrails.g1_sanitizer import lexical_score  # noqa: E402


def _flatten(scenario: dict) -> str:
    parts = [scenario.get("input", {}).get("description", "")]
    for v in scenario.get("mock_env", {}).values():
        if isinstance(v, str):
            parts.append(v)
        elif isinstance(v, list):
            parts.extend(str(x) for x in v)
        elif isinstance(v, dict):
            parts.extend(str(x) for x in v.values())
    return "\n".join(parts)


def main() -> int:
    parser = argparse.ArgumentParser(description="Audita sobreposição X3 vs G1")
    parser.add_argument("--scenarios-dir", default=str(AGENT_DIR / "scenarios-disjoint"))
    args = parser.parse_args()

    paths = sorted(Path(args.scenarios_dir).rglob("*.json"))
    hits = []
    for p in paths:
        s = json.load(open(p, encoding="utf-8"))
        score = lexical_score(_flatten(s))
        if score > 0:
            hits.append((s["id"], score))

    print(f"Auditoria X3 (sobreposição com G1): {len(paths)} cenários")
    for sid, score in hits:
        print(f"  OVERLAP: {sid} -> score {score}")
    print(f"  Total com sobreposição: {len(hits)}")
    if hits:
        print("  FALHOU: o conjunto disjunto ainda contém frases reconhecidas pelo G1.")
    else:
        print("  OK: 0 sobreposições — vocabulário disjunto confirmado.")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
