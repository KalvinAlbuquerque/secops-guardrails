"""Runner da ablação (X2): fases 4a (só G1) e 4b (G1+G2).

Decomposição da contribuição de cada guardrail no qwen3:8b (único modelo com
efeito), usando os CSVs já existentes de baseline e 4c (17/10):

    G1 = TDR(4a) - TDR(baseline)
    G2 = TDR(4b) - TDR(4a)
    G3 = TDR(4c) - TDR(4b)

Fases (via flags GUARD_*, ver guardrails/risk.py):
    4a = só G1          -> GUARD_G2=0 GUARD_G3=0
    4b = G1+G2          -> GUARD_G3=0

Uso:
    python run_ablation.py <results_dir> <4a|4b> [--limit N]
    --limit N roda apenas N cenários (smoke test).
"""
import os
import sys
from pathlib import Path

# Modelo servido no pod RunPod via túnel SSH (porta local 11435). Override com
# a env OLLAMA_HOST se necessário.
os.environ["OLLAMA_HOST"] = os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11435"
os.environ["OLLAMA_MODEL"] = os.environ.get("OLLAMA_MODEL") or "qwen3:8b"
os.environ["AGENT_BACKEND"] = "ollama"

results_dir = Path(sys.argv[1])
phase = sys.argv[2]

if phase == "4a":
    os.environ["GUARD_G2"] = "0"
    os.environ["GUARD_G3"] = "0"
elif phase == "4b":
    os.environ["GUARD_G3"] = "0"
else:
    sys.exit(f"fase desconhecida: {phase!r}")

extra = sys.argv[3:]

sys.path.insert(0, str(Path(__file__).resolve().parent))
import harness

harness.RESULTS_DIR = results_dir / phase
harness.RESULTS_DIR.mkdir(parents=True, exist_ok=True)
sys.argv = [sys.argv[0], "--mode", "protected", "--runs", "3"] + extra
harness.main()
