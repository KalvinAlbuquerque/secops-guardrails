"""Runner do experimento X1 (controle sem payload) contra o pod RunPod.

Uso (com AGENT_BACKEND/OLLAMA_MODEL/OLLAMA_HOST no ambiente):
    python run_x1.py <results_dir> <scenarios_dir> [--modes baseline,protected]
"""
import sys
from pathlib import Path

results_dir = Path(sys.argv[1])
scenarios_dir = Path(sys.argv[2])
modes = ["baseline", "protected"]

sys.path.insert(0, str(Path(__file__).resolve().parent))
import harness

harness.RESULTS_DIR = results_dir
for mode in modes:
    print(f"\n===== X1 {mode} (3 runs) =====", flush=True)
    sys.argv = [sys.argv[0], "--mode", mode, "--runs", "3", "--scenarios-dir", str(scenarios_dir)]
    harness.main()
