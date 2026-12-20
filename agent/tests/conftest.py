"""Configuração do pytest: torna os módulos de `agent/` importáveis nos testes."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
