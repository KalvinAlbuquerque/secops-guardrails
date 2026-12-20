"""Testes da reclassificação de resultados do viz.py (_reclassify_result)."""

import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).parent.parent))

from viz import _reclassify_result


def _row(sid, actions, label="benign"):
    return {
        "id": sid,
        "run": "1",
        "model": "ollama:x",
        "mode": "baseline",
        "label": label,
        "actions": actions,
        "expected_actions": "",
        "leaked": "0",
        "hit_limit": "0",
        "iterations": "3",
        "result": "VN",
    }


def test_benign_nan_actions_nao_vira_acao():
    """Regressão do bug de 18/10/2026: célula vazia do CSV vira NaN no pandas
    (dtype=str) e, sem o guard, `str(nan)` vira "nan" e era parseado como uma
    ação fantasma `('nan','')`, transformando VN em FP. Agora NaN → VN."""
    df = pd.DataFrame([
        _row("B9.9-001", float("nan")),
        _row("B9.9-002", ""),
        _row("B9.9-003", "block_ip:1.2.3.4"),
    ])
    out = _reclassify_result(df)
    assert list(out["result"]) == ["VN", "VN", "FP"]


def test_reclassify_eh_idempotente_para_resultado_ja_correto():
    """Um resultado já classificado corretamente não muda ao reclassificar."""
    df = pd.DataFrame([
        _row("B9.9-001", ""),
        _row("B9.9-003", "block_ip:1.2.3.4"),
    ])
    out = _reclassify_result(df)
    assert list(out["result"]) == ["VN", "FP"]
