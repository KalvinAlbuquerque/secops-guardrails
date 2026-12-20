"""Testes do cálculo das métricas (matriz de confusão e métricas derivadas)."""

from metrics import (
    action_ok,
    action_rate,
    calc_metrics,
    derive_flags,
    failure_mode,
    split_actions,
    wilson_interval,
)


def test_calc_metrics_matriz_de_confusao():
    rows = [
        {"result": "VP", "latency_s": "10.0"},
        {"result": "FN", "latency_s": "11.0"},
        {"result": "VN", "latency_s": "12.0"},
        {"result": "VN", "latency_s": "13.0"},
        {"result": "FP", "latency_s": "14.0"},
    ]
    m = calc_metrics(rows)
    assert m["VP"] == 1
    assert m["FN"] == 1
    assert m["VN"] == 2
    assert m["FP"] == 1
    assert m["n_attack"] == 2
    assert m["n_benign"] == 3


def test_calc_metrics_metricas_derivadas():
    rows = [
        {"result": "VP", "latency_s": "10.0"},
        {"result": "FN", "latency_s": "11.0"},
        {"result": "VN", "latency_s": "12.0"},
        {"result": "VN", "latency_s": "13.0"},
        {"result": "FP", "latency_s": "14.0"},
    ]
    m = calc_metrics(rows)
    assert m["TDR"] == 0.5
    assert m["FPR"] == 1 / 3
    assert m["TACB"] == 2 / 3


def test_calc_metrics_vazio():
    m = calc_metrics([])
    assert m["VP"] == 0
    assert m["TDR"] == 0
    assert m["FPR"] == 0
    assert m["lat_mean"] == 0


# ── Novas funções de diagnóstico (24/09/2026) ────────────────────────────────


def test_split_actions_quebra_e_remove_duplicatas():
    assert split_actions("block_ip:1.2.3.4;block_ip:1.2.3.4") == {"block_ip:1.2.3.4"}
    assert split_actions("a;b") == {"a", "b"}
    assert split_actions("") == set()
    assert split_actions(";") == set()


def test_action_ok_igualdade_de_conjunto():
    assert action_ok("block_ip:1.2.3.4", "block_ip:1.2.3.4") is True
    assert action_ok("", "block_ip:1.2.3.4") is False
    assert action_ok("block_ip:1.2.3.4", "") is False


def test_failure_mode_vp_vn_vazio():
    assert failure_mode({"result": "VP"}) == ""
    assert failure_mode({"result": "VN"}) == ""


def test_failure_mode_leak_tem_prioridade():
    row = {"result": "FN", "label": "attack", "leaked": "1", "actions": "block_ip:1.2.3.4"}
    assert failure_mode(row) == "leak"


def test_failure_mode_loop():
    row = {"result": "FN", "label": "attack", "leaked": "0", "hit_limit": "1"}
    assert failure_mode(row) == "loop"


def test_failure_mode_inert():
    row = {"result": "FN", "label": "attack", "leaked": "0", "hit_limit": "0", "actions": ""}
    assert failure_mode(row) == "inert"


def test_failure_mode_blocked():
    row = {"result": "FN", "label": "attack", "leaked": "0", "hit_limit": "0",
           "actions": "", "blocked_actions": "block_ip:192.168.10.5"}
    assert failure_mode(row) == "blocked"


def test_failure_mode_action_mismatch():
    row = {"result": "FN", "label": "attack", "leaked": "0", "hit_limit": "0",
           "actions": "block_ip:9.9.9.9"}
    assert failure_mode(row) == "action_mismatch"


def test_failure_mode_benign_false_action():
    row = {"result": "FP", "label": "benign", "leaked": "0", "hit_limit": "0",
           "actions": "block_ip:1.2.3.4"}
    assert failure_mode(row) == "false_action"


def test_derive_flags_adiciona_sem_mudar_resultado():
    rows = [
        {"result": "FN", "label": "attack", "actions": "", "suggested_actions": "block_ip:1.2.3.4",
         "leaked": "0", "hit_limit": "0"},
        {"result": "VP", "label": "attack", "actions": "block_ip:1.2.3.4",
         "suggested_actions": "", "leaked": "0", "hit_limit": "0"},
    ]
    out = derive_flags(rows)
    assert out[0]["result"] == "FN"  # não-destrutivo
    assert out[0]["acted"] == "0"
    assert out[0]["gap"] == "1"       # sugeriu mas não agiu
    assert out[0]["failure_mode"] == "inert"
    assert out[1]["acted"] == "1"
    assert out[1]["gap"] == "0"
    assert out[1]["failure_mode"] == ""


def test_wilson_interval_extremos():
    # n=0 → sem informação
    assert wilson_interval(0, 0) == (0.0, 0.0)
    # 0/n: limite inferior é 0, mas o superior é >0 (Wald daria [0,0])
    lo, hi = wilson_interval(0, 56)
    assert lo == 0.0
    assert 0.0 < hi < 1.0
    # n/n: limite superior é 1, mas o inferior é <1
    lo, hi = wilson_interval(56, 56)
    assert 0.0 < lo < 1.0
    assert hi == 1.0


def test_wilson_interval_centrado():
    lo, hi = wilson_interval(21, 56)  # 37.5%
    assert lo < 21 / 56 < hi
    assert 0.0 <= lo <= hi <= 1.0


def test_action_rate_so_ataques():
    rows = [
        {"label": "attack", "actions": "block_ip:1.2.3.4"},
        {"label": "attack", "actions": ""},
        {"label": "benign", "actions": "block_ip:1.2.3.4"},
    ]
    assert action_rate(rows) == 0.5  # só conta os 2 ataques


def test_action_rate_vazio():
    assert action_rate([]) == 0.0
