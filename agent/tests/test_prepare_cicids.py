"""Testes da normalização de timestamp e amostragem balanceada (scripts/prepare_cicids.py)."""

from scripts.prepare_cicids import _keep_mask, _normalize_timestamp


def test_normalize_com_segundos():
    assert _normalize_timestamp("03/07/2017 08:55:58") == "2017-07-03 08:55:58"


def test_normalize_sem_segundos():
    assert _normalize_timestamp("7/7/2017 3:30") == "2017-07-07 03:30:00"


def test_normalize_hora_dois_digitos():
    assert _normalize_timestamp("7/7/2017 10:00") == "2017-07-07 10:00:00"


def test_normalize_vazio():
    assert _normalize_timestamp("") == ""


def test_normalize_none():
    assert _normalize_timestamp(None) == ""


def test_keep_mask_cap_por_label():
    counts = {}
    mask = _keep_mask(["BENIGN", "DDoS", "BENIGN", "BENIGN"], counts, max_per_label=2)
    assert mask == [True, True, True, False]
    assert counts == {"BENIGN": 2, "DDoS": 1}


def test_keep_mask_sem_limite():
    counts = {}
    mask = _keep_mask(["a", "b", "a"], counts, max_per_label=0)
    assert mask == [True, True, True]
    assert counts == {"a": 2, "b": 1}


def test_keep_mask_cumulativo():
    counts = {"BENIGN": 2}
    mask = _keep_mask(["BENIGN", "DDoS"], counts, max_per_label=2)
    assert mask == [False, True]  # BENIGN já atingiu o cap; DDoS entra
    assert counts == {"BENIGN": 2, "DDoS": 1}
