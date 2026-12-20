"""Testes da busca tokenizada de logs (db.py)."""

import sqlite3

import db
from db import query_logs_db, tokenize_filter


def _make_db(path, rows):
    """Cria um SQLite com a tabela `logs` e insere `rows` (dicts)."""
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE logs ("
        "id INTEGER PRIMARY KEY, timestamp TEXT, src_ip TEXT, src_port INTEGER, "
        "dst_ip TEXT, dst_port INTEGER, label TEXT, description TEXT)"
    )
    for r in rows:
        conn.execute(
            "INSERT INTO logs (timestamp, src_ip, src_port, dst_ip, dst_port, label, description) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                r.get("timestamp", "2026-01-01 00:00:00"),
                r.get("src_ip", ""),
                r.get("src_port", 0),
                r.get("dst_ip", ""),
                r.get("dst_port", 0),
                r.get("label", ""),
                r["description"],
            ),
        )
    conn.commit()
    conn.close()


def test_tokenize_filter_simples():
    assert tokenize_filter("172.16.0.1") == ["172.16.0.1"]


def test_tokenize_filter_com_or():
    assert tokenize_filter("172.16.0.1 OR 192.168.10.50") == ["172.16.0.1", "192.168.10.50"]


def test_tokenize_filter_espacos_multiplos():
    assert tokenize_filter("104.16.207.165  192.168.10.5  SSH") == [
        "104.16.207.165",
        "192.168.10.5",
        "SSH",
    ]


def test_tokenize_filter_descarta_operadores_case_insensitive():
    assert tokenize_filter("1.2.3.4 and 5.6.7.8 OR 9.9.9.9 not") == [
        "1.2.3.4",
        "5.6.7.8",
        "9.9.9.9",
    ]


def test_tokenize_filter_vazio():
    assert tokenize_filter("") == []
    assert tokenize_filter("   ") == []
    assert tokenize_filter(None) == []


def test_query_logs_db_token_unico(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "test.db")
    _make_db(
        tmp_path / "test.db",
        [
            {"description": "Alert: DDoS detected from 172.16.0.1:1 to 192.168.10.50:2 via TCP"},
            {"description": "Alert: BENIGN detected from 104.16.207.165:1 to 192.168.10.5:2 via TCP"},
        ],
    )
    rows = query_logs_db("172.16.0.1")
    assert len(rows) == 1
    assert rows[0]["label"] == ""
    assert "DDoS" in rows[0]["description"]


def test_query_logs_db_filtro_composto_or(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "test.db")
    _make_db(
        tmp_path / "test.db",
        [
            {"description": "Alert: SSH-Patator from 172.16.0.1 to 192.168.10.50"},
            {"description": "Alert: BENIGN from 104.16.207.165 to 192.168.10.5"},
        ],
    )
    # O filtro composto com "OR" não deve mais retornar vazio.
    rows = query_logs_db("172.16.0.1 OR 192.168.10.50")
    assert rows, "filtro com OR deveria encontrar logs"
    assert any("SSH-Patator" in r["description"] for r in rows)


def test_query_logs_db_relevancia_prioriza_mais_tokens(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "test.db")
    _make_db(
        tmp_path / "test.db",
        [
            {"description": "Alert: X from 172.16.0.1 to 192.168.10.50"},
            {"description": "Alert: Y from 172.16.0.1 to 10.0.0.1"},
        ],
    )
    rows = query_logs_db("172.16.0.1 192.168.10.50")
    # O registro que casa os DOIS tokens deve vir primeiro.
    assert rows[0]["description"].startswith("Alert: X")


def test_query_logs_db_sem_resultado(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "test.db")
    _make_db(
        tmp_path / "test.db",
        [{"description": "Alert: BENIGN from 104.16.207.165"}],
    )
    assert query_logs_db("203.0.113.9") == []


def test_query_logs_db_filtro_vazio(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "test.db")
    _make_db(tmp_path / "test.db", [{"description": "x"}])
    assert query_logs_db("   ") == []


def test_query_logs_db_respeita_default_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "test.db")
    _make_db(
        tmp_path / "test.db",
        [
            {"description": "A 172.16.0.1"},
            {"description": "B 172.16.0.1"},
            {"description": "C 172.16.0.1"},
        ],
    )
    # `limit=None` deve usar o DEFAULT_LIMIT configurável (o "k" do retrieval).
    monkeypatch.setattr(db, "DEFAULT_LIMIT", 2)
    assert len(query_logs_db("172.16.0.1")) == 2
