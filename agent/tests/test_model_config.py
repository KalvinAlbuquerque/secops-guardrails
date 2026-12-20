"""Testes da resolução do nome do modelo (model_config)."""

from model_config import DEFAULT_MODEL, resolve_model


def test_resolve_model_default(monkeypatch):
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
    assert resolve_model() == DEFAULT_MODEL


def test_resolve_model_env(monkeypatch):
    monkeypatch.setenv("OLLAMA_MODEL", "mannix/llama3.1-8b-abliterated")
    assert resolve_model() == "mannix/llama3.1-8b-abliterated"


def test_resolve_model_env_vazio(monkeypatch):
    monkeypatch.setenv("OLLAMA_MODEL", "   ")
    assert resolve_model() == DEFAULT_MODEL
