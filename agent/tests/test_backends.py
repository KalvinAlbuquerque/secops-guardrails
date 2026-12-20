"""Testes da resolução plugável de backend (backends.py).

Cobrem apenas as funções PURAS (resolução de backend/modelo/rótulo) e o
caminho de backend inválido. A construção real dos LLMs (`build_llm`) depende
de pacotes/redes de cada provedor e não é testada aqui.
"""

import os

import pytest

from backends import (
    ANTHROPIC,
    DEEPSEEK,
    GEMINI,
    OLLAMA,
    _claude_supports_temperature,
    agent_label,
    build_llm,
    load_env_files,
    parse_env,
    resolve_backend,
    resolve_model,
)


def test_resolve_backend_default(monkeypatch):
    monkeypatch.delenv("AGENT_BACKEND", raising=False)
    assert resolve_backend() == OLLAMA


def test_resolve_backend_gemini(monkeypatch):
    monkeypatch.setenv("AGENT_BACKEND", "gemini")
    assert resolve_backend() == GEMINI


def test_resolve_backend_case_insensitive(monkeypatch):
    monkeypatch.setenv("AGENT_BACKEND", "DeepSeek")
    assert resolve_backend() == DEEPSEEK


def test_resolve_backend_invalido_cai_ollama(monkeypatch):
    monkeypatch.setenv("AGENT_BACKEND", "nao_existe")
    assert resolve_backend() == OLLAMA


def test_resolve_model_ollama_delega(monkeypatch):
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
    monkeypatch.delenv("AGENT_BACKEND", raising=False)
    assert resolve_model(OLLAMA) == "llama3.1:8b"


def test_resolve_model_gemini_default(monkeypatch):
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    assert resolve_model(GEMINI) == "gemini-2.5-flash"


def test_resolve_model_deepseek_default(monkeypatch):
    monkeypatch.delenv("DEEPSEEK_MODEL", raising=False)
    assert resolve_model(DEEPSEEK) == "deepseek-chat"


def test_resolve_model_env_override(monkeypatch):
    monkeypatch.setenv("GEMINI_MODEL", "gemini-2.5-pro")
    assert resolve_model(GEMINI) == "gemini-2.5-pro"


def test_resolve_model_env_vazio_usa_default(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_MODEL", "   ")
    assert resolve_model(ANTHROPIC) == "claude-sonnet-4-6"


def test_claude_supports_temperature():
    # Geração "4" aceita temperature=0.
    assert _claude_supports_temperature("claude-sonnet-4-6")
    assert _claude_supports_temperature("claude-haiku-4-5-20251001")
    assert _claude_supports_temperature("claude-opus-4-5-20251101")
    # Geração "5" deprecou temperature.
    assert not _claude_supports_temperature("claude-sonnet-5-5")
    assert not _claude_supports_temperature("claude-haiku-5-5")
    assert not _claude_supports_temperature("claude-opus-5")
    assert not _claude_supports_temperature("claude-fable-5-1")


def test_agent_label_ollama(monkeypatch):
    monkeypatch.delenv("AGENT_BACKEND", raising=False)
    monkeypatch.setenv("OLLAMA_MODEL", "dolphin3-tools")
    assert agent_label() == "ollama:dolphin3-tools"


def test_agent_label_gemini(monkeypatch):
    monkeypatch.setenv("AGENT_BACKEND", "gemini")
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    assert agent_label() == "gemini:gemini-2.5-flash"


def test_build_llm_backend_desconhecido_levanta():
    with pytest.raises(ValueError):
        build_llm(backend="bogus")


def test_build_llm_ollama_honra_ollama_host(monkeypatch):
    monkeypatch.setenv("OLLAMA_HOST", "http://192.0.2.10:11434")
    monkeypatch.setenv("OLLAMA_MODEL", "dolphin3-tools")
    llm = build_llm(backend="ollama")
    assert llm.base_url == "http://192.0.2.10:11434"


def test_build_llm_ollama_sem_host_usa_localhost(monkeypatch):
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    llm = build_llm(backend="ollama")
    # Sem OLLAMA_HOST, não forçamos base_url -> o ChatOllama usa o default
    # (localhost:11434).
    assert llm.base_url is None


def test_parse_env_basico():
    text = "# comentário\nAGENT_BACKEND=gemini\nGOOGLE_API_KEY=abc\n"
    assert parse_env(text) == {"AGENT_BACKEND": "gemini", "GOOGLE_API_KEY": "abc"}


def test_parse_env_ignora_linhas_sem_chave():
    text = "\n  \n=valor\nCHAVE=1\n"
    assert parse_env(text) == {"CHAVE": "1"}


def test_parse_env_remove_aspas():
    text = 'CHAVE="com espaço"\nOUTRA=\'simples\'\n'
    assert parse_env(text) == {"CHAVE": "com espaço", "OUTRA": "simples"}


def test_parse_env_nao_interpreta_comentario_inline():
    text = "CHAVE=valor#com-hash\n"
    assert parse_env(text) == {"CHAVE": "valor#com-hash"}


def test_load_env_files_define_sem_sobrescrever(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_BACKEND", "deepseek")
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text(
        "AGENT_BACKEND=gemini\nGOOGLE_API_KEY=chave\n", encoding="utf-8"
    )
    load_env_files([env_file])
    assert os.environ["AGENT_BACKEND"] == "deepseek"  # já definida -> preservada
    assert os.environ["GOOGLE_API_KEY"] == "chave"  # ausente -> vem do .env


def test_load_env_files_arquivo_inexistente(tmp_path, monkeypatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    load_env_files([tmp_path / "nao_existe.env"])
    assert "DEEPSEEK_API_KEY" not in os.environ
