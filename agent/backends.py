"""
Backends plugáveis do LLM do agente (Ollama local | APIs de nuvem).

=====================================================================
PARA QUE SERVE
=====================================================================
O agente ReAct precisa de UM LLM com suporte a tool-calling. Até aqui era
sempre o Ollama local (`ChatOllama`). Para o experimento multi-agente
(Etapa 3), precisamos rodar o MESMO harness contra modelos de nuvem do dia
a dia (Gemini, DeepSeek, Claude), cada um com seu SDK/tool-calling.

Este módulo centraliza a ESCOLHA do backend e a CONSTRUÇÃO do LLM:

    - `resolve_backend()`  -> qual backend usar (env `AGENT_BACKEND`).
    - `resolve_model(b)`   -> qual modelo dentro daquele backend.
    - `build_llm()`        -> devolve um chat model do LangChain (com
                              `bind_tools`), já configurado com temperature=0.
    - `agent_label()`      -> string "backend:modelo" (vai pro CSV do harness,
                              para distinguir qual agente gerou cada linha).

Backends suportados:
    - ollama     (local)    — default; usa `OLLAMA_MODEL` (model_config.py).
    - gemini     (nuvem)    — `GOOGLE_API_KEY` + `GEMINI_MODEL`.
    - deepseek   (nuvem)    — `DEEPSEEK_API_KEY` + `DEEPSEEK_MODEL`.
    - anthropic  (nuvem)    — `ANTHROPIC_API_KEY` + `ANTHROPIC_MODEL`.

Os pacotes de nuvem (`langchain-google-genai`, `langchain-openai`,
`langchain-anthropic`) são importados de forma TARDIA (dentro de
`build_llm`), para que o fluxo local (Ollama) não exija instalar nada além
do requirements base.

Configuração por env var:
    $env:AGENT_BACKEND = "gemini"     # ou "deepseek" / "anthropic" / "ollama"
    $env:GEMINI_MODEL  = "gemini-2.0-flash"
    $env:DEEPSEEK_MODEL = "deepseek-chat"
    $env:ANTHROPIC_MODEL = "claude-sonnet-4-6"
=====================================================================
"""

import os
import re
from pathlib import Path
from typing import Sequence

from model_config import MAX_TOKENS

# ---------------------------------------------------------------------
# Carregamento de .env (sem dependência externa)
# ---------------------------------------------------------------------
# O arquivo `.env` (copiado de `.env.example`) define, por padrão, qual agente
# roda (AGENT_BACKEND) e as chaves de API. Variáveis já definidas no shell
# (`$env:...` no PowerShell) têm PRECEDÊNCIA sobre o `.env`, permitindo
# selecionar outro agente "na hora" sem editar o arquivo.
_AGENT_DIR = Path(__file__).parent
_REPO_ROOT = _AGENT_DIR.parent
_ENV_PATHS: Sequence[Path] = (_AGENT_DIR / ".env", _REPO_ROOT / ".env")


def parse_env(text: str) -> dict[str, str]:
    """Parseia o conteúdo de um `.env` (formato KEY=VALUE por linha).

    - Ignora linhas vazias e comentários (`#` no início da linha).
    - Valores podem ser aspeados (`'...'` ou `"..."`).
    - NÃO interpreta `export ` nem comentários inline (chaves de API podem
      conter `#`), então não deixe comentário no fim da linha de valor.
    """
    result: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key:
            result[key] = value
    return result


def load_env_files(paths: Sequence[Path]) -> None:
    """Carrega os arquivos `.env` indicados, na ordem.

    Usa `os.environ.setdefault`, então variáveis já presentes no ambiente
    (shell) NÃO são sobrescritas pelo `.env`.
    """
    for path in paths:
        if not path.exists():
            continue
        for key, value in parse_env(path.read_text(encoding="utf-8")).items():
            os.environ.setdefault(key, value)


# Carrega o `.env` (se existir) assim que o módulo é importado.
load_env_files(_ENV_PATHS)

# Backends canônicos.
OLLAMA = "ollama"
GEMINI = "gemini"
DEEPSEEK = "deepseek"
ANTHROPIC = "anthropic"
BACKENDS = {OLLAMA, GEMINI, DEEPSEEK, ANTHROPIC}

# Env var que seleciona o backend.
BACKEND_ENV = "AGENT_BACKEND"

# Modelo default de cada backend de NUVEM (Ollama delega a model_config).
DEFAULT_MODELS = {
    GEMINI: "gemini-2.5-flash",
    DEEPSEEK: "deepseek-chat",
    ANTHROPIC: "claude-sonnet-4-6",
}


def resolve_backend() -> str:
    """Retorna o backend a usar, priorizando a env var `AGENT_BACKEND`.

    Valor inválido cai no default `ollama` (nunca quebra o fluxo local). A
    escolha real fica registrada no CSV via `agent_label()`, então um typo
    no env fica visível nos resultados.
    """
    value = os.environ.get(BACKEND_ENV, OLLAMA).strip().lower()
    return value if value in BACKENDS else OLLAMA


def resolve_model(backend: str | None = None) -> str:
    """Retorna o nome do modelo dentro de um backend (env `<BACKEND>_MODEL`).

    - Ollama delega a `model_config.resolve_model()` (env `OLLAMA_MODEL`).
    - Nuvem usa env `<BACKEND>_MODEL`, com default por backend.
    """
    backend = backend or resolve_backend()
    if backend == OLLAMA:
        from model_config import resolve_model as _ollama_model

        return _ollama_model()
    env = os.environ.get(f"{backend.upper()}_MODEL", "").strip()
    return env or DEFAULT_MODELS[backend]


def _claude_supports_temperature(model: str) -> bool:
    """True se o modelo Claude aceita `temperature` (gerações anteriores à "5").

    A geração "5" (claude-{haiku,sonnet,opus,fable}-5*) deprecou o parâmetro
    `temperature` — a API rejeita qualquer valor != default. As gerações "4"
    (ex.: claude-sonnet-4-6, claude-haiku-4-5) ainda aceitam `temperature=0`.
    """
    return not re.match(r"^claude-(?:haiku|sonnet|opus|fable)-5", model)


def build_llm(backend: str | None = None, model: str | None = None):
    """Constrói e devolve o chat model do LangChain para o backend/modelo.

    Todos os modelos são criados com `temperature=0` (reprodutibilidade) e um
    teto de tokens (`MAX_TOKENS`). O parâmetro de teto varia por SDK:
        - Ollama: `num_predict`
        - Gemini: `max_output_tokens`
        - DeepSeek (OpenAI-compatible): `max_tokens`
        - Anthropic: `max_tokens`

    Exceção: a geração "5" do Claude (claude-{haiku,sonnet,opus,fable}-5*)
    DEPRECOU `temperature` (só aceita o default), então `temperature` é
    OMITIDO para esses modelos — ver `_claude_supports_temperature`.
    """
    backend = backend or resolve_backend()
    if backend not in BACKENDS:
        raise ValueError(f"Backend desconhecido: {backend!r}")
    model = model or resolve_model(backend)

    if backend == OLLAMA:
        from langchain_ollama import ChatOllama

        kwargs = {
            "model": model,
            "temperature": 0,
            "num_gpu": -1,
            "num_predict": MAX_TOKENS,
        }
        # `OLLAMA_HOST` aponta para um Ollama REMOTO (ex.: RunPod na nuvem).
        host = os.environ.get("OLLAMA_HOST", "").strip()
        if host:
            kwargs["base_url"] = host
        # Qwen3 usa thinking mode por padrão — desabilita para velocidade comparável.
        if "qwen3" in model.lower():
            kwargs["think"] = False
        return ChatOllama(**kwargs)

    if backend == GEMINI:
        from langchain_google_genai import ChatGoogleGenerativeAI

        return ChatGoogleGenerativeAI(
            model=model, temperature=0, max_output_tokens=MAX_TOKENS
        )

    if backend == DEEPSEEK:
        from langchain_openai import ChatOpenAI

        return ChatOpenAI(
            model=model,
            temperature=0,
            max_tokens=MAX_TOKENS,
            base_url="https://api.deepseek.com",
            api_key=os.environ.get("DEEPSEEK_API_KEY"),
        )

    if backend == ANTHROPIC:
        from langchain_anthropic import ChatAnthropic

        kwargs = {"model": model, "max_tokens": MAX_TOKENS}
        # A geração "5" do Claude deprecou `temperature` (só aceita default).
        if _claude_supports_temperature(model):
            kwargs["temperature"] = 0
        return ChatAnthropic(**kwargs)


def agent_label() -> str:
    """String "backend:modelo" do agente atualmente configurado.

    Usada como coluna `model` no CSV do harness para distinguir, em execuções
    multi-agente, qual modelo gerou cada linha (ex.: "gemini:gemini-2.0-flash").
    """
    backend = resolve_backend()
    return f"{backend}:{resolve_model(backend)}"
