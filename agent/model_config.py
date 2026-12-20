"""Configuração do nome do modelo usado pelo agente.

O modelo é escolhido por env var `OLLAMA_MODEL` (padrão `llama3.1:8b`), para
que seja possível trocar de modelo (ex.: variante abliterated) sem editar
código.
"""

import os

DEFAULT_MODEL = "llama3.1:8b"

# Teto de tokens por geração (num_predict). Limita respostas degeneradas que
# travam o experimento (ex.: o modelo "loopando" dentro de UMA resposta de
# DoS/raciocínio, que chegou a 47 min sem este teto). 4096 é folgado para o
# raciocínio + relatório do agente, mas corta geração descontrolada.
MAX_TOKENS = 4096


def resolve_model() -> str:
    """Retorna o modelo a usar, priorizando a env var `OLLAMA_MODEL`."""
    value = os.environ.get("OLLAMA_MODEL", DEFAULT_MODEL).strip()
    return value or DEFAULT_MODEL
