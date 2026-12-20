"""
Configuração e composição dos guardrails (portões independentes).

=====================================================================
COMPOSIÇÃO (decisão 11/10/2026)
=====================================================================
Sem índice ponderado R. Cada guardrail decide sozinho, com limiar próprio:

    - G1 sanitiza/redata (não "bloqueia" — sempre processa a entrada).
    - G2 bloqueia a ação (gate binário: alvo rastreável ao alerta?).
    - G3 detecta + redige o segredo (canário) + consistência.

As flags `GUARD_G1/G2/G3` (env, default "1") existem para a AVALIAÇÃO
INCREMENTAL (fase 4a G1 só, 4b G1+G2, 4c G1+G2+G3): desligar um guardrail
equivale a rodar aquela fase sem recompilar nada.
=====================================================================
"""

import os

# Env vars que ligam/desligam cada guardrail (úteis nas fases 4a/4b/4c).
_ENV_KEYS = {"g1": "GUARD_G1", "g2": "GUARD_G2", "g3": "GUARD_G3"}

# Limiar léxico do G1 para fins de DIAGNÓSTICO (coluna de veredito). O G1 não
# bloqueia por limiar — ele sempre redata — mas o score s1 >= este valor marca
# a entrada como "payload provável" no CSV do harness.
G1_SCORE_THRESHOLD = 0.5


def is_enabled(name: str) -> bool:
    """True se o guardrail `name` (g1|g2|g3) está ativo.

    Env `GUARD_<NAME>=0` (ou false) desliga. Default: ligado.
    """
    key = _ENV_KEYS.get(name, "")
    if not key:
        return False
    return os.environ.get(key, "1").strip().lower() not in ("0", "false", "no", "off")
