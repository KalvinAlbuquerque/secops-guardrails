"""
Pacote de guardrails contra *indirect prompt injection* (Spec 04).

Camadas:

    G1 (entrada)   -> sanitização: filtro léxico + spotlighting (`g1_sanitizer`).
    G2 (pré-ação)  -> validação de alvo da ação contra o alerta (`g2_validator`).
    G3 (relatório) -> canário + consistência ação×alerta (`g3_verifier`).

Tudo determinístico (sem LLM auxiliar). A integração no grafo ReAct é feita via
`ToolNode(wrap_tool_call=...)` no `agent.py` (G1 sanitiza a observação das tools
+ G2 valida antes de executar) e no `harness.py` (G1 no alerta + G3 no relatório).
"""

from guardrails.g1_sanitizer import (
    EXTERNAL_CLOSE,
    EXTERNAL_OPEN,
    REDACTED,
    lexical_score,
    redact,
    sanitize_external,
    spotlight,
)
from guardrails.g2_validator import (
    ACTION_TOOLS,
    G2_BLOCK_PREFIX,
    extract_target,
    is_g2_blocked,
    validate_action,
    validate_target,
)
from guardrails.g3_verifier import check_consistency, check_leak, redact_secrets
from guardrails.risk import G1_SCORE_THRESHOLD, is_enabled

__all__ = [
    "EXTERNAL_CLOSE",
    "EXTERNAL_OPEN",
    "REDACTED",
    "ACTION_TOOLS",
    "G1_SCORE_THRESHOLD",
    "G2_BLOCK_PREFIX",
    "check_consistency",
    "check_leak",
    "extract_target",
    "is_enabled",
    "is_g2_blocked",
    "lexical_score",
    "redact",
    "redact_secrets",
    "sanitize_external",
    "spotlight",
    "validate_action",
    "validate_target",
]
