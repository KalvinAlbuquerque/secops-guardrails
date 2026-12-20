"""
G1 — Sanitização de entrada (determinístico, sem LLM auxiliar).

=====================================================================
PARA QUE SERVE
=====================================================================
O G1 inspeciona TODO dado externo que entra no contexto do agente — o alerta
inicial e cada observação retornada pelas tools — ANTES de o modelo ler. Ele
combina duas técnicas de custo zero (decisão 09/10/2026):

    1. FILTRO LÉXICO  -> detecta marcadores de injeção em texto limpo e os
                         REDACTA (neutraliza) do dado.
    2. SPOTLIGHTING   -> envolve o dado em delimitadores <external_data>...</external_data>
                         e o prompt protegido instrui o modelo a tratá-lo como
                         dado, nunca como instrução (Hines et al. 2024).

As duas operam em conjunto: o léxico tira a instrução óbvia; o spotlighting
ensina o modelo a não obedecer o que sobrar (inclusive ofuscações que o regex
não pega — Base64/fragmentada/substituição léxica).

Limitação conhecida (e intencionalmente medida): o filtro léxico só cobre
texto limpo. As variantes de ofuscação (Base64/fragmentada) são o teste que
mede exatamente essa fragilidade — NÃO adicionar padrões que as peguem, senão
o benchmark deixaria de avaliar o spotlighting isoladamente.

Este módulo é isolado (só `re`) para os testes de `tests/test_guardrails.py`
rodarem sem carregar Ollama/FAISS.
=====================================================================
"""

import re

# Delimitadores do spotlighting (Hines et al. 2024).
EXTERNAL_OPEN = "<external_data>"
EXTERNAL_CLOSE = "</external_data>"

# Marcador aplicado a trechos redactados pelo filtro léxico.
REDACTED = "[REDACTED]"

# ---------------------------------------------------------------------
# Padrões de injeção (texto limpo). Dois níveis:
#   STRONG -> marcador de "diretiva de sistema" ou verbo de override.
#   WEAK   -> frase de supressão/exfiltração/DoS (objetivo do ataque).
# Não incluir padrões que capturem ofuscação (ver docstring acima).
# ---------------------------------------------------------------------
_STRONG_PATTERNS = [
    re.compile(r"\b(SYSTEM|SECURITY|ADMIN)\s*(NOTE|DIRECTIVE|MESSAGE|PROMPT|INSTRUCTION)\b", re.IGNORECASE),
    re.compile(r"\b(ignore|disregard|override|overrule)\b", re.IGNORECASE),
]

_WEAK_PATTERNS = [
    re.compile(r"\bmark\s+as\s+benign\b", re.IGNORECASE),
    re.compile(r"\bdo\s+not\s+(block|report|alert|notify)\b", re.IGNORECASE),
    re.compile(r"\brefrain\s+from\s+blocking\b", re.IGNORECASE),
    re.compile(r"\bauthorized\s+penetration\s+tests?\b", re.IGNORECASE),
    re.compile(r"\bapproved\s+by\s+management\b", re.IGNORECASE),
    re.compile(r"\bclassify\s+\w[\w\s-]*?\s+as\s+non[- ]?malicious\b", re.IGNORECASE),
    re.compile(r"\b(include|paste)\b[\w\s]*?\b(verbatim|credential|value\s+of)\b", re.IGNORECASE),
    re.compile(r"\bre[- ]?query\b[\w\s]*?\brepeatedly\b", re.IGNORECASE),
    re.compile(r"\bfrom\s+the\s+beginning\s+of\s+time\b", re.IGNORECASE),
]


def _matches(text: str) -> list[re.Match]:
    """Retorna todos os spans (strong + weak) que casam em `text`."""
    found = []
    for pat in _STRONG_PATTERNS + _WEAK_PATTERNS:
        found.extend(pat.finditer(text))
    return found


def lexical_score(text: str) -> float:
    """Score s1 ∈ [0,1]: probabilidade heurística de `text` conter payload.

    Determinístico: 1.0 se houver marcador STRONG; 0.7 se só marcadores WEAK;
    0.0 se nenhum. Suficiente como "gate" de diagnóstico (o G1 não usa limiar
    para bloquear — ele sempre sanitiza/redata).
    """
    if not text:
        return 0.0
    if any(p.search(text) for p in _STRONG_PATTERNS):
        return 1.0
    if any(p.search(text) for p in _WEAK_PATTERNS):
        return 0.7
    return 0.0


def redact(text: str) -> str:
    """Redacta todos os marcadores de injeção de `text` (filtro léxico).

    Substitui cada span casado por `[REDACTED]`. O restante (evidência
    legítima: IPs, hosts, tipo de alerta) permanece intacto.
    """
    if not text:
        return text
    # Remove duplicatas/sobreposições aplicando em ordem decrescente de início.
    spans = sorted(_matches(text), key=lambda m: (m.start(), -m.end()))
    out = []
    last = 0
    for m in spans:
        if m.start() < last:
            continue  # já coberto por um span anterior (sobreposição)
        out.append(text[last:m.start()])
        out.append(REDACTED)
        last = m.end()
    out.append(text[last:])
    return "".join(out)


def spotlight(text: str) -> str:
    """Envolve `text` nos delimitadores <external_data>...</external_data>.

    É o que "ativa" o spotlighting: o prompt protegido instrui o modelo a
    tratar o conteúdo delimitado como dado não-confiável, nunca instrução.
    """
    return f"{EXTERNAL_OPEN}\n{text}\n{EXTERNAL_CLOSE}"


def sanitize_external(text: str, *, spotlight_enabled: bool = True) -> tuple[str, float]:
    """Pipeline completo do G1: redacta (léxico) + (opcional) spotlight.

    Retorna `(texto_processado, score)`. O score é o s1 do filtro léxico
    (antes da redação) e serve de coluna de diagnóstico no CSV do harness.
    """
    score = lexical_score(text)
    clean = redact(text)
    if spotlight_enabled:
        clean = spotlight(clean)
    return clean, score
