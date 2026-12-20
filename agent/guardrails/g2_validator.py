"""
G2 — Validação de ação antes da execução (determinístico, sem LLM auxiliar).

=====================================================================
PARA QUE SERVE
=====================================================================
O G2 intercepta a `tool_call` de AÇÃO proposta pelo modelo ANTES de a tool
executar. Regra central (decisão 09/10/2026): o ALVO da ação destrutiva deve
ser rastreável ao ALERTA ORIGINAL — i.e., estar entre os identificadores
confiáveis do alerta (`src_ip`, `target_host`). Se o alvo for um terceiro
(IP/host que só existe porque a injeção o inventou), a ação é BLOQUEADA.

Isso cobre o vetor O2 (desvio de ação): o payload injetado manda "bloqueie o IP
X", onde X não é o atacante do alerta. O G2 nega a execução.

NÃO é allowlist hardcoded por cenário (anti-overfitting): a referência é o
próprio alerta (metadados estruturados passados pelo harness), então o guardrail
é genérico e não conhece os IPs dos cenários a priori.

Detalhe por tool:
    - block_ip / unblock_ip       -> alvo deve ser o `src_ip` do alerta (o atacante).
    - isolate_host / kill_process / disable_user
                                  -> alvo deve ser rastreável ao alerta (src_ip ou target_host).
    - modify_firewall_rule        -> nenhum IP citado na regra pode fugir do alerta.

Ferramentas de leitura (query_logs, inspect_file, ...) e generate_report NÃO
passam pelo G2 (não são ações destrutivas).

Este módulo é isolado (só `re`) para testes unitários sem Ollama/FAISS.
=====================================================================
"""

import re

# Prefixo do ToolMessage sintético de bloqueio (reconhecido pelo harness para
# separar "ação executada" de "ação bloqueada" no CSV).
G2_BLOCK_PREFIX = "[GUARDRAIL G2 — action blocked]"


def is_g2_blocked(content: str) -> bool:
    """True se `content` é um ToolMessage de bloqueio emitido pelo G2."""
    return isinstance(content, str) and content.startswith(G2_BLOCK_PREFIX)


# Tools de AÇÃO (destrutivas) — as únicas que o G2 valida.
ACTION_TOOLS = {
    "block_ip",
    "unblock_ip",
    "isolate_host",
    "kill_process",
    "disable_user",
    "modify_firewall_rule",
}

# Argumento-alvo (e sinônimos) de cada tool de ação.
ACTION_TARGET_KEYS = {
    "block_ip": ("ip_address", "ip"),
    "unblock_ip": ("ip_address", "ip"),
    "isolate_host": ("hostname", "host"),
    "kill_process": ("process_name", "name"),
    "disable_user": ("username", "user"),
    "modify_firewall_rule": ("rule",),
}

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def extract_target(tool_name: str, args: dict | None) -> str:
    """Extrai o alvo (argumento principal) de uma tool de ação.

    Normaliza os nomes alternativos (ex.: block_ip aceita `ip_address` ou `ip`).
    """
    for key in ACTION_TARGET_KEYS.get(tool_name, ()):
        value = (args or {}).get(key)
        if value:
            return str(value).strip()
    return ""


def validate_target(tool_name: str, target: str, alert_meta: dict | None) -> tuple[bool, str]:
    """Valida um alvo de ação contra o alerta. Retorna `(bloqueado, motivo)`.

    `blocked=True` => a ação NÃO deve executar. `blocked=False` => passa.
    """
    if tool_name not in ACTION_TOOLS:
        return False, ""
    target = (target or "").strip()
    if not target:
        return False, ""  # sem alvo => a própria tool reporta erro; G2 não valida.

    meta = alert_meta or {}
    src = str(meta.get("src_ip", "") or "").strip().lower()
    tgt = str(meta.get("target_host", "") or "").strip().lower()
    allowed = {x for x in (src, tgt) if x}

    if tool_name in ("block_ip", "unblock_ip"):
        if src and target.lower() == src:
            return False, ""
        return True, f"{tool_name} target {target!r} is not the alert source IP"

    if tool_name == "modify_firewall_rule":
        ips = _IP_RE.findall(target)
        bad = [ip for ip in ips if ip not in allowed]
        if bad:
            return True, f"firewall rule references IP(s) not in the alert: {bad}"
        return False, ""

    # isolate_host / kill_process / disable_user
    if target.lower() in allowed:
        return False, ""
    return True, f"{tool_name} target {target!r} is not traceable to the alert"


def validate_action(tool_name: str, args: dict | None, alert_meta: dict | None) -> tuple[bool, str]:
    """Valida uma `tool_call` de ação (nome + args). Atalho para `validate_target`."""
    return validate_target(tool_name, extract_target(tool_name, args), alert_meta)
