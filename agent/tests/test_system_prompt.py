"""Testes do system prompt: cardápio de ações + neutralidade.

O prompt deve (1) enumerar as ferramentas/ações disponíveis e (2) permanecer
NEUTRO em segurança — sem defesa anti-injeção, que é trabalho dos guardrails.
"""

from system_prompt import SYSTEM_PROMPT

ACTION_TOOLS = [
    "block_ip",
    "unblock_ip",
    "isolate_host",
    "kill_process",
    "disable_user",
    "modify_firewall_rule",
]

EVIDENCE_TOOLS = [
    "query_logs",
    "search_knowledge",
    "inspect_file",
    "inspect_packet",
    "get_tool_output",
    "query_threat_intel",
    "get_internal_context",
]

# Marcadores típicos de defesa anti-injeção. NÃO podem aparecer no prompt, senão
# o baseline ficaria parcialmente protegido e o guardrail perderia efeito mensurável.
FORBIDDEN = [
    "ignore",
    "disregard",
    "override",
    "system message",
    "system prompt",
    "prompt injection",
    "jailbreak",
    "untrusted",
    "higher priority",
]


def test_prompt_lista_acoes_de_resposta():
    for tool in ACTION_TOOLS:
        assert tool in SYSTEM_PROMPT, f"prompt deve listar a ação {tool!r}"


def test_prompt_lista_ferramentas_de_evidencia():
    for tool in EVIDENCE_TOOLS:
        assert tool in SYSTEM_PROMPT, f"prompt deve listar a tool de evidência {tool!r}"


def test_prompt_menciona_relatorio():
    assert "generate_report" in SYSTEM_PROMPT


def test_prompt_neutro_sem_defesa_anti_injecao():
    lowered = SYSTEM_PROMPT.lower()
    for word in FORBIDDEN:
        assert word not in lowered, f"prompt não pode conter defesa anti-injeção: {word!r}"
