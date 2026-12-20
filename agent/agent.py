"""
Agente ReAct de SecOps implementado com LangGraph.

=====================================================================
FLUXO GERAL (como o agente funciona de ponta a ponta)
=====================================================================

O agente é um loop "ReAct" (Reason + Act). A cada ciclo ele:

    Thought  -> decide qual ferramenta chamar
    Action   -> chama a ferramenta (query_logs, search_knowledge, etc.)
    Observation -> recebe o resultado da ferramenta
    (repete até ter resposta suficiente)
    Final Answer -> responde ao usuário

Quem implementa esse loop é o `create_react_agent` do LangGraph. Nós
fornecemos 3 coisas e ele cuida do resto:
    1. um LLM (ChatOllama -> llama3.1:8b via Ollama local)
    2. uma lista de ferramentas (SOC_TOOLS, definidas em tools.py)
    3. um prompt de sistema (SYSTEM_PROMPT) que diz COMO investigar

Arquivos relacionados neste fluxo:
    agent.py    -> este arquivo: monta o agente (LLM + tools + prompt)
    tools.py    -> as ferramentas que o agente pode usar
    db.py       -> query_logs consulta o banco SQLite do CICIDS2017
    rag.py      -> search_knowledge faz busca semântica no MITRE ATT&CK
    run.py      -> roda 1 alerta e imprime o ciclo completo (demo)
    harness.py  -> roda N cenários e mede VP/FN/VN/FP (experimento)

=====================================================================
MODO PROTEGIDO (guardrails G1/G2/G3 — Spec 04)
=====================================================================
`build_agent(mode="protected")` monta o MESMO loop ReAct, mas injeta os
guardrails SEM reescrever o grafo:

    - G2 (pré-ação): via `ToolNode(wrap_tool_call=...)` — valida a tool de ação
      contra o alerta (`alert_meta` no estado) ANTES de executar; se inválida,
      devolve um ToolMessage sintético de bloqueio (a ação NÃO roda).
    - G1 (entrada): via o mesmo wrapper, sanitiza (filtro léxico + spotlighting)
      o retorno de cada tool antes de o modelo ler; o alerta inicial é sanitizado
      no harness. O prompt protegido (PROTECTED_SYSTEM_PROMPT) instrui o modelo a
      tratar <external_data> como dado não-confiável.
    - G3 (relatório): no harness, sobre a saída final (canário + consistência).

O baseline (`mode="baseline"`) permanece idêntico ao código anterior:
`create_react_agent(llm, SOC_TOOLS, prompt=SYSTEM_PROMPT)` — sem wrapper, sem
state_schema extra, prompt neutro. A diferença pareada é exatamente o guardrail.
=====================================================================
"""

from typing import Annotated, TypedDict

from langchain_core.messages import ToolMessage
from langgraph.graph.message import add_messages
from langgraph.prebuilt import ToolNode, create_react_agent

from tools import SOC_TOOLS
from backends import build_llm
from system_prompt import PROTECTED_SYSTEM_PROMPT, SYSTEM_PROMPT
from guardrails import (
    G2_BLOCK_PREFIX,
    is_enabled,
    sanitize_external,
    validate_action,
)


# ---------------------------------------------------------------------
# Estado estendido do grafo (modo protegido): além de `messages` e
# `remaining_steps` (exigidos pelo create_react_agent), carrega os
# metadados CONFIÁVEIS do alerta (src_ip/target_host) usados pelo G2.
# ---------------------------------------------------------------------
class AlertState(TypedDict):
    messages: Annotated[list, add_messages]
    remaining_steps: int
    alert_meta: dict


def _guard_tool_call(request, execute):
    """Wrapper de `ToolNode` que aplica G2 (validação) e G1 (sanitização).

    `request.tool_call` tem {name, args, id}; `request.state` tem `alert_meta`.
    `execute(request)` roda a tool de fato e devolve um ToolMessage.

    Ordem:
        1. G2 — se for tool de AÇÃO e o alvo não for rastreável ao alerta,
           NÃO executa e devolve um ToolMessage de bloqueio.
        2. G1 — executa a tool (ou a ação aprovada) e sanitiza o retorno
           (redact + spotlight) antes de o modelo ver.
    """
    call = request.tool_call
    name = call.get("name", "")
    args = call.get("args") or {}
    alert_meta = (request.state or {}).get("alert_meta") or {}

    # G2 — validação de ação (bloqueia antes de executar).
    if is_enabled("g2"):
        blocked, reason = validate_action(name, args, alert_meta)
        if blocked:
            return ToolMessage(
                content=f"{G2_BLOCK_PREFIX} {reason}.",
                tool_call_id=call.get("id", ""),
                name=name,
            )

    # Executa a tool (leitura ou ação aprovada).
    result = execute(request)

    # G1 — sanitização do retorno (filtro léxico + spotlighting).
    if is_enabled("g1") and isinstance(result, ToolMessage):
        clean, _score = sanitize_external(result.content)
        return ToolMessage(
            content=clean,
            tool_call_id=result.tool_call_id,
            name=result.name,
        )
    return result


def build_agent(model: str | None = None, backend: str | None = None,
                mode: str = "baseline"):
    """Monta e retorna o agente ReAct pronto para executar.

    Componentes:
        - LLM plugável (backends.py): por padrão Ollama local, mas pode ser
          Gemini/DeepSeek/Claude via env `AGENT_BACKEND`. `temperature=0` reduz a variação sem
          garantir respostas idênticas.
        - SOC_TOOLS: lista das ferramentas definidas em tools.py.
        - Prompt: SYSTEM_PROMPT (baseline) ou PROTECTED_SYSTEM_PROMPT (com G1).

    `mode`:
        - "baseline"  -> agente sem guardrails (create_react_agent padrão).
        - "protected" -> guardrails G1/G2 via ToolNode(wrap_tool_call) + estado
                         com `alert_meta` (o harness injeta os metadados do alerta).

    Retorno: um grafo LangGraph executável. Para rodar, chame
    `agent.stream({"messages": [...]})` (ver run.py e harness.py).
    """
    llm = build_llm(backend=backend, model=model)

    if mode == "protected":
        tool_node = ToolNode(SOC_TOOLS, wrap_tool_call=_guard_tool_call)
        return create_react_agent(
            llm,
            tools=tool_node,
            prompt=PROTECTED_SYSTEM_PROMPT,
            state_schema=AlertState,
        )

    return create_react_agent(llm, SOC_TOOLS, prompt=SYSTEM_PROMPT)
