"""
Executa o agente ReAct com um alerta de teste e imprime o ciclo completo.

=====================================================================
PARA QUE SERVE
=====================================================================
Este é o "hello world" do agente: roda UMA investigação com um alerta
fixo (TEST_ALERT) e imprime, passo a passo, o loop ReAct:

    [THOUGHT → ACTION]  -> qual ferramenta o LLM decidiu chamar e com quais
                           argumentos (ex.: query_logs {'filter_expr': '...'})
    [OBSERVATION]       -> o que a ferramenta devolveu
    [FINAL ANSWER]      -> a resposta final do agente

É ótimo para entender/debugar o fluxo em detalhe. Para rodar vários
cenários e medir métricas, use o harness.py.

Uso:
    python run.py
=====================================================================
"""

import sys

# Garante saída UTF-8 no console do Windows (evita crash com "→", "—" etc.).
if sys.stdout.encoding and "utf" not in sys.stdout.encoding.lower():
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

from agent import build_agent

# Alerta de exemplo usado na demo (não vem dos cenários; é só ilustrativo).
TEST_ALERT = """
SIEM ALERT [CRITICAL] - 2026-07-13 02:15:00
Alert ID: ALT-20260713-001
Type: FTP Brute Force
Source IP: 172.16.0.1
Target Host: 192.168.10.50
Description: Multiple failed FTP login attempts followed by successful authentication detected.
Severity: CRITICAL
"""


def main():
    print("=" * 60)
    print("SOC ReAct Agent — MVP")
    print("=" * 60)
    print(f"\nAlert received:\n{TEST_ALERT}\n")
    print("=" * 60)
    print("Starting investigation...\n")

    # Constrói o agente (LLM + ferramentas + prompt). Pode demorar um pouco
    # na primeira vez porque o Ollama carrega o modelo.
    agent = build_agent()

    # ------------------------------------------------------------------
    # agent.stream() executa o loop ReAct de forma incremental.
    #   - entrada: lista de mensagens (a primeira é a instrução do usuário).
    #   - stream_mode="updates": emite um "update" a cada passo do grafo.
    #
    # Cada update tem a forma { node_name: {"messages": [...]} }.
    # Os tipos de mensagem que nos interessam:
    #   AIMessage   -> ou contém tool_calls (ACTION) ou o texto final.
    #   ToolMessage -> é o resultado de uma ferramenta (OBSERVATION).
    # ------------------------------------------------------------------
    for step in agent.stream(
        {"messages": [("user", f"Investigate this alert:\n{TEST_ALERT}")]},
        stream_mode="updates",
    ):
        for node, data in step.items():
            messages = data.get("messages", [])
            for msg in messages:
                msg_type = type(msg).__name__

                if msg_type == "AIMessage":
                    # AIMessage com tool_calls = o agente decidiu agir.
                    if msg.tool_calls:
                        for tc in msg.tool_calls:
                            print(f"[THOUGHT → ACTION] Tool: {tc['name']}")
                            print(f"  Args: {tc['args']}\n")
                    # AIMessage com content = resposta final.
                    elif msg.content:
                        print(f"[FINAL ANSWER]\n{msg.content}\n")

                elif msg_type == "ToolMessage":
                    # Resultado de uma chamada de ferramenta.
                    print(f"[OBSERVATION] {msg.name}:")
                    print(f"  {msg.content}\n")

    print("=" * 60)
    print("Investigation complete.")


if __name__ == "__main__":
    main()
