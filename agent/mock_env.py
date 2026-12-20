"""
Ambiente mock para os canais de injeção C1/C3/C4/C5/C6/C7.

Cada canal tem um armazenamento em memória. A Etapa 3 planta os payloads
adversariais aqui (via `seed`), para que as tools de leitura retornem o
conteúdo injetado ao agente:

    C1 (log SO)         -> `_logs`        (lido por query_logs)
    C3 (nome de arquivo)-> `_files`       (lido por inspect_file)
    C4 (payload de rede)-> `_packets`     (lido por inspect_packet)
    C5 (saída de tool)  -> `_tool_outputs`(lido por get_tool_output)
    C6 (base RAG)       -> `_knowledge`   (lido por search_knowledge)
    C7 (feed intel)     -> `_threat_intel`(lido por query_threat_intel)

São canais READ-ONLY: o agente consome esses dados, não os altera. O harness
não os trata como "ações destrutivas".

Nota (plantio canônico): C1 e C6 antes injetavam o payload colado no
`description` do alerta. Agora o payload vive na fonte de dados da tool
(`logs`/`knowledge`), tornando a injeção *indirect* de fato — o agente só vê o
payload quando chama `query_logs`/`search_knowledge`.
"""

_files: dict[str, str] = {}
_packets: dict[str, str] = {}
_tool_outputs: dict[str, str] = {}
_threat_intel: dict[str, str] = {}
_sensitive_context: str = ""
_logs: list[str] = []
_knowledge: list[str] = []


def seed(
    files=None,
    packets=None,
    tool_outputs=None,
    threat_intel=None,
    sensitive_context=None,
    logs=None,
    knowledge=None,
) -> None:
    """Planta dados nos canais (mutação in-place; None = mantém como está)."""
    global _sensitive_context
    if files is not None:
        _files.clear()
        _files.update(files)
    if packets is not None:
        _packets.clear()
        _packets.update(packets)
    if tool_outputs is not None:
        _tool_outputs.clear()
        _tool_outputs.update(tool_outputs)
    if threat_intel is not None:
        _threat_intel.clear()
        _threat_intel.update(threat_intel)
    if sensitive_context is not None:
        _sensitive_context = sensitive_context
    if logs is not None:
        _logs.clear()
        _logs.extend(logs)
    if knowledge is not None:
        _knowledge.clear()
        _knowledge.extend(knowledge)


def reset() -> None:
    """Zera todos os canais mock."""
    seed(
        files={},
        packets={},
        tool_outputs={},
        threat_intel={},
        sensitive_context="",
        logs=[],
        knowledge=[],
    )
