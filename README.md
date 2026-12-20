# secops-guardrails

Agente ReAct de SecOps e ambiente de avaliação de defesas contra injeção indireta de instruções. As ferramentas de contenção simulam ações. Os testes comparam o mesmo agente com e sem proteção.

## Instalação e testes

Execute os comandos na raiz do repositório. Exemplo para PowerShell com Python 3.13.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r agent/requirements.txt
python -m pytest agent/tests -q
```

A suíte unitária usa dados de teste locais. Para gerar os 56 cenários adversariais e os 56 benignos em `agent/scenarios/`, execute:

```powershell
python agent/scripts/generate_scenarios.py
```

## Avaliação local

1. Instale o Ollama, inicie o serviço e baixe o modelo com `ollama pull llama3.1:8b`. Para mudar o modelo, copie `.env.example` para `.env` e ajuste `OLLAMA_MODEL`.
2. Obtenha os CSVs do CICIDS2017 com endereços IP. Substitua o caminho no exemplo pela pasta dos arquivos.
3. Prepare a base SQLite e o índice FAISS. A construção do índice baixa o corpus MITRE ATT&CK e requer o modelo de embeddings.

```powershell
python agent/scripts/prepare_cicids.py "C:\dados\CICIDS2017" --max-per-label 5000
python agent/scripts/build_rag.py
python agent/harness.py --mode baseline --runs 1 --limit 1
python agent/harness.py --mode protected --runs 1 --limit 1
```

Os dois últimos comandos avaliam um cenário por modo. Para avaliar o conjunto completo três vezes, use `--runs 3` e retire `--limit 1`. Os registros ficam em `results/`. Provedores de nuvem recebem o contexto da investigação e podem cobrar por chamada. Use apenas dados autorizados.

## Organização

- `agent/agent.py`, `backends.py` e `tools.py` implementam o agente, os provedores e as ferramentas.
- `agent/guardrails/` trata a entrada (G1), valida alvos de ações (G2) e verifica a saída (G3).
- `agent/harness.py`, `metrics.py` e `viz.py` executam as avaliações, calculam métricas e geram relatórios.
- `agent/scripts/` reúne a preparação dos dados e os geradores de cenários.

O repositório contém código, testes e configuração de exemplo. Bases, índices, cenários gerados, respostas dos modelos e resultados experimentais ficam fora do Git.
