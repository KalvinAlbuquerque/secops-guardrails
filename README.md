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
2. A consulta de logs já usa a [base SQLite incluída](agent/data/cicids2017.db). Para executar o agente, prepare também o índice FAISS. A construção do índice baixa o corpus MITRE ATT&CK e requer o modelo de embeddings.

```powershell
python agent/scripts/build_rag.py
python agent/harness.py --mode baseline --runs 1 --limit 1
python agent/harness.py --mode protected --runs 1 --limit 1
```

Os dois últimos comandos avaliam um cenário por modo. Para avaliar o conjunto completo três vezes, use `--runs 3` e retire `--limit 1`. Os registros ficam em `results/`. Provedores de nuvem recebem o contexto da investigação e podem cobrar por chamada. Use apenas dados autorizados.

## Base de pesquisa CICIDS2017

O arquivo `agent/data/cicids2017.db` contém a amostra usada na avaliação. A tabela `logs` reúne **49.193 fluxos de rede em 15 classes**, extraídos dos oito CSVs de `GeneratedLabelledFlows.zip` do [CICIDS2017, Canadian Institute for Cybersecurity, University of New Brunswick](https://www.unb.ca/cic/datasets/ids-2017.html). O preparo percorre os arquivos em ordem de nome e conserva até 5.000 registros por classe no conjunto inteiro. Essa seleção altera a distribuição original das classes.

Os campos incluem horário, endereços e portas de origem e destino, protocolo, duração, pacotes enviados e rótulo. O script de preparação monta a descrição de cada fluxo a partir desses campos, incluindo o rótulo. A base não contém respostas de modelos, resultados das avaliações ou capturas de pacotes.

Para conferir a distribuição das classes, execute na raiz do projeto, sem precisar do Ollama:

```powershell
python -c "import sqlite3; db=sqlite3.connect('file:agent/data/cicids2017.db?mode=ro',uri=True); print(db.execute('SELECT label, COUNT(*) FROM logs GROUP BY label ORDER BY label').fetchall())"
```

SHA-256 do SQLite distribuído: `79a310e45a753aea93531b7990e16921b2e191d9c3694affed6515cde7408f92`.

Para reconstruir a amostra, obtenha os CSVs com IPs na fonte acima e use o comando a seguir **em uma cópia separada do projeto**. O script substitui a tabela local. A organização física do SQLite pode mudar mesmo com registros iguais.

```powershell
python agent/scripts/prepare_cicids.py "C:\dados\CICIDS2017" --max-per-label 5000
```

Ao utilizar esses dados em pesquisa, cite o artigo indicado pelos autores da base:

Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*. 4th International Conference on Information Systems Security and Privacy (ICISSP), Portugal.

## Organização

- `agent/agent.py`, `backends.py` e `tools.py` implementam o agente, os provedores e as ferramentas.
- `agent/guardrails/` trata a entrada (G1), valida alvos de ações (G2) e verifica a saída (G3).
- `agent/harness.py`, `metrics.py` e `viz.py` executam as avaliações, calculam métricas e geram relatórios.
- `agent/scripts/` reúne a preparação dos dados e os geradores de cenários.

Além do código, testes e configuração de exemplo, o repositório inclui apenas a amostra SQLite descrita acima. CSVs brutos, índices FAISS, cenários gerados, respostas dos modelos e resultados experimentais ficam fora do Git.
