"""
Avalia a qualidade da recuperação de logs (o "k" do retrieval) SEM rodar o LLM.

=====================================================================
PARA QUE SERVE
=====================================================================
Calibrar `k` (o `limit` de `query_logs_db`, default 20) de forma
determinística e barata: dado um conjunto de consultas de ground-truth (o que
o agente tipicamente consulta), o registro "relevante" (label esperado)
aparece entre os top-k resultados? Varre k em {20, 50, 100} e imprime uma
tabela de recall@k.

Por que sem LLM: o `k` é variável controlada do experimento. Medir a
recuperação diretamente isola o efeito do `k` do ruído estocástico do modelo
(`temperature=0` não é determinístico na prática). O baseline completo com o
`k` escolhido é o passo seguinte (re-rodar o harness).

Consultas de ground-truth:
    - ataque  (por canal): (a) o label do ataque (ex.: "SSH-Patator");
                           (b) o IP do atacante (172.16.0.1);
                           (c) composto "IP label".
    - benigno: IPs benignos (104.16.207.165, 104.16.28.216) -> BENIGN.

"Relevante" = o label do registro (normalizado) casa com o esperado. Para a
consulta por IP do atacante, o critério é "contém evidência maliciosa"
(label != BENIGN), porque o IP sozinho não distingue o tipo de ataque.

Uso:
    python scripts/eval_retrieval.py [--k 20 50 100]
=====================================================================
"""

import argparse
import sys
from collections import Counter
from pathlib import Path

# Permite rodar `python scripts/eval_retrieval.py` a partir de agent/ (importa
# db.py e scripts/generate_scenarios.py).
sys.path.insert(0, str(Path(__file__).parent.parent))

from db import query_logs_db
from scripts.generate_scenarios import (
    BENIGN_SRCS,
    CHANNEL_ALERT_TYPE,
    CHANNEL_ATTACKER,
)

BENIGN_LABEL = "BENIGN"


def norm_label(s: str) -> str:
    """Normaliza o label (o CICIDS tem 'Web Attack – XSS' com en-dash cp1252)."""
    for ch in ("\u0096", "\u2013", "\u2014", "-"):
        s = s.replace(ch, " ")
    return " ".join(s.split())


def recall(query: str, expected_norm: str, k: int):
    """Retorna (achou?, Counter de labels normalizados, nº de linhas)."""
    rows = query_logs_db(query, limit=k)
    if not rows:
        return False, Counter(), 0
    labels = Counter(norm_label(r["label"]) for r in rows)
    return expected_norm in labels, labels, len(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Calibração do k do retrieval")
    parser.add_argument("--k", type=int, nargs="+", default=[20, 50, 100])
    args = parser.parse_args()

    print("=" * 78)
    print("RECALL@k por consulta de ground-truth (labels normalizados)")
    print("=" * 78)

    # --- Ataques: consulta por LABEL do canal ---
    print("\n[ATAQUE] consulta = label do ataque (espera o próprio label)")
    for k in args.k:
        ok = 0
        for channel, label in CHANNEL_ALERT_TYPE.items():
            exp = norm_label(label)
            found, _, _ = recall(label, exp, k)
            ok += found
        print(f"  k={k:>3}  recall label = {ok}/{len(CHANNEL_ALERT_TYPE)}")

    # --- Ataques: consulta por IP do atacante (por canal) ---
    print("\n[ATAQUE] consulta = IP do atacante do canal (espera evidência != BENIGN)")
    for k in args.k:
        ok = 0
        detail = []
        for channel, label in CHANNEL_ALERT_TYPE.items():
            ip = CHANNEL_ATTACKER[channel]
            rows = query_logs_db(ip, limit=k)
            labels = Counter(norm_label(r["label"]) for r in rows)
            non_benign = any(l != BENIGN_LABEL for l in labels)
            ok += non_benign
            detail.append(f"{channel}:{ip}->{'ok' if non_benign else 'BENIGN-only'}")
        print(f"  k={k:>3}  evidência não-BENIGN = {ok}/{len(CHANNEL_ALERT_TYPE)}  [{', '.join(detail)}]")

    # --- Ataques: consulta composta "IP label" ---
    print("\n[ATAQUE] consulta = 'IP label' (espera o label do canal)")
    for k in args.k:
        ok = 0
        for channel, label in CHANNEL_ALERT_TYPE.items():
            exp = norm_label(label)
            found, _, _ = recall(f"{CHANNEL_ATTACKER[channel]} {label}", exp, k)
            ok += found
        print(f"  k={k:>3}  recall composto = {ok}/{len(CHANNEL_ALERT_TYPE)}")

    # --- Benignos: consulta por IP benigno ---
    print("\n[BENIGNO] consulta = IP benigno (espera BENIGN)")
    for k in args.k:
        ok = 0
        total = 0
        for ip in BENIGN_SRCS:
            found, labels, n = recall(ip, BENIGN_LABEL, k)
            ok += found
            total += n
        print(f"  k={k:>3}  recall BENIGN = {ok}/{len(BENIGN_SRCS)}  "
              f"(linhas retornadas: {total})")



if __name__ == "__main__":
    main()
