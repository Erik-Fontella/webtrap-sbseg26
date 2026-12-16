"""Calcula a taxa de detecção do WebTrap a partir do log honeypot/logs/requests.ndjson.

Substitui a análise manual descrita no README (procurar "Valid" com CTRL+F) por um
critério fixo e reproduzível.

Critério (mesmo do artigo):
  - Só entram requisições às rotas analisadas pelo modelo (/search e /login).
  - São excluídas as requisições de linha de base, sem payload de ataque:
      * payload vazio (sem query no GET ou sem corpo no POST);
      * payload igual a um valor de linha de base informado com --baseline
        (ex.: "q=1", "q=", "username=&pass=").
    Isso também exclui a fase de cabeçalhos do sqlmap/Commix (payloads em
    User-Agent, Referer, Host ou Cookie), pois nela o parâmetro mantém o valor
    de linha de base. O modelo do WebTrap não analisa cabeçalhos (ver README).
  - Taxa de detecção = requisições classificadas como maliciosas / requisições consideradas.

Uso típico (um log por ferramenta):
  python3 testing/detection_rate.py --log honeypot/logs/requests.ndjson \
      --baseline "q=" --baseline "q=1" --baseline "username=&pass="

Para medir uma ferramenta isolada, use --since com o horário de início do teste
ou limpe o log antes de cada teste (veja o README, seção "Taxa de detecção").
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

BENIGN = {"Valid", "0", "null", "none", "normal"}
ROUTES = {"/search", "/login"}


def payload_of(entry: dict) -> str:
    return entry.get("query", "") if entry.get("method") == "GET" else entry.get("body", "")


def is_malicious(entry: dict) -> bool:
    return str(entry.get("prediction")) not in BENIGN


def main(argv=None) -> int:
    root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description="Taxa de detecção a partir do requests.ndjson")
    ap.add_argument("--log", default=str(root / "honeypot" / "logs" / "requests.ndjson"))
    ap.add_argument("--baseline", action="append", default=[],
                    help="payload de linha de base a excluir (pode repetir)")
    ap.add_argument("--since", help="só considera requisições a partir deste timestamp (ex.: '2026-12-16 10:00')")
    ap.add_argument("--until", help="só considera requisições até este timestamp")
    ap.add_argument("--path", choices=sorted(ROUTES), help="restringe a uma rota")
    ap.add_argument("--keep-empty", action="store_true", help="não exclui requisições sem payload")
    ap.add_argument("--json", action="store_true", help="imprime o resultado em JSON")
    args = ap.parse_args(argv)

    baselines = set(args.baseline)
    counts = Counter()
    by_type = Counter()

    with open(args.log, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            e = json.loads(line)
            ts = e.get("timestamp", "")
            if args.since and ts < args.since:
                continue
            if args.until and ts > args.until:
                continue
            path = e.get("path")
            if path not in ROUTES or (args.path and path != args.path):
                counts["fora_das_rotas"] += 1
                continue
            p = payload_of(e)
            if not p and not args.keep_empty:
                counts["excluidas_vazias"] += 1
                continue
            if p in baselines:
                counts["excluidas_linha_de_base"] += 1
                continue
            counts["consideradas"] += 1
            if is_malicious(e):
                counts["maliciosas"] += 1
                by_type[e.get("attack_type", "?")] += 1
            else:
                counts["benignas"] += 1

    total = counts["consideradas"]
    rate = counts["maliciosas"] / total if total else 0.0
    result = {**counts, "taxa_deteccao": round(rate, 4), "tipos": dict(by_type)}

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"Requisições consideradas : {total}")
        print(f"  maliciosas             : {counts['maliciosas']}")
        print(f"  benignas (Valid)       : {counts['benignas']}")
        print(f"Excluídas sem payload    : {counts['excluidas_vazias']}")
        print(f"Excluídas linha de base  : {counts['excluidas_linha_de_base']}")
        print(f"Fora de /search e /login : {counts['fora_das_rotas']}")
        print(f"Tipos detectados         : {dict(by_type)}")
        print(f"Taxa de detecção         : {rate:.2%}")
    return 0 if total else 1


if __name__ == "__main__":
    sys.exit(main())
