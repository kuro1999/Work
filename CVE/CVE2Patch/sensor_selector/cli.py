"""Orchestrazione del Sensor Selector: una riga per CVE, un solo CSV."""
from __future__ import annotations

import argparse
import csv
import re
from collections import Counter
from pathlib import Path

from .utils import POC_API_BUDGET_DEFAULT, csv_items, default_input, write_csv
from .cache import RuleCache, VulhubCache, PocCache
from .rules import inspect_rule
from .vulhub import inspect_vulhub
from .poc import gather_pocs
from .selection import select_cve


def main():
    parser = argparse.ArgumentParser(description="CVE2Patch: osservabilita' delle CVE con Falco")
    parser.add_argument("--input", type=Path, default=None,
                        help="Dataset CSV gia' selezionato (default: output/initial_pool.csv)")
    parser.add_argument("--output", type=Path, default=None,
                        help="Unico CSV di risultato (default: sensor_matrix.csv)")
    parser.add_argument("--cache-dir", type=Path, default=None,
                        help="Cache dei file YAML Falco")
    parser.add_argument("--vulhub-cache-dir", type=Path, default=None,
                        help="Cache dei README referenziati")
    parser.add_argument("--offline", action="store_true",
                        help="Legge solo le fonti gia' in cache")
    parser.add_argument("--refresh", action="store_true",
                        help="Aggiorna le fonti da remoto")
    parser.add_argument("--include-poc", action="store_true",
                        help="Analisi statica facoltativa dei PoC nei casi irrisolti")
    parser.add_argument("--poc-api-budget", type=int, default=POC_API_BUDGET_DEFAULT,
                        help="Numero massimo di richieste GitHub API per i PoC")
    args = parser.parse_args()
    if args.offline and args.refresh:
        parser.error("--offline e --refresh sono incompatibili")
    if args.poc_api_budget < 0:
        parser.error("--poc-api-budget non puo' essere negativo")

    try:
        input_file = (args.input or default_input()).expanduser().resolve()
        with input_file.open("r", newline="", encoding="utf-8-sig") as file:
            reader = csv.DictReader(file)
            required = {"cve_id", "description"}
            missing = required - set(reader.fieldnames or [])
            if missing:
                raise ValueError("Colonne mancanti: " + ", ".join(sorted(missing)))
            rows = list(reader)
        if not rows:
            raise ValueError("Dataset vuoto")
        ids = [row.get("cve_id") or "" for row in rows]
        if any(not re.fullmatch(r"CVE-\d{4}-\d{4,}", value) for value in ids):
            raise ValueError("Identificatori CVE non validi")
        if len(set(ids)) != len(ids):
            raise ValueError("Identificatori CVE duplicati")
        output = (args.output or input_file.parent / "sensor_matrix.csv").expanduser().resolve()
        if output == input_file:
            raise ValueError("Il CSV di output non puo' coincidere con il CSV di input")
    except (OSError, ValueError, csv.Error) as exc:
        parser.error(str(exc))

    output_dir = input_file.parent
    rule_cache = RuleCache(args.cache_dir or output_dir / "sensor_rule_cache",
                           offline=args.offline, refresh=args.refresh)
    readme_cache = VulhubCache(args.vulhub_cache_dir or output_dir / "sensor_vulhub_cache",
                               offline=args.offline, refresh=args.refresh)

    # Deduplicazione dei download, mai delle CVE.
    rule_urls = sorted({url for row in rows
                        for url in csv_items(row.get("falco_rule_urls")) if url})
    readme_paths = sorted({path for row in rows
                          for path in csv_items(row.get("vulhub_paths")) if path})
    print(f"CVE da analizzare: {len(rows)}")
    rule_cache.prefetch(rule_urls)
    readme_cache.prefetch(readme_paths)

    poc_cache = (
        PocCache(output_dir / "sensor_poc_cache", offline=args.offline,
                 refresh=args.refresh, api_budget=args.poc_api_budget)
        if args.include_poc else None
    )

    matrix = []
    for row in rows:
        cve_id = row["cve_id"]
        urls = csv_items(row.get("falco_rule_urls"))
        names = csv_items(row.get("falco_rules"))
        rules = [
            inspect_rule(url, names[index] if index < len(names) else "", rule_cache)
            for index, url in enumerate(urls) if url
        ]
        readmes = [inspect_vulhub(cve_id, path, readme_cache)
                   for path in csv_items(row.get("vulhub_paths")) if path]

        result = select_cve(row, rules, readmes)
        if poc_cache is not None and result["stato"] != "candidato":
            pocs = gather_pocs(cve_id, row, poc_cache)
            result = select_cve(row, rules, readmes, pocs)
        matrix.append(result)

    # Unica esportazione: i risultati dettagliati restano in memoria.
    write_csv(output, matrix)
    print(f"CSV generato: {output}")
    for status, count in sorted(Counter(row["stato"] for row in matrix).items()):
        print(f"  {status}: {count}")
    if any(cache.stats["fetch_error"] or cache.stats["cache_miss"]
           for cache in (rule_cache, readme_cache)):
        print("ATTENZIONE: alcune fonti non sono disponibili; consultare la colonna nota.")
    if poc_cache is not None:
        print(f"Richieste API PoC: {poc_cache.api_used}/{poc_cache.api_budget}")
