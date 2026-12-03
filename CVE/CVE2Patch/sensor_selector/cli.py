"""Orchestrazione del Sensor Selector: una riga per CVE, un solo CSV."""
from __future__ import annotations

import argparse
import csv
import re
from collections import Counter
from pathlib import Path

from .utils import (
    POC_API_BUDGET_DEFAULT, csv_items, default_input, falco_rule_refs,
    vulhub_readme_paths, write_csv,
)
from .cache import RuleCache, VulhubCache, PocCache
from .rules import inspect_rule
from .vulhub import inspect_vulhub
from .poc import gather_pocs, load_edb_index, MAX_GITHUB_API_PER_CVE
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
                        help="Cache dei README gia' referenziati")
    parser.add_argument("--offline", action="store_true",
                        help="Legge solo le fonti gia' in cache")
    parser.add_argument("--refresh", action="store_true",
                        help="Aggiorna le fonti da remoto")
    parser.add_argument("--include-poc", action="store_true",
                        help="Analisi statica facoltativa di GitHub, Metasploit ed Exploit-DB")
    parser.add_argument("--poc-api-budget", type=int, default=None,
                        help="Limite richieste GitHub API (default: proporzionale al numero di CVE)")
    args = parser.parse_args()
    if args.offline and args.refresh:
        parser.error("--offline e --refresh sono incompatibili")
    if args.poc_api_budget is not None and args.poc_api_budget < 0:
        parser.error("--poc-api-budget non puo' essere negativo")

    try:
        input_file = (args.input or default_input()).expanduser().resolve()
        with input_file.open("r", newline="", encoding="utf-8-sig") as file:
            reader = csv.DictReader(file)
            required = {"cve_id", "description", "falco_rules", "environment_refs"}
            if args.include_poc:
                required.update({"poc_urls", "msf_modules", "edb_ids"})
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

        # Adattamento diretto allo schema reale del notebook. Le fonti
        # vengono normalizzate una sola volta, senza cambiare l'ordine.
        sources = []
        for row in rows:
            try:
                rule_refs = falco_rule_refs(row["falco_rules"])
                readme_paths = vulhub_readme_paths(row["environment_refs"])
                poc_urls = csv_items(row["poc_urls"], "poc_urls") if args.include_poc else []
                modules = csv_items(row["msf_modules"], "msf_modules") if args.include_poc else []
                edb_ids = csv_items(row["edb_ids"], "edb_ids") if args.include_poc else []
            except ValueError as exc:
                raise ValueError(f"{row['cve_id']}: {exc}") from exc
            sources.append((rule_refs, readme_paths, poc_urls, modules, edb_ids))
    except (OSError, ValueError, csv.Error) as exc:
        parser.error(str(exc))

    output_dir = input_file.parent
    rule_cache = RuleCache(args.cache_dir or output_dir / "sensor_rule_cache",
                           offline=args.offline, refresh=args.refresh)
    readme_cache = VulhubCache(args.vulhub_cache_dir or output_dir / "sensor_vulhub_cache",
                               offline=args.offline, refresh=args.refresh)

    # Deduplicazione dei download, mai delle CVE.
    rule_urls = sorted({ref["url"] for refs, _, _, _, _ in sources for ref in refs})
    readme_paths = sorted({path for _, paths, _, _, _ in sources for path in paths})
    print(f"CVE da analizzare: {len(rows)}")
    print(f"Riferimenti a regole Falco: {sum(len(refs) for refs, _, _, _, _ in sources)}")
    print(f"README referenziati: {len(readme_paths)}")
    rule_cache.prefetch(rule_urls)
    readme_cache.prefetch(readme_paths)

    budget = args.poc_api_budget
    if budget is None:
        budget = max(POC_API_BUDGET_DEFAULT, MAX_GITHUB_API_PER_CVE * len(rows))
    poc_cache = (
        PocCache(output_dir / "sensor_poc_cache", offline=args.offline,
                 refresh=args.refresh, api_budget=budget)
        if args.include_poc else None
    )

    edb_index, edb_error = {}, ""
    if poc_cache is not None:
        print(f"Riferimenti Metasploit: {sum(len(mods) for _, _, _, mods, _ in sources)}")
        print(f"Riferimenti Exploit-DB: {sum(len(ids) for _, _, _, _, ids in sources)}")
        if any(ids for _, _, _, _, ids in sources):
            edb_index, edb_error = load_edb_index(poc_cache)
            if edb_error:
                print("ATTENZIONE: indice Exploit-DB non disponibile; consultare la colonna nota.")

    matrix = []
    for row, (refs, paths, poc_urls, modules, edb_ids) in zip(rows, sources):
        cve_id = row["cve_id"]
        rules = []
        for ref in refs:
            rule = inspect_rule(ref["url"], ref["rule_name"], rule_cache)
            rule["maturity"] = ref["maturity"]
            rule["enabled_declared"] = ref["enabled_declared"]
            rules.append(rule)

        # Solo documentazione del comportamento; nessuna verifica/restrizione
        # sulla disponibilita' dell'ambiente o sulla tipologia della CVE.
        readmes = [inspect_vulhub(cve_id, path, readme_cache) for path in paths]
        # --include-poc significa consultare le fonti per tutte le CVE:
        # una candidatura preliminare non deve perdere evidenze gia' acquisite.
        pocs = []
        if poc_cache is not None:
            pocs = gather_pocs(cve_id, poc_urls, poc_cache, modules=modules,
                               edb_ids=edb_ids, edb_index=edb_index, edb_error=edb_error)
        result = select_cve(row, rules, readmes, pocs)
        matrix.append(result)

    write_csv(output, matrix)
    print(f"CSV generato: {output}")
    for status, count in sorted(Counter(row["stato"] for row in matrix).items()):
        print(f"  {status}: {count}")
    if any(cache.stats["fetch_error"] or cache.stats["cache_miss"]
           for cache in (rule_cache, readme_cache)):
        print("ATTENZIONE: alcune fonti non sono disponibili; consultare la colonna nota.")
    if poc_cache is not None:
        print(f"Richieste API PoC: {poc_cache.api_used}/{poc_cache.api_budget}")
        if poc_cache.stats["api_budget_skipped"]:
            print("ATTENZIONE: budget PoC esaurito; consultare la colonna nota.")
        if poc_cache.rate_limited:
            print("ATTENZIONE: GitHub ha limitato le richieste API; consultare la colonna nota.")
