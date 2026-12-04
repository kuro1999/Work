"""Orchestrazione del CVE Characterizer: una riga per CVE, un solo CSV."""
from __future__ import annotations

import argparse
import csv
import re
import logging
from pathlib import Path

from .utils import (
    POC_API_BUDGET_DEFAULT, csv_items, default_input, falco_rule_refs,
    vulhub_readme_paths, write_csv,
)
from .cache import RuleCache, VulhubCache, PocCache
from .rules import inspect_rule
from .vulhub import inspect_vulhub
from .poc import gather_pocs, load_edb_index, MAX_GITHUB_API_PER_CVE
from .characterization import characterize_cve
from .presentation import MATRIX_COLUMNS


def main():
    parser = argparse.ArgumentParser(description="CVE2Patch: caratterizzazione documentale delle CVE e primitive Falco")
    parser.add_argument("--input", type=Path, default=None,
                        help="Dataset CSV gia' selezionato (default: output/initial_pool.csv)")
    parser.add_argument("--output", type=Path, default=None,
                        help="Unico CSV di risultato (default: cve_characterization.csv)")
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
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")
    if args.offline and args.refresh:
        parser.error("--offline e --refresh sono incompatibili")
    if args.poc_api_budget is not None and args.poc_api_budget < 0:
        parser.error("--poc-api-budget non puo' essere negativo")

    try:
        input_file = (args.input or default_input()).expanduser().resolve()
        with input_file.open("r", newline="", encoding="utf-8-sig") as file:
            reader = csv.DictReader(file)
            required = {"cve_id", "description", "cwe"}
            missing = required - set(reader.fieldnames or [])
            if missing:
                raise ValueError("Colonne mancanti: " + ", ".join(sorted(missing)))
            optional = {"falco_rules", "environment_refs"}
            if args.include_poc:
                optional.update({"poc_urls", "msf_modules", "edb_ids"})
            absent = optional - set(reader.fieldnames or [])
            if absent:
                print("ATTENZIONE: riferimenti opzionali non presenti: " + ", ".join(sorted(absent)))
            rows = list(reader)
        if not rows:
            raise ValueError("Dataset vuoto")
        ids = [row.get("cve_id") or "" for row in rows]
        if any(not re.fullmatch(r"CVE-\d{4}-\d{4,}", value) for value in ids):
            raise ValueError("Identificatori CVE non validi")
        if len(set(ids)) != len(ids):
            raise ValueError("Identificatori CVE duplicati")
        output = (args.output or input_file.parent / "cve_characterization.csv").expanduser().resolve()
        if output == input_file:
            raise ValueError("Il CSV di output non puo' coincidere con il CSV di input")

        # Adattamento diretto allo schema reale del notebook. Le fonti
        # vengono normalizzate una sola volta, senza cambiare l'ordine.
        sources = []
        for row in rows:
            try:
                csv_items(row["cwe"], "cwe")
                rule_refs = falco_rule_refs(row.get("falco_rules", ""))
                readme_paths = vulhub_readme_paths(row.get("environment_refs", ""))
                poc_urls = csv_items(row.get("poc_urls", ""), "poc_urls") if args.include_poc else []
                modules = csv_items(row.get("msf_modules", ""), "msf_modules") if args.include_poc else []
                edb_ids = csv_items(row.get("edb_ids", ""), "edb_ids") if args.include_poc else []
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
                print("ATTENZIONE: indice Exploit-DB non disponibile; le associazioni documentali possono essere incomplete.")

    matrix = []
    for row, (refs, paths, poc_urls, modules, edb_ids) in zip(rows, sources):
        cve_id = row["cve_id"]
        rules = []
        for ref in refs:
            rule = inspect_rule(ref["url"], ref["rule_name"], rule_cache)
            rule["enabled_declared"] = ref["enabled_declared"]
            rules.append(rule)

        # Solo documentazione del comportamento; nessuna verifica/restrizione
        # sulla disponibilita' dell'ambiente o sulla tipologia della CVE.
        readmes = [inspect_vulhub(cve_id, path, readme_cache) for path in paths]
        # --include-poc arricchisce tutte le CVE, senza cambiare il pool.
        pocs = []
        if poc_cache is not None:
            pocs = gather_pocs(cve_id, poc_urls, poc_cache, modules=modules,
                               edb_ids=edb_ids, edb_index=edb_index, edb_error=edb_error)
        for source in (*readmes, *pocs):
            status = source.get("status") or source.get("stato_estrazione")
            if status in {"unavailable", "identity_mismatch", "identity_unverified",
                          "excluded_multi_cve_chain", "non_disponibile",
                          "identita_non_verificata", "escluso_catena_multi_cve"}:
                detail = source.get("note") or source.get("nota") or ""
                logging.warning("%s: fonte %s non utilizzata (%s)%s.",
                                cve_id, source.get("source") or source.get("fonte_poc"), status,
                                ": " + str(detail)[:220] if detail else "")
        result = characterize_cve(row, rules, readmes, pocs)
        matrix.append(result)

    write_csv(output, matrix, MATRIX_COLUMNS)
    print(f"CSV generato: {output}")
    print(f"CVE caratterizzate: {len(matrix)}")
    if any(cache.stats["fetch_error"] or cache.stats["cache_miss"]
           for cache in (rule_cache, readme_cache)):
        print("ATTENZIONE: alcune fonti non sono disponibili; le associazioni documentali possono essere incomplete.")
    if poc_cache is not None:
        print(f"Richieste API PoC: {poc_cache.api_used}/{poc_cache.api_budget}")
        if poc_cache.stats["api_budget_skipped"]:
            print("ATTENZIONE: budget PoC esaurito; le associazioni documentali possono essere incomplete.")
        if poc_cache.rate_limited:
            print("ATTENZIONE: GitHub ha limitato le richieste API; le associazioni documentali possono essere incomplete.")
