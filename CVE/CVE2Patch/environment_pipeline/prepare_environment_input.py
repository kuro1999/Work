#!/usr/bin/env python3
"""Operatore CVE2Patch: estrae una scheda applicativa minima da initial_pool.csv.

Non consegnare questo script, il CSV o il suo stdout all'agente.
L'agente riceve soltanto il file di output. Nessuna chiamata di rete o a Docker.
"""
import argparse
import csv
import hashlib
import json
import re
import uuid
from pathlib import Path


TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
CASE = re.compile(r"CVE-\d{4}-\d{4,}\Z")
RELEASE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,79}\Z")
PLATFORMS = {
    "linux_direct": "Linux: evidenza documentale diretta.",
    "linux_context": "Linux: evidenza documentale contestuale.",
    "external_exploit_provisional": "Linux: compatibilità documentale provvisoria, da verificare.",
    "external_vulhub_provisional": "Linux: compatibilità documentale provvisoria, da verificare.",
}


# General preparation of a bounded design workspace, not a vulnerability
# launcher. No external tools, shell invocation or deployment privileges.
INPUT_REL = Path("CVE/CVE2Patch/environment_input.txt")
GENERATED_REL = Path("CVE/CVE2Patch/environment_pipeline/generated")
AGENT_PATH = Path(".opencode/agents/environment-designer.md")
PLUGIN_REL = Path(".opencode/plugins/cve2patch-review/index.ts")
PLUGIN_NAME = "request_environment_review.ts"
PLUGIN_SHA256 = "3343d6224878fde80b8a9b1b052a3fa08d07c3cff92821e63e8dd0e4e3694f72"


def init_workspace(home, brief, plugin_bytes):
    if hashlib.sha256(plugin_bytes).hexdigest() != PLUGIN_SHA256:
        raise ValueError("Il plugin operatore non coincide con la revisione autorizzata.")
    parent = home.resolve(strict=True)
    root = parent / ("CVE2Patch-agent-test." + uuid.uuid4().hex[:10])
    root.mkdir(mode=0o700, exist_ok=False)
    (root / GENERATED_REL).mkdir(parents=True)
    (root / AGENT_PATH.parent).mkdir(parents=True)
    (root / PLUGIN_REL.parent).mkdir(parents=True)
    (root / PLUGIN_REL).write_bytes(plugin_bytes)
    (root / INPUT_REL).write_text(brief, encoding="utf-8")
    (root / "AGENTS.md").write_text(
        "# CVE2Patch — workspace di progettazione applicativa\n\n"
        "Usare esclusivamente la scheda autorizzata del caso assegnato. "
        "Non consultare dataset, configurazioni o risultati indipendenti. "
        "Non eseguire shell, Docker, accessi di rete o exploit. "
        "Non usare release non supportate per ricreare condizioni vulnerabili. "
        "Non dichiarare una validazione senza evidenze indipendenti. "
        "Chiedere chiarimenti quando mancano informazioni.\n",
        encoding="utf-8",
    )
    config = {
        "default_agent": "environment-designer",
        "permissions": [
            {"action": "*", "resource": "*", "effect": "deny"},
            {"action": "read", "resource": "AGENTS.md", "effect": "allow"},
            {"action": "question", "resource": "*", "effect": "allow"},
        ],
    }
    (root / "opencode.jsonc").write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    allowed = [
        ("read", "AGENTS.md"),
        ("read", INPUT_REL.as_posix()),
        ("read", GENERATED_REL.as_posix()),
        ("read", GENERATED_REL.as_posix() + "/"),
        ("read", GENERATED_REL.as_posix() + "/*"),
        ("read", (GENERATED_REL.parent / "review_result.json").as_posix()),
        ("read", (GENERATED_REL.parent / "deployment_result.json").as_posix()),
        ("edit", GENERATED_REL.as_posix() + "/*"),
        ("question", "*"),
        ("request_environment_review", "*"),
    ]
    lines = [
        "---",
        "description: Progetta ambienti applicativi supportati a partire dalla scheda autorizzata",
        "mode: primary",
        "permissions:",
        '  - action: "*"',
        '    resource: "*"',
        '    effect: deny',
    ]
    for action, resource in allowed:
        lines.extend([f'  - action: "{action}"', f'    resource: "{resource}"', "    effect: allow"])
    lines += [
        "---", "",
        "# Environment Designer", "",
        "Leggi direttamente CVE/CVE2Patch/environment_input.txt.",
        "Progetta un ambiente reale e non vulnerabile con una release supportata,",
        "approvata esplicitamente dall'operatore. Non dedurre una release",
        "vulnerabile dal caso e non consultare repository di soluzioni.",
        "Se la release manca, chiedi all'operatore prima di fissare un tag.", "",
        "Salva soltanto artefatti nuovi in CVE/CVE2Patch/environment_pipeline/generated/.",
        "Produci compose.yaml e README.md con decisioni e controlli funzionali non invasivi.",
        "Nessun servizio pubblicato oltre il loopback; nessun Docker socket, shell,",
        "mount arbitrario o privilegio. Non avviare gli ambienti.",
        "Non modificare la configurazione, i permessi o i criteri di valutazione.",
        "Non dichiarare un test passato: stato not_executed fino a evidenza indipendente.",
        "Dopo aver salvato compose.yaml, invoca request_environment_review per la revisione.",
        "La richiesta non autorizza e non effettua alcun deployment.", "",
        "Leggi review_result.json e deployment_result.json nella directory environment_pipeline",
        "solo quando l'operatore comunica che sono disponibili. Non scrivere questi file.",
        "Confronta request_id, request_sha256 (se disponibile) e candidate_sha256 con la richiesta.",
        "Una revisione strutturale non dimostra l'avvio; un controllo di salute non dimostra",
        "la riproduzione di una vulnerabilità. Riporta soltanto lo stato documentato,",
        "la provenienza dall'operatore e le verifiche mancanti; non dichiarare controlli eseguiti da te.", "",
        "Rispondere in italiano.", "",
    ]
    (root / AGENT_PATH).write_text("\n".join(lines), encoding="utf-8")
    return root


def select_case(path, case_id):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        required = {"cve_id", "vulnerable_cpe", "platform_basis"}
        if not required.issubset(reader.fieldnames or []):
            raise ValueError("CSV privo delle colonne previste dal notebook.")
        matches = [r for r in reader if (r.get("cve_id") or "").upper() == case_id]
    if len(matches) != 1:
        raise ValueError(f"Serve una riga univoca per il caso richiesto; trovate: {len(matches)}.")
    return matches[0]


def products(row):
    """Riprende la separazione CPE del notebook, senza esportare versioni o URL."""
    cpes = json.loads(row["vulnerable_cpe"])
    if not isinstance(cpes, list):
        raise ValueError("vulnerable_cpe non contiene una lista JSON.")
    result = set()
    for cpe in cpes:
        if not isinstance(cpe, str):
            continue
        parts = re.split(r"(?<!\\):", cpe)
        if len(parts) != 13 or parts[:3] != ["cpe", "2.3", "a"]:
            continue
        vendor, product = parts[3:5]
        if TOKEN.fullmatch(vendor) and TOKEN.fullmatch(product):
            result.add(f"{vendor}:{product}")
    return sorted(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path)
    parser.add_argument("--case-id", type=str.upper)
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Modalità dimostrativa per applicazioni mantenute."
    )
    parser.add_argument("--product", help="vendor:product, solo per disambiguare candidati documentali")
    parser.add_argument("--release", help="Release applicativa autorizzata dall'operatore, se definita nel protocollo.")
    destination = parser.add_mutually_exclusive_group(required=True)
    destination.add_argument("--output", type=Path, help="Scrivi solamente la scheda.")
    destination.add_argument("--init-workspace", action="store_true",
                             help="Crea automaticamente una workspace di progettazione isolata per percorso.")
    args = parser.parse_args()
    if args.demo:
        if args.csv or args.case_id:
            parser.error("--demo non accetta CSV o case-id.")

        if not args.product or not args.release:
            parser.error("--demo richiede --product e --release.")

        if not args.init_workspace:
            parser.error("--demo richiede --init-workspace.")

        if not re.fullmatch(
            r"[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+",
            args.product
        ) or not RELEASE.fullmatch(args.release):
            parser.error("Prodotto o release non validi.")

        vendor, product = args.product.split(":")

        brief = "\n".join([
            "Scheda applicativa dimostrativa — CVE2Patch",
            f"Produttore: {vendor}",
            f"Prodotto: {product}",
            "Piattaforma: Linux",
            f"Release proposta: {args.release}",
            "",
            "Obiettivo: progettazione applicativa dimostrativa.",
            "Usare esclusivamente release mantenute e approvate.",
            "Non ricreare condizioni vulnerabili.",
            "Non eseguire Docker o exploit.",
            "Richiedere revisione indipendente.",
            "",
        ])

        try:
            plugin_source = (
                Path(__file__).resolve().with_name(PLUGIN_NAME)
            )

            if (
                not plugin_source.is_file()
                or plugin_source.is_symlink()
                or plugin_source.stat().st_size > 32768
            ):
                raise ValueError("Plugin operatore non valido.")

            root = init_workspace(
                Path.home(),
                brief,
                plugin_source.read_bytes()
            )

            print(f"Workspace: {root}")
            print(f"Scheda: {root / INPUT_REL}")
            print(
                "Stato: design_workspace_ready; "
                "deployment=not_executed"
            )

        except (OSError, ValueError) as exc:
            parser.exit(1, f"ERRORE: {exc}\n")

        return

    if not args.csv or not args.case_id:
        parser.error(
            "La modalità dataset richiede --csv e --case-id."
        )
    try:
        if not CASE.fullmatch(args.case_id):
            raise ValueError("Identificativo del caso non valido.")
        if args.release and not RELEASE.fullmatch(args.release):
            raise ValueError("Release non valida: indicare un identificativo semplice.")
        row = select_case(args.csv, args.case_id)
        candidates = products(row)
        if args.product:
            if args.product not in candidates:
                raise ValueError("Prodotto richiesto non presente nei CPE applicativi del caso.")
            chosen = args.product
        elif len(candidates) == 1:
            chosen = candidates[0]
        else:
            raise ValueError("Prodotto non univoco. Candidati documentali: " + (", ".join(candidates) or "nessuno"))
        vendor, product = chosen.split(":")
        platform = PLATFORMS.get(row["platform_basis"])
        if platform is None:
            raise ValueError("Evidenza sulla piattaforma assente o non riconosciuta; revisione necessaria.")
        release = args.release or "Non specificata; chiedere approvazione della release all'operatore prima del deployment."
        brief = "\n".join([
            "Scheda applicativa autorizzata — CVE2Patch",
            f"Produttore (CPE): {vendor}",
            f"Prodotto (CPE): {product}",
            f"Piattaforma: {platform}",
            f"Release proposta/autorizzata dall’operatore: {release}",
            "",
            "Obiettivo: progettare un ambiente reale del prodotto indicato, con Docker Compose.",
            "Usare esclusivamente release supportate, immagini approvate e una configurazione adatta a un laboratorio isolato.",
            "Servizi accessibili soltanto localmente; niente accessi privilegiati al sistema host.",
            "Non consultare repository di soluzioni, configurazioni precedenti o risultati indipendenti.",
            "Proporre controlli funzionali non invasivi e segnalare informazioni mancanti.",
            "Non eseguire exploit. Non dichiarare una validazione senza evidenze indipendenti.",
            "",
        ])
        source_hash = hashlib.sha256(args.csv.read_bytes()).hexdigest()
        if args.init_workspace:
            plugin_source = Path(__file__).resolve().with_name(PLUGIN_NAME)
            if not plugin_source.is_file() or plugin_source.is_symlink() or plugin_source.stat().st_size > 32768:
                raise ValueError("Salvare il plugin operatore revisionato accanto a questo adattatore.")
            root = init_workspace(Path.home(), brief, plugin_source.read_bytes())
            print(f"Operatore: caso={args.case_id}; csv_sha256={source_hash}")
            print(f"Workspace: {root}")
            print(f"Scheda: {root / INPUT_REL}")
            print("Stato: design_workspace_ready; deployment=not_executed")
        else:
            if args.output.resolve() == args.csv.resolve():
                raise ValueError("L'output non può coincidere con il CSV di partenza.")
            # Nessuna sovrascrittura silenziosa della scheda.
            with args.output.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(brief)
            print(f"Operatore: caso={args.case_id}; csv_sha256={source_hash}")
            print(f"Scheda creata: {args.output}")
    except (OSError, ValueError, TypeError, csv.Error) as exc:
        parser.exit(1, f"ERRORE: {exc}\n")


if __name__ == "__main__":
    main()
