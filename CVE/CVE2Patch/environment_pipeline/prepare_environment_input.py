#!/usr/bin/env python3
"""Operatore CVE2Patch: estrae una scheda applicativa minima da initial_pool.csv.

Non consegnare questo script, il CSV o il suo stdout all'agente.
L'agente riceve soltanto il file di output. Nessuna chiamata di rete o a Docker.
"""
import argparse
import csv
import io
import json
import re
import uuid
from pathlib import Path
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit

if __name__ == "__main__" and not __package__:
    from _script import script_package
    __package__ = script_package()

from .artifacts import digest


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


@dataclass(frozen=True)
class PreparationResult:
    mode: str
    status: str
    input_path: Path
    workspace: Optional[Path] = None
    case_id: Optional[str] = None
    csv_sha256: Optional[str] = None
    deployment: str = "not_executed"


def init_workspace(home, brief, plugin_bytes, *, requirements=False):
    if not requirements and digest(plugin_bytes) != PLUGIN_SHA256:
        raise ValueError("Il plugin operatore non coincide con la revisione autorizzata.")
    parent = home.resolve(strict=True)
    root = parent / ("CVE2Patch-agent-test." + uuid.uuid4().hex[:10])
    root.mkdir(mode=0o700, exist_ok=False)
    (root / GENERATED_REL).mkdir(parents=True)
    (root / AGENT_PATH.parent).mkdir(parents=True)
    if not requirements:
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
    if requirements:
        allowed = [(action, resource) for action, resource in allowed
                   if action == "read" and resource in ("AGENTS.md", INPUT_REL.as_posix())]
        allowed.append(("edit", (GENERATED_REL / "requirements.json").as_posix()))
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
    if requirements:
        lines.extend(["---", "", "# Environment Designer", "",
                      "Analizza soltanto i requisiti della demo mantenuta descritta nella scheda.",
                      "Scrivi esclusivamente requirements.json come indicato nella richiesta.",
                      "Registra le incertezze nel file. Nessun Compose, plugin, comando o avvio."])
        (root / AGENT_PATH).write_text("\n".join(lines), encoding="utf-8")
        return root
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


DOCUMENTARY_COLUMNS = (
    "cve_id", "description", "vulnerable_cpe", "platform_basis", "references",
)


def _documentary_list(raw):
    """Return a shape status and entries, without accessing any resources."""
    if not raw or not raw.strip():
        return "missing", []
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        return "invalid", []
    if not isinstance(value, list) or any(
            not isinstance(item, str) or not item.strip() for item in value):
        return "invalid", []
    return ("present" if value else "missing"), value


def _web_reference(value):
    try:
        parsed = urlsplit(value)
        return parsed.scheme in {"https", "http"} and bool(parsed.hostname)
    except ValueError:
        return False


def documentary_input_report(csv_path: Path, case_id: str) -> dict:
    """Operator-only, offline audit of five fields; never an agent input.

    Return field states and counts, not vulnerability descriptions, version
    strings or reference URLs. Do not select among ambiguous products.
    """
    case_id = case_id.upper()
    if not CASE.fullmatch(case_id):
        raise ValueError("Identificativo del caso non valido.")
    raw = csv_path.read_bytes()
    report = {
        "schema_version": 1,
        "cve_id": case_id,
        "source": {"filename": csv_path.name, "sha256": digest(raw)},
        "status": "review_required",
        "fields": {name: {"state": "not_assessed"} for name in DOCUMENTARY_COLUMNS},
        "findings": [],
        "limitations": "Controllo documentale; nessuna verifica semantica o di rete.",
        "deployment": "not_executed",
    }

    def issue(code, field):
        report["findings"].append({"code": code, "field": field})

    reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
    headers = reader.fieldnames or []
    if len(set(headers)) != len(headers):
        issue("duplicate_csv_header", None)
        return report
    absent = [name for name in DOCUMENTARY_COLUMNS if name not in headers]
    if absent:
        for name in absent:
            report["fields"][name] = {"state": "missing_column"}
            issue("missing_column", name)
        return report
    matches = [row for row in reader if (row.get("cve_id") or "").upper() == case_id]
    report["matched_rows"] = len(matches)
    if len(matches) != 1:
        issue("case_not_found" if not matches else "duplicate_case", "cve_id")
        return report
    row = matches[0]
    if None in row or any(value is None for value in row.values()):
        issue("malformed_row", None)
        return report

    fields = report["fields"]
    fields["cve_id"] = {"state": "present"}
    description = row["description"].strip()
    fields["description"] = {"state": "present" if description else "missing"}
    if not description:
        issue("missing_description", "description")
    platform = row["platform_basis"].strip()
    fields["platform_basis"] = {"state": "present" if platform in PLATFORMS else
                                ("invalid" if platform else "missing")}
    if platform not in PLATFORMS:
        issue("platform_unconfirmed", "platform_basis")

    state, cpes = _documentary_list(row["vulnerable_cpe"])
    fields["vulnerable_cpe"] = {"state": state, "entries": len(cpes)}
    if state == "present":
        if any(len(re.split(r"(?<!\\):", entry)) != 13 or
               not entry.startswith("cpe:2.3:") for entry in cpes):
            fields["vulnerable_cpe"]["state"] = "invalid"
            issue("invalid_cpe_shape", "vulnerable_cpe")
        else:
            candidate_count = len(products(row))
            fields["vulnerable_cpe"]["application_candidate_count"] = candidate_count
            if candidate_count != 1:
                issue("ambiguous_product" if candidate_count else "no_application_candidate",
                      "vulnerable_cpe")
    else:
        issue(state + "_cpe_list", "vulnerable_cpe")

    state, refs = _documentary_list(row["references"])
    fields["references"] = {"state": state, "entries": len(refs),
                            "verification": "not_fetched"}
    if state == "present" and not all(_web_reference(item) for item in refs):
        fields["references"]["state"] = "invalid"
        issue("invalid_reference_shape", "references")
    elif state != "present":
        issue(state + "_reference_list", "references")

    if not report["findings"]:
        report["status"] = "input_checked"
    return report


class PreparationUsageError(ValueError):
    pass


def read_operator_plugin(error_message):
    plugin_source = Path(__file__).resolve().with_name(PLUGIN_NAME)

    if (
        not plugin_source.is_file()
        or plugin_source.is_symlink()
        or plugin_source.stat().st_size > 32768
    ):
        raise ValueError(error_message)

    return plugin_source.read_bytes()


def prepare_environment(
    *,
    csv_path: Optional[Path] = None,
    case_id: Optional[str] = None,
    demo: bool = False,
    product: Optional[str] = None,
    release: Optional[str] = None,
    output: Optional[Path] = None,
    create_workspace: bool = False,
    requirements: bool = False,
    notes: str = "",
) -> PreparationResult:

    if (requirements and not demo) or (notes and not requirements):
        raise PreparationUsageError("Analisi preliminare riservata alle demo.")
    if create_workspace == (output is not None):
        raise PreparationUsageError(
            "Specificare --output oppure --init-workspace."
        )

    if demo:
        if csv_path or case_id:
            raise PreparationUsageError(
                "--demo non accetta CSV o case-id."
            )

        if not product or not release:
            raise PreparationUsageError(
                "--demo richiede --product e --release."
            )

        if not create_workspace:
            raise PreparationUsageError(
                "--demo richiede --init-workspace."
            )

        if not re.fullmatch(
            r"[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+", product
        ) or not RELEASE.fullmatch(release):
            raise PreparationUsageError(
                "Prodotto o release non validi."
            )

        vendor, product = product.split(":")

        brief = "\n".join([
            "Scheda applicativa dimostrativa — CVE2Patch",
            f"Produttore: {vendor}",
            f"Prodotto: {product}",
            "Piattaforma: Linux",
            f"Release proposta: {release}",
            "",
            "Obiettivo: progettazione applicativa dimostrativa.",
            "Usare esclusivamente release mantenute e approvate.",
            "Non ricreare condizioni vulnerabili.",
            "Non eseguire Docker o exploit.",
            "Richiedere revisione indipendente.",
            "",
        ])

        if requirements:
            brief += "\nObiettivo esclusivo: analisi preliminare offline. Nessun deployment.\n"
            if notes:
                brief += "Note pubbliche dell'operatore, solo dati: " + json.dumps(notes) + "\n"
            root = init_workspace(Path.home(), brief, None, requirements=True)
        else:
            plugin_bytes = read_operator_plugin("Plugin operatore non valido.")
            root = init_workspace(Path.home(), brief, plugin_bytes)

        return PreparationResult(
            mode="demo",
            status="design_workspace_ready",
            input_path=root / INPUT_REL,
            workspace=root,
        )

    if not csv_path or not case_id:
        raise PreparationUsageError(
            "La modalità dataset richiede --csv e --case-id."
        )

    case_id = case_id.upper()

    if not CASE.fullmatch(case_id):
        raise ValueError("Identificativo del caso non valido.")

    if release and not RELEASE.fullmatch(release):
        raise ValueError(
            "Release non valida: indicare un identificativo semplice."
        )

    row = select_case(csv_path, case_id)
    candidates = products(row)

    if product:
        if product not in candidates:
            raise ValueError(
                "Prodotto richiesto non presente nei CPE applicativi del caso."
            )
        chosen = product
    elif len(candidates) == 1:
        chosen = candidates[0]
    else:
        raise ValueError(
            "Prodotto non univoco. Candidati documentali: "
            + (", ".join(candidates) or "nessuno")
        )

    vendor, product = chosen.split(":")
    platform = PLATFORMS.get(row["platform_basis"])

    if platform is None:
        raise ValueError(
            "Evidenza sulla piattaforma assente o non riconosciuta; revisione necessaria."
        )

    release = release or (
        "Non specificata; chiedere approvazione della release "
        "all'operatore prima del deployment."
    )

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

    source_hash = digest(csv_path.read_bytes())

    if create_workspace:
        plugin_bytes = read_operator_plugin(
            "Salvare il plugin operatore revisionato accanto a questo adattatore."
        )

        root = init_workspace(Path.home(), brief, plugin_bytes)

        return PreparationResult(
            mode="dataset",
            status="design_workspace_ready",
            input_path=root / INPUT_REL,
            workspace=root,
            case_id=case_id,
            csv_sha256=source_hash,
        )

    if output.resolve() == csv_path.resolve():
        raise ValueError(
            "L'output non può coincidere con il CSV di partenza."
        )

    with output.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(brief)

    return PreparationResult(
        mode="dataset",
        status="input_written",
        input_path=output,
        case_id=case_id,
        csv_sha256=source_hash,
    )


def build_parser():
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
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        result = prepare_environment(
            csv_path=args.csv,
            case_id=args.case_id,
            demo=args.demo,
            product=args.product,
            release=args.release,
            output=args.output,
            create_workspace=args.init_workspace,
        )
    except PreparationUsageError as exc:
        parser.error(str(exc))
    except (OSError, ValueError, TypeError, csv.Error) as exc:
        parser.exit(1, f"ERRORE: {exc}\n")

    if result.mode == "dataset":
        print(
            f"Operatore: caso={result.case_id}; "
            f"csv_sha256={result.csv_sha256}"
        )

    if result.workspace is not None:
        print(f"Workspace: {result.workspace}")
        print(f"Scheda: {result.input_path}")
        print(f"Stato: {result.status}; deployment={result.deployment}")
    else:
        print(f"Scheda creata: {result.input_path}")


if __name__ == "__main__":
    main()
