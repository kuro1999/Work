#!/usr/bin/env python3
"""Orchestratore CVE2Patch."""

import argparse
import csv
import json
from dataclasses import asdict
from pathlib import Path
import subprocess
import sys

from environment_pipeline.prepare_environment_input import (
    prepare_environment,
    PreparationUsageError,
)


ROOT = Path(__file__).resolve().parent
DEFAULT_CSV = ROOT / "output" / "initial_pool.csv"
PIPELINE_REL = Path("CVE/CVE2Patch/environment_pipeline")

DESIGN_PROMPT = (
    "Leggi la scheda applicativa e procedi secondo "
    "le istruzioni dell'Environment Designer."
)

FEEDBACK_PROMPT = (
    "Leggi i risultati di revisione e le eventuali evidenze operative "
    "pubblicate dall'operatore, secondo le istruzioni dell'Environment "
    "Designer. Spiega l'esito, i limiti e le eventuali correzioni proposte. "
    "Non modificare gli artefatti, non inviare nuove richieste e non eseguire "
    "alcun deployment. Distingui la readiness dalla validazione della CVE."
)


def run_designer(workspace: Path, prompt=DESIGN_PROMPT):
    command = [
        "opencode",
        "mini",
        "--standalone",
        "--agent",
        "environment-designer",
        "--prompt",
        prompt,
    ]
    subprocess.run(command, cwd=workspace, stdout=sys.stderr, check=True)


def run_operator_workflow(workspace: Path, args=None, *, review=False, quiet=False):
    command = [
        sys.executable,
        str(ROOT / "environment_pipeline" / "operator_workflow.py"),
        "--workspace",
        str(workspace),
    ]

    if review or (args is not None and args.review):
        command.append("--review")

    if args is not None:
        for name in (
            "decision",
            "decision_file",
            "operator_result",
            "collect_readiness",
            "receipt_file",
            "health_profile",
        ):
            value = getattr(args, name)
            if value is not None:
                command.extend(["--" + name.replace("_", "-"), str(value)])

        for image in args.operator_reviewed_image:
            command.extend(["--operator-reviewed-image", image])

    subprocess.run(
        command,
        check=True,
        stdout=subprocess.DEVNULL if quiet else None,
    )


def run_design_flow(workspace: Path, args):
    workspace = workspace.resolve(strict=True)
    pipeline = workspace / PIPELINE_REL
    if not pipeline.is_dir():
        raise ValueError(f"Workspace non inizializzata: {workspace}")

    request = pipeline / "generated" / "deployment_request.json"
    review_result = pipeline / "review_result.json"

    # Non riaprire una progettazione per la quale esiste già una richiesta.
    if not request.exists():
        if review_result.exists():
            raise ValueError("Revisione presente senza richiesta.")
        run_designer(workspace)

    if not request.is_file():
        print(json.dumps({
            "workspace": str(workspace),
            "design": "request_not_created",
            "structural_review": "not_executed",
        }, indent=2))
        return

    if review_result.exists():
        if args.health_profile or args.operator_reviewed_image:
            raise ValueError("Revisione già pubblicata; non verrà modificata.")
        run_operator_workflow(workspace)
        return

    # Solo revisione offline: il coordinatore verifica richiesta e candidato.
    run_operator_workflow(workspace, args, review=True)


def run_feedback(workspace: Path):
    workspace = workspace.resolve(strict=True)
    pipeline = workspace / PIPELINE_REL

    if not (pipeline / "review_result.json").is_file():
        raise ValueError("Il feedback richiede una revisione pubblicata.")

    # Controllo del binding prima e dopo la sessione dell'agente.
    run_operator_workflow(workspace, quiet=True)
    run_designer(workspace, FEEDBACK_PROMPT)
    run_operator_workflow(workspace)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)

    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--cve", type=str.upper)
    mode.add_argument("--demo", action="store_true")
    mode.add_argument("--workspace", type=Path)

    parser.add_argument("--csv", type=Path)
    parser.add_argument("--product")
    parser.add_argument("--release")

    actions = parser.add_mutually_exclusive_group()
    actions.add_argument(
        "--design",
        action="store_true",
        help="Avvia o riprende la progettazione, poi effettua la review offline.",
    )
    actions.add_argument("--review", action="store_true")
    actions.add_argument(
        "--decision",
        choices=["accepted_for_handoff", "rejected"],
    )
    actions.add_argument("--operator-result", type=Path)
    actions.add_argument("--collect-readiness", type=Path)

    parser.add_argument(
        "--feedback",
        action="store_true",
        help="Riapre il designer per interpretare le evidenze pubblicate.",
    )
    parser.add_argument("--decision-file", type=Path)
    parser.add_argument("--receipt-file", type=Path)
    parser.add_argument("--health-profile", type=Path)
    parser.add_argument(
        "--operator-reviewed-image",
        action="append",
        default=[],
    )

    args = parser.parse_args(argv)

    if bool(args.decision) != bool(args.decision_file):
        parser.error("--decision e --decision-file devono essere utilizzati insieme.")

    if bool(args.collect_readiness) != bool(args.receipt_file):
        parser.error("--collect-readiness e --receipt-file devono essere utilizzati insieme.")

    review_options = bool(args.health_profile or args.operator_reviewed_image)
    if review_options and not (args.design or args.review or args.operator_result):
        parser.error("Le opzioni di revisione richiedono --design, --review o --operator-result.")

    if args.feedback and (args.design or args.decision or args.collect_readiness):
        parser.error("--feedback è utilizzabile da solo o con --review/--operator-result.")

    if args.workspace is not None:
        if args.csv or args.product or args.release:
            parser.error("--workspace non accetta opzioni di nuova progettazione.")

        try:
            if args.design:
                run_design_flow(args.workspace, args)
            elif args.feedback:
                if args.review or args.operator_result:
                    run_operator_workflow(args.workspace, args, quiet=True)
                run_feedback(args.workspace)
            else:
                run_operator_workflow(args.workspace, args)

        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            parser.exit(1, f"ERRORE workflow: {exc}\n")

        return

    if any((
        args.review,
        args.decision,
        args.decision_file,
        args.operator_result,
        args.collect_readiness,
        args.receipt_file,
        args.feedback,
    )):
        parser.error("Le operazioni dell'operatore richiedono --workspace.")

    csv_path = args.csv if args.demo else args.csv or DEFAULT_CSV

    try:
        result = prepare_environment(
            csv_path=csv_path,
            case_id=args.cve,
            demo=args.demo,
            product=args.product,
            release=args.release,
            create_workspace=True,
        )
    except PreparationUsageError as exc:
        parser.error(str(exc))
    except (OSError, ValueError, TypeError, csv.Error) as exc:
        parser.exit(1, f"ERRORE: {exc}\n")

    print(json.dumps(asdict(result), default=str, indent=2, ensure_ascii=False), flush=True)

    if args.design:
        try:
            run_design_flow(result.workspace, args)
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            parser.exit(1, f"ERRORE workflow: {exc}\n")


if __name__ == "__main__":
    main()
