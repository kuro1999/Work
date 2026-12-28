#!/usr/bin/env python3
"""Orchestratore CVE2Patch."""

import argparse
import csv
import json
import os
from dataclasses import asdict
from pathlib import Path
import subprocess
import sys

from environment_pipeline.demo_policy import BUDGETS, parse_image
from environment_pipeline.prepare_environment_input import (
    prepare_environment,
    documentary_input_report,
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


def run_designer(workspace: Path, prompt=DESIGN_PROMPT, *, timeout=None):
    if os.geteuid() == 0:
        raise ValueError("OpenCode non deve essere eseguito come root.")
    command = [
        "opencode",
        "mini",
        "--standalone",
        "--agent",
        "environment-designer",
        "--prompt",
        prompt,
    ]
    subprocess.run(command, cwd=workspace, stdout=sys.stderr, check=True, timeout=timeout)


def _operator_command(script, workspace, args, options):
    command = [sys.executable, str(ROOT / "environment_pipeline" / script), "--workspace", str(workspace)]
    for name in options:
        value = getattr(args, name, None)
        if value is not None:
            command.extend(["--" + name.replace("_", "-"), str(value)])
    return command


def run_operator_workflow(workspace: Path, args=None, *, review=False, quiet=False):
    command = _operator_command("operator_workflow.py", workspace, args, (
        "decision", "decision_file", "operator_result", "collect_readiness", "receipt_file", "health_profile",
    ))
    if review or (args is not None and args.review):
        command.append("--review")
    if args is not None:
        for image in args.operator_reviewed_image:
            command.extend(["--operator-reviewed-image", image])
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL if quiet else None)


def run_supervised_setup(workspace: Path, args):
    command = _operator_command("supervised_setup.py", workspace, args, (
        "approved_compose", "image_digest", "health_profile", "receipt_file", "image_evidence",
    ))
    for flag in ("bounded_resources", "keep_running", "docker_sudo"):
        if getattr(args, flag, False):
            command.append("--" + flag.replace("_", "-"))
    subprocess.run(command, check=True)


def _review_demo(root, images, profile, evidence_path):
    """Keep the original single-service review CLI and its receipt format."""
    pipeline = root / PIPELINE_REL
    command = [
        sys.executable, str(ROOT / "environment_pipeline" / "compose_review.py"),
        str(pipeline / "generated" / "compose.yaml"),
        "--request", str(pipeline / "generated" / "deployment_request.json"),
        "--publish", "--supervised-policy",
    ]
    for image in images:
        command.extend(["--operator-reviewed-image", image])
    if profile:
        command.extend(["--health-profile", str(profile)])
    if evidence_path:
        command.extend(["--image-evidence", str(evidence_path.absolute())])
    subprocess.run(command, check=True)


def run_demo_design_flow(workspace: Path, args, *, experiment=None):
    from environment_pipeline.artifacts import canonical_file, json_bytes, write_new
    from environment_pipeline.compose_review import review_project
    from environment_pipeline.design_hypothesis import hypothesis_prompt
    from environment_pipeline.evidence_workflow import EvidenceWorkflow, MAX_REQUESTS
    from environment_pipeline.repair_loop import run_demo_cycle

    workspace = workspace.resolve(strict=True)
    images = args.operator_reviewed_image
    for image in images:
        parse_image(image)
    profile = args.health_profile.resolve(strict=True) if args.health_profile else None
    if profile and profile.is_relative_to(workspace):
        raise ValueError("Profilo health indipendente richiesto fuori dalla workspace.")

    additional = getattr(args, "additional_image_evidence", None) or []
    required = experiment is not None
    project = required or bool(getattr(args, "offline_project", False) or additional)
    if project and not required and profile:
        raise ValueError("La revisione multiservizio è solo offline.")
    source = getattr(args, "image_evidence", None)
    if (required or project) and not source:
        raise ValueError("Experiment requires an independent image bundle.")
    opts = experiment or {}
    paths = [source, *additional] if source else []
    broker = None
    if paths:
        maximum = getattr(args, "max_evidence_requests", None)
        broker = EvidenceWorkflow.from_paths(
            workspace, paths, opts.get("designer", run_designer),
            maximum=MAX_REQUESTS if maximum is None else maximum,
            previous_kinds=opts.get("previous_kinds", ()),
        )

    def offline_review(root):
        if broker:
            broker.verify_sources(paths)
        refs = None
        if required:
            refs = ["image_metadata", *sorted(broker.records)]
            if opts["prior_runtime"]:
                refs.append("prior_runtime")
        if project:
            evidence = {image: pair[0] for image, pair in broker.images.items()}
            report = review_project(broker.generated, evidence, broker.bundle_sha256,
                                    primary=images[0] if required else None, refs=refs,
                                    requirements_link=opts.get("requirements_link"))
            write_new(broker.pipeline / "review_result.json", json_bytes(report))
        else:
            _review_demo(root, images, profile, source)
            if broker:
                report = json.loads(canonical_file(broker.pipeline / "review_result.json"))
                if report.get("image_evidence_sha256") != broker.bundle_sha256:
                    raise ValueError("La review non è legata al bundle tecnico.")

    try:
        if broker and sorted(images) != sorted(broker.images):
            raise ValueError("Serve un'approvazione esatta per ogni immagine.")
        suffix = hypothesis_prompt() + opts["prompt_suffix"] if required else ""
        attempts = BUDGETS["structural_attempts"] if args.max_attempts is None else args.max_attempts
        return run_demo_cycle(
            workspace, images, attempts, broker or run_designer, offline_review,
            image_evidence=broker.bundle if broker and not project else None,
            project_offline=project, require_hypothesis=required,
            on_attempt=opts.get("on_attempt"), prompt_suffix=suffix,
        )
    finally:
        if broker:
            broker.finish()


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
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--experiment" in argv or any(arg.startswith("--experiment=") for arg in argv):
        from environment_pipeline.experiment_workflow import main as experiment_main
        return experiment_main(argv)
    parser = argparse.ArgumentParser(description=__doc__, epilog="Per esperimenti persistenti: --experiment DIRECTORY --help")

    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--cve", type=str.upper,
                      help="Solo identificativo: audit documentale offline; --design resta esplicito.")
    mode.add_argument("--demo", action="store_true")
    mode.add_argument("--workspace", type=Path)

    parser.add_argument("--csv", type=Path)
    parser.add_argument("--product")
    parser.add_argument("--release")

    parser.add_argument("--brief", type=Path, help="Note pubbliche facoltative per --requirements.")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument(
        "--design",
        action="store_true",
        help="Avvia o riprende la progettazione, poi effettua la review offline.",
    )
    actions.add_argument("--check-requirements", type=Path, metavar="WORKSPACE",
                         help="Check offline evidence gaps for a maintained demo without starting the agent.")
    actions.add_argument("--requirements", action="store_true",
                         help="Analisi offline dei requisiti di una demo mantenuta, senza immagini preapprovate.")
    actions.add_argument("--review", action="store_true")
    actions.add_argument(
        "--decision",
        choices=["accepted_for_handoff", "rejected"],
    )
    actions.add_argument("--operator-result", type=Path)
    actions.add_argument("--collect-readiness", type=Path)
    actions.add_argument(
        "--supervised-setup", action="store_true",
        help="Avvia un demo mantenuto e approvato indipendentemente, usando un digest locale.",
    )
    parser.add_argument("--offline-project", action="store_true",
                        help="Revisione offline del progetto anche con una sola immagine distinta.")
    parser.add_argument("--additional-image-evidence", type=Path, action="append",
                        help="Bundle aggiuntivo per progettazione e revisione esclusivamente offline.")
    parser.add_argument("--image-evidence", type=Path, help="Bundle tecnico indipendente per demo design e setup.")
    parser.add_argument("--max-evidence-requests", type=int, choices=range(1, BUDGETS["evidence_requests"] + 1),
                        help="Solo demo design con bundle tecnico; default 3.")
    parser.add_argument("--approved-compose", type=Path)
    parser.add_argument("--image-digest")
    parser.add_argument("--keep-running", action="store_true")
    parser.add_argument("--docker-sudo", action="store_true",
                        help="Solo setup operatore: Docker via sudo già autorizzato; non OpenCode.")
    parser.add_argument("--max-attempts", type=int, choices=range(1, BUDGETS["structural_attempts"] + 1),
                        help="Solo --demo --design: tentativi complessivi, default 3.")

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

    # Bare CVE invocation is an operator-only input audit. Other explicit
    # actions retain their original semantics and permission checks.
    if args.cve and all(v in (False, None, []) for k, v in vars(args).items()
                        if k not in {"cve", "csv"}):
        try:
            result = documentary_input_report(args.csv or DEFAULT_CSV, args.cve)
        except (OSError, ValueError, UnicodeError, csv.Error) as exc:
            parser.exit(1, f"ERRORE audit input: {exc}\n")
        print(json.dumps(result, indent=2, ensure_ascii=False))
        if result["status"] != "input_checked":
            parser.exit(2)
        return

    if args.check_requirements:
        permitted = {"demo", "check_requirements", "product", "release"}
        if (not args.demo or not args.product or not args.release or
                any(v not in (False, None, []) for k, v in vars(args).items() if k not in permitted)):
            parser.error("Use --demo --check-requirements WORKSPACE --product PRODUCT --release RELEASE")
        from environment_pipeline.requirements_link import checklist
        try:
            result = checklist(args.check_requirements, args.product, args.release)
        except (OSError, ValueError, RecursionError) as exc:
            parser.exit(1, f"Invalid requirements: {exc}\n")
        print(json.dumps(result, indent=2))
        return
    if args.requirements:
        permitted = {"demo", "requirements", "product", "release", "brief"}
        if (not args.demo or any(v not in (False, None, []) for k, v in vars(args).items() if k not in permitted)
                or os.geteuid() == 0):
            parser.error("Usare da utente normale con --demo --requirements --product --release [--brief].")
        from environment_pipeline.requirements import analyze
        from environment_pipeline.experiment_workflow import revoke_sudo
        try:
            result = analyze(args.product, args.release, args.brief, run_designer, revoke_sudo)
        except (OSError, ValueError, subprocess.SubprocessError, RecursionError) as exc:
            parser.exit(1, f"Analisi offline interrotta: {exc}\n")
        print(json.dumps(result, indent=2, ensure_ascii=False))
        if result["state"] == "invalid":
            parser.exit(1)
        return
    if args.brief is not None:
        parser.error("--brief richiede --demo --requirements.")
    if (args.design or args.feedback) and os.geteuid() == 0:
        parser.error("Non eseguire le fasi agentiche come root.")
    if (args.offline_project or args.additional_image_evidence) and not (
            args.demo and args.design and args.image_evidence and not args.health_profile):
        parser.error("La revisione progetto richiede --demo --design --image-evidence senza health profile.")
    if args.max_evidence_requests is not None and not (args.demo and args.design and args.image_evidence):
        parser.error("--max-evidence-requests richiede --demo --design --image-evidence.")
    if args.image_evidence is not None and not ((args.demo and args.design) or
                                                 (args.workspace and args.supervised_setup)):
        parser.error("--image-evidence richiede --demo --design oppure --workspace --supervised-setup.")
    if args.max_attempts is not None and not (args.demo and args.design):
        parser.error("--max-attempts richiede --demo --design.")
    if args.docker_sudo and not args.supervised_setup:
        parser.error("--docker-sudo richiede --supervised-setup; non è disponibile all'agente.")
    if bool(args.decision) != bool(args.decision_file):
        parser.error("--decision e --decision-file devono essere utilizzati insieme.")

    if args.supervised_setup:
        if not args.workspace:
            parser.error("--supervised-setup richiede --workspace.")
        if not all((args.approved_compose, args.image_digest, args.health_profile, args.receipt_file)):
            parser.error("--supervised-setup richiede --approved-compose, --image-digest, --health-profile e --receipt-file.")
        if args.operator_reviewed_image:
            parser.error("Il setup usa il digest indipendente, non --operator-reviewed-image.")
    elif args.approved_compose or args.image_digest or args.keep_running:
        parser.error("Le opzioni di setup richiedono --supervised-setup.")

    if not args.supervised_setup and bool(args.collect_readiness) != bool(args.receipt_file):
        parser.error("--collect-readiness e --receipt-file devono essere utilizzati insieme.")

    review_options = bool(args.health_profile or args.operator_reviewed_image)
    if review_options and not (args.design or args.review or args.operator_result or args.supervised_setup):
        parser.error("Le opzioni di revisione richiedono --design, --review, --operator-result o --supervised-setup.")

    if args.feedback and (args.design or args.decision or args.collect_readiness or args.supervised_setup):
        parser.error("--feedback è utilizzabile da solo o con --review/--operator-result; eseguilo dopo il setup.")

    if args.workspace is not None:
        if args.csv or args.product or args.release:
            parser.error("--workspace non accetta opzioni di nuova progettazione.")

        try:
            if args.design:
                run_design_flow(args.workspace, args)
            elif args.supervised_setup:
                run_supervised_setup(args.workspace, args)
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
            if args.demo:
                run_demo_design_flow(result.workspace, args)
            else:
                run_design_flow(result.workspace, args)
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            parser.exit(1, f"ERRORE workflow: {exc}\n")


if __name__ == "__main__":
    main()
