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


def run_supervised_setup(workspace: Path, args):
    command = [
        sys.executable,
        str(ROOT / "environment_pipeline" / "supervised_setup.py"),
        "--workspace", str(workspace),
        "--approved-compose", str(args.approved_compose),
        "--image-digest", args.image_digest,
        "--health-profile", str(args.health_profile),
        "--receipt-file", str(args.receipt_file),
    ]
    if getattr(args, "image_evidence", None):
        command.extend(["--image-evidence", str(args.image_evidence)])
    if getattr(args, "experiment_approval", None):
        command.extend(["--experiment-approval", str(args.experiment_approval)])
    if getattr(args, "bounded_resources", False):
        command.append("--bounded-resources")
    if args.keep_running:
        command.append("--keep-running")
    if args.docker_sudo:
        command.append("--docker-sudo")
    subprocess.run(command, check=True)


def run_project_review(workspace, args, experiment=None):
    """Use the existing design loop without creating a runtime-compatible receipt."""
    import yaml
    from environment_pipeline.compose_review import UniqueLoader, local_port, bind_request
    from environment_pipeline.demo_policy import OFFLINE_POLICY, assess_project, finding
    from environment_pipeline.evidence_workflow import EvidenceWorkflow, MAX_REQUESTS
    from environment_pipeline.image_inspector import load_bundle
    from environment_pipeline.artifacts import canonical_file, digest, write_new, json_bytes
    from environment_pipeline.repair_loop import run_demo_cycle

    paths = [args.image_evidence, *(args.additional_image_evidence or [])]
    from environment_pipeline.design_hypothesis import hypothesis_prompt, validate_hypothesis
    from environment_pipeline.demo_policy import project_resources
    opts = experiment or {}
    broker = EvidenceWorkflow.from_paths(workspace, paths, opts.get("designer", run_designer),
                                         previous_kinds=opts.get("previous_kinds", ()),
                                         maximum=MAX_REQUESTS if args.max_evidence_requests is None else args.max_evidence_requests)
    if sorted(args.operator_reviewed_image) != sorted(broker.images):
        raise ValueError("Serve un'approvazione esatta per ogni immagine.")
    evidence = {image: pair[0] for image, pair in broker.images.items()}

    def review(root):
        broker.verify_archive()
        if [load_bundle(path, root)[1] for path in paths] != [p[1] for p in broker.images.values()]:
            raise ValueError("Evidenze modificate durante il design.")
        candidate = broker.generated / "compose.yaml"
        raw = canonical_file(candidate)
        _, binding = bind_request(candidate, broker.generated / "deployment_request.json", digest(raw))
        try:
            config = yaml.load(raw, Loader=UniqueLoader)
            findings = assess_project(config, evidence, local_port)
            if not findings and experiment:
                main = next(s for s in config["services"].values() if "ports" in s)
                if main["image"] != args.operator_reviewed_image[0]:
                    findings.append(finding("wrong_application", "Publish only the primary image.", retryable=True))
        except (yaml.YAMLError, ValueError, RecursionError, TypeError):
            findings = [finding("invalid_project", "Invalid Compose document.", retryable=True)]
        result = {**binding, "review_policy": OFFLINE_POLICY, "findings": findings,
                  "structural_review": "findings" if findings else "no_findings_in_checked_subset",
                  "collection_sha256": broker.bundle_sha256, "deployment": "not_executed",
                  "authorization": "requires_independent_operator_review", "execution_authorized": False}
        if experiment:
            refs = ["image_metadata", *broker.records]
            if opts["prior_runtime"]:
                refs.append("prior_runtime")
            resources = project_resources(config) if not findings else set()
            permission = {"allow_writable_rootfs": any(b["allow_writable_rootfs"] for b in evidence.values())}
            extra, hh, ch = validate_hypothesis(broker.generated / "design_hypothesis.json",
                                               refs, permission, project=resources)
            findings.extend(extra)
            result.update(hypothesis_sha256=hh, capabilities_catalog_sha256=ch,
                          structural_review="findings" if findings else "no_findings_in_checked_subset")
        write_new(broker.pipeline / "review_result.json", json_bytes(result))

    try:
        return run_demo_cycle(workspace, args.operator_reviewed_image, args.max_attempts or 3,
                              broker, review, project_offline=True, require_hypothesis=bool(experiment),
                              on_attempt=opts.get("on_attempt"),
                              prompt_suffix=(hypothesis_prompt(project=True) + opts["prompt_suffix"]
                                             if experiment else ""))
    finally:
        broker.finish()


def run_demo_design_flow(workspace: Path, args, *, experiment=None):
    from environment_pipeline.repair_loop import run_demo_cycle
    from environment_pipeline.demo_policy import parse_image
    workspace = workspace.resolve(strict=True)
    for image in args.operator_reviewed_image:
        parse_image(image)
    profile = None
    if args.health_profile:
        profile = args.health_profile.resolve(strict=True)
        if profile.is_relative_to(workspace):
            raise ValueError("Profilo health indipendente richiesto fuori dalla workspace.")

    if getattr(args, "offline_project", False) or getattr(args, "additional_image_evidence", None):
        if experiment is None and profile is not None:
            raise ValueError("La revisione multiservizio è solo offline.")
        return run_project_review(workspace, args, experiment)
    bundle = None
    bundle_hash = None
    designer = experiment["designer"] if experiment is not None else run_designer
    evidence_path = getattr(args, "image_evidence", None)
    if evidence_path:
        from environment_pipeline.image_inspector import load_bundle
        from environment_pipeline.evidence_workflow import EvidenceWorkflow
        bundle, bundle_hash = load_bundle(evidence_path, workspace)
        if args.operator_reviewed_image != [bundle["metadata"]["image"]]:
            raise ValueError("L'evidenza deve riferirsi all'unica immagine revisionata.")
        maximum = getattr(args, "max_evidence_requests", None)
        broker = EvidenceWorkflow(workspace, bundle, bundle_hash, designer,
                                  maximum=3 if maximum is None else maximum,
                                  previous_kinds=experiment["previous_kinds"] if experiment is not None else ())

    def offline_review(root):
        pipeline = root / PIPELINE_REL
        command = [
            sys.executable, str(ROOT / "environment_pipeline" / "compose_review.py"),
            str(pipeline / "generated" / "compose.yaml"),
            "--request", str(pipeline / "generated" / "deployment_request.json"),
            "--publish", "--supervised-policy",
        ]
        for image in args.operator_reviewed_image:
            command.extend(["--operator-reviewed-image", image])
        if profile:
            command.extend(["--health-profile", str(profile)])
        if bundle is not None:
            if load_bundle(evidence_path, workspace)[1] != bundle_hash:
                raise ValueError("Il bundle operatore è cambiato durante il design.")
            broker.verify_archive()
            command.extend(["--image-evidence", str(evidence_path.absolute())])
        if experiment is not None:
            if bundle is None:
                raise ValueError("Experiment requires an independent image bundle.")
            command.append("--require-hypothesis")
            refs = ["image_metadata", *sorted(broker.records)]
            if experiment["prior_runtime"]:
                refs.append("prior_runtime")
            for ref in refs:
                command.extend(["--hypothesis-ref", ref])
        subprocess.run(command, check=True)
        if bundle is not None:
            from environment_pipeline.artifacts import canonical_file
            result = json.loads(canonical_file(pipeline / "review_result.json"))
            if result.get("image_evidence_sha256") != bundle_hash:
                raise ValueError("La review non è legata al bundle tecnico.")
    if bundle is None:
        return run_demo_cycle(workspace, args.operator_reviewed_image,
                              args.max_attempts or 3, run_designer, offline_review)
    try:
        if experiment is not None:
            from environment_pipeline.design_hypothesis import hypothesis_prompt
            return run_demo_cycle(workspace, args.operator_reviewed_image, args.max_attempts,
                                  broker, offline_review, image_evidence=bundle,
                                  require_hypothesis=True, on_attempt=experiment["on_attempt"],
                                  prompt_suffix=hypothesis_prompt() + experiment["prompt_suffix"])
        return run_demo_cycle(workspace, args.operator_reviewed_image, args.max_attempts or 3,
                              broker, offline_review, image_evidence=bundle)
    finally:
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
    actions.add_argument(
        "--supervised-setup", action="store_true",
        help="Avvia un demo mantenuto e approvato indipendentemente, usando un digest locale.",
    )
    parser.add_argument("--offline-project", action="store_true",
                        help="Revisione offline del progetto anche con una sola immagine distinta.")
    parser.add_argument("--additional-image-evidence", type=Path, action="append",
                        help="Bundle aggiuntivo per progettazione e revisione esclusivamente offline.")
    parser.add_argument("--image-evidence", type=Path, help="Bundle tecnico indipendente per demo design e setup.")
    parser.add_argument("--max-evidence-requests", type=int, choices=range(1, 4),
                        help="Solo demo design con bundle tecnico; default 3.")
    parser.add_argument("--approved-compose", type=Path)
    parser.add_argument("--image-digest")
    parser.add_argument("--keep-running", action="store_true")
    parser.add_argument("--docker-sudo", action="store_true",
                        help="Solo setup operatore: Docker via sudo già autorizzato; non OpenCode.")
    parser.add_argument("--max-attempts", type=int, choices=range(1, 4),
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
