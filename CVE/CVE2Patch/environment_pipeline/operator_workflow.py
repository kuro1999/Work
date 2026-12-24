"""Operator workflow: read-only coordination of reviewed designs."""

import argparse
import json
from pathlib import Path
from datetime import datetime, timezone

if __name__ == "__main__" and not __package__:
    from _script import script_package
    __package__ = script_package()

from .artifacts import digest, small_regular, unique_json
from .compose_review import (
    PIPELINE_REL, READY_SCOPE, bind_request, main as review_main,
)


def load_result(path, binding):
    if not path.exists():
        return None

    if path.resolve(strict=True) != path:
        raise ValueError("Noncanonical result path.")

    data = unique_json(small_regular(path))

    if not isinstance(data, dict):
        raise ValueError("Invalid result.")

    if any(data.get(k) != v for k, v in binding.items()):
        raise ValueError("Result does not match request.")

    return data


def workflow_status(workspace):
    pipeline = workspace.resolve(strict=True) / PIPELINE_REL
    generated = pipeline / "generated"

    candidate = generated / "compose.yaml"
    request = generated / "deployment_request.json"

    candidate_hash = digest(small_regular(candidate))

    _, binding = bind_request(
        candidate, request, candidate_hash
    )

    review = load_result(
        pipeline / "review_result.json", binding
    )

    evidence = load_result(
        pipeline / "deployment_result.json", binding
    )

    structural = (
        review.get("structural_review", "unknown")
        if review else "not_executed"
    )

    health = "not_reported"

    supervised = None
    if evidence:
        if evidence.get("source") != "operator_supplied_result":
            raise ValueError("Invalid evidence source.")

        supervised = evidence.get("supervised_setup")
        health = evidence.get("health", {}).get(
            "state", "unknown"
        )

        if health not in (
            "ok", "failed", "not_configured", "not_executed"
        ):
            raise ValueError("Invalid reported health state.")

    result = {
        **binding,
        "structural_review": structural,
        "approval": "requires_independent_operator_review",
        "setup": "operator_reported" if evidence else "not_reported",
        "health": health,
        "execution_by_workflow": "not_executed",
    }
    if review and review.get("review_policy") == "supervised_demo_v2":
        result["review_policy"] = review["review_policy"]
        if "image_evidence_sha256" in review:
            h = review["image_evidence_sha256"]
            if not isinstance(h, str) or len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
                raise ValueError("Invalid technical evidence hash.")
            result["image_evidence_sha256"] = h
    if isinstance(supervised, dict):
        result["supervised_setup"] = {
            key: supervised.get(key) for key in
            ("stage", "image_identity", "application_version", "cleanup")
        }
        result["setup"] = "supervised_operator_reported"
    return result


def record_operator_decision(workspace, destination, decision):
    status = workflow_status(workspace)

    if status["structural_review"] == "not_executed":
        raise ValueError("Review must precede operator decision.")

    root = workspace.resolve(strict=True)
    destination = destination.absolute()

    if destination.resolve().is_relative_to(root):
        raise ValueError(
            "Operator decisions must remain outside the workspace."
        )

    if decision not in ("accepted_for_handoff", "rejected"):
        raise ValueError("Invalid operator decision.")

    result = {
        "schema_version": 1,
        "request_id": status["request_id"],
        "request_sha256": status["request_sha256"],
        "candidate_sha256": status["candidate_sha256"],
        "structural_review": status["structural_review"],
        "decision": decision,
        "decided_at_utc": datetime.now(timezone.utc).isoformat(),
        "scope": "independent_operator_handoff",
        "execution_authorized": False,
    }

    with destination.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")

    return result


def publish_supervised_result(workspace, receipt_path):
    """Import an operator-side supervised setup receipt, never execute Docker."""
    from .compose_review import publish, summarize_operator_result

    root = workspace.resolve(strict=True)
    status = workflow_status(root)
    if status["setup"] != "not_reported":
        raise ValueError("Evidence already published.")
    binding = {key: status[key] for key in
               ("request_id", "request_sha256", "candidate_sha256")}
    result = summarize_operator_result(receipt_path, root, binding)
    raw = small_regular(receipt_path)
    if digest(raw) != result["source_sha256"]:
        raise ValueError("Receipt changed during import.")
    receipt = unique_json(raw)
    # Do not publish raw paths, commands, logs or credentials. Existing
    # workflow_status still identifies this as operator-reported evidence.
    metadata = receipt.get("supervised_setup", {})
    if not isinstance(metadata, dict):
        raise ValueError("Invalid supervised setup evidence.")
    allowed = {
        "scope": {"operator_approved_maintained_demo"},
        "approval": {"explicit_operator_invocation"},
        "stage": {"preflight", "startup", "identity", "readiness", "version", "complete"},
        "image_identity": {"not_assessed", "verified", "failed"},
        "application_version": {"not_assessed", "verified", "failed"},
        "cleanup": {"not_required", "removed", "kept_by_operator", "failed"},
    }
    safe = {}
    for key, values in allowed.items():
        value = metadata.get(key)
        if not isinstance(value, str) or value not in values:
            raise ValueError("Invalid supervised setup evidence.")
        safe[key] = value
    if result["health"]["state"] == "ok" and (
        safe["stage"] != "complete" or safe["image_identity"] != "verified"
    ):
        raise ValueError("Health success lacks verified runtime identity.")
    for key in ("profile_sha256", "runtime_compose_sha256"):
        value = metadata.get(key)
        if not isinstance(value, str) or len(value) != 64 or any(
            ch not in "0123456789abcdef" for ch in value
        ):
            raise ValueError("Invalid supervised setup binding.")
        safe[key] = value
    technical_hash = status.get("image_evidence_sha256")
    if technical_hash is not None or "image_evidence_sha256" in metadata:
        if technical_hash is None or metadata.get("image_evidence_sha256") != technical_hash:
            raise ValueError("Receipt technical evidence binding differs from review.")
        safe["image_evidence_sha256"] = technical_hash
    result["supervised_setup"] = safe
    result["verification"] = (
        "request and candidate hashes match; operator-side runtime checks "
        "reported; not independently repeated by reviewer"
    )
    publish(root, "deployment_result.json", result)
    return result


def collect_readiness(workspace, profile_path, destination):
    from lab.health_checks import check_health, validate_profiles
    from lab.launcher_support import LabError

    root = workspace.resolve(strict=True)
    status = workflow_status(root)

    if status["structural_review"] == "not_executed":
        raise ValueError("Review must precede readiness checks.")

    profile_path = profile_path.resolve(strict=True)
    destination = destination.resolve()

    for path in (profile_path, destination):
        if path.is_relative_to(root):
            raise ValueError("Operator files must remain outside the workspace.")

    if destination.exists():
        raise ValueError("Receipt already exists.")

    profile = unique_json(small_regular(profile_path))

    try:
        validate_profiles({"demo"}, {"demo": profile}, {})
    except LabError as exc:
        raise ValueError(str(exc)) from exc

    def no_compose(*args, **kwargs):
        raise ValueError("Container command execution is disabled.")

    readiness_profile = {
        "attempts": profile.get("attempts", 12),
        "readiness": profile["readiness"],
        "versions": [],
    }

    health = check_health(readiness_profile, no_compose)

    receipt = {
        "request_id": status["request_id"],
        "request_sha256": status["request_sha256"],
        "candidate_sha256": status["candidate_sha256"],
        "validation_scope": READY_SCOPE,
        "state": (
            "application_health_ok"
            if health["state"] == "ok"
            else "application_health_failed"
        ),
        "health": {
            "state": health["state"],
            "attempts": health.get("attempts"),
            "checks": [
                {
                    key: check[key]
                    for key in ("kind", "port", "status")
                    if key in check
                }
                for check in health.get("checks", [])
            ],
        },
    }

    with destination.open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, indent=2)
        stream.write("\n")

    return receipt


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--workspace",
        required=True,
        type=Path
    )

    actions = parser.add_mutually_exclusive_group()

    actions.add_argument(
        "--review",
        action="store_true"
    )

    actions.add_argument(
        "--operator-result",
        type=Path,
        help="Import an existing operator receipt."
    )

    actions.add_argument(
        "--decision",
        choices=["accepted_for_handoff", "rejected"]
    )

    actions.add_argument(
        "--collect-readiness",
        type=Path,
        help="Check an operator-prepared demonstration application."
    )

    parser.add_argument(
        "--decision-file",
        type=Path
    )

    parser.add_argument(
        "--operator-reviewed-image",
        action="append",
        default=[]
    )

    parser.add_argument(
        "--health-profile",
        type=Path
    )

    parser.add_argument(
        "--receipt-file",
        type=Path
    )

    args = parser.parse_args()

    if bool(args.collect_readiness) != bool(args.receipt_file):
        parser.error(
            "--collect-readiness and --receipt-file "
            "must be used together."
        )

    if bool(args.decision) != bool(args.decision_file):
        parser.error(
            "--decision and --decision-file must be used together."
        )

    try:
        if args.collect_readiness:
            result = collect_readiness(
                args.workspace,
                args.collect_readiness,
                args.receipt_file
            )
            print(json.dumps(result, indent=2))
            return

        if args.decision:
            result = record_operator_decision(
                args.workspace,
                args.decision_file,
                args.decision
            )

            print(json.dumps(result, indent=2))
            return

        if args.review or args.operator_result:
            pipeline = (
                args.workspace.resolve(strict=True)
                / PIPELINE_REL
            )

            generated = pipeline / "generated"

            output_name = (
                "deployment_result.json"
                if args.operator_result
                else "review_result.json"
            )

            if (pipeline / output_name).exists():
                raise ValueError(
                    f"{output_name} already published."
                )

            review_args = [
                str(generated / "compose.yaml"),
                "--request",
                str(generated / "deployment_request.json"),
                "--publish",
            ]

            for image in args.operator_reviewed_image:
                review_args.extend([
                    "--operator-reviewed-image",
                    image
                ])

            if args.health_profile:
                review_args.extend([
                    "--health-profile",
                    str(args.health_profile)
                ])

            if args.operator_result:
                review_args.extend([
                    "--operator-result",
                    str(args.operator_result)
                ])

            if review_main(review_args, emit=False) != 0:
                parser.exit(1, "Workflow operation failed.\n")

        result = workflow_status(args.workspace)
        print(json.dumps(result, indent=2))

    except (OSError, ValueError, TypeError) as exc:
        parser.exit(1, f"ERROR: {exc}\n")


if __name__ == "__main__":
    main()
