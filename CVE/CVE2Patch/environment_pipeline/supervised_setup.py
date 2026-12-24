"""Operator-only setup of independently reviewed, single-service demos.

Never deploy an agent workspace, pull/build images, run exploit code, or
grant the designer access to the Docker daemon. Run on a dedicated test VM.
"""

import argparse
import json
import os
import shlex
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import yaml

if __name__ == "__main__" and not __package__:
    from _script import script_package
    __package__ = script_package()

from .runtime_checks import (
    BOUNDED_RESOURCES, DockerCommandError, RuntimeNotRunning, docker_call, docker_prefix,
    inspect_image, verify_container, reviewed_pin, service_fields,
)
from .artifacts import canonical_file, digest as sha, small_regular, unique_json
from .compose_review import (
    PIPELINE_REL, READY_SCOPE, UniqueLoader, local_port,
    review_health_profile,
)
from .operator_workflow import workflow_status, publish_supervised_result

from .demo_policy import HTTPD_PROFILE, POLICY_ID, REVIEW_SUCCESS, assess_demo, bind_demo_probe


def external_file(path, root):
    path = path.absolute()
    if path.resolve(strict=True) != path or path.is_relative_to(root):
        raise ValueError("Operator input must be canonical and outside the design workspace.")
    return path, small_regular(path)


def external_destination(path, root):
    path = path.absolute()
    if (path.parent.resolve(strict=True) != path.parent
            or path.resolve() != path or path.is_relative_to(root)
            or path.exists() or path.is_symlink()):
        raise ValueError("Receipt must be a new canonical file outside the design workspace.")
    return path


def prepare_config(raw, digest_image, profile, *, image_evidence=None):
    """Build runtime only from the same strict policy as the offline review."""
    config = yaml.load(raw, Loader=UniqueLoader)
    # First assess raw shape and allowlisted fields, before extracting data.
    services = config.get("services") if isinstance(config, dict) else None
    service = next(iter(services.values())) if isinstance(services, dict) and len(services) == 1 else None
    image = service.get("image") if isinstance(service, dict) else None
    findings, normalized, selected = assess_demo(config, (image,), local_port, image_evidence=image_evidence)
    if findings:
        raise ValueError("Approved Compose is incompatible with the shared demo policy.")
    name = next(iter(services))
    reviewed_pin(image, digest_image, image_evidence)
    if review_health_profile(profile, normalized, demo_image=image) != "schema_and_bindings_ok":
        raise ValueError("Independent health profile schema or bindings failed review.")
    user = image_evidence["approved_user"] if selected == "evidence_bound_nonroot_v1" else None
    fields = service_fields(digest_image, normalized["services"][name]["ports"], service, user)
    if selected == "httpd_readonly_nonroot_v1":
        # Only the constant, reviewed profile is copied; never arbitrary argv.
        import copy
        fields.update(copy.deepcopy(HTTPD_PROFILE))
    return name, image, {"services": {name: fields}}


def write_receipt(path, receipt):
    # Reserve destination before deployment; update that reservation atomically.
    fd, tmp = tempfile.mkstemp(prefix=".receipt-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(receipt, stream, indent=2)
            stream.write("\n")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def require_compatible_cycle(workspace, status):
    history = workspace / PIPELINE_REL / "iterations"
    if not (history.exists() or history.is_symlink()):
        return
    if history.resolve(strict=True) != history:
        raise ValueError("Noncanonical design history.")
    def read(path):
        return unique_json(canonical_file(path))
    summary = read(history / "summary.json")
    attempts = summary.get("attempts")
    if (summary.get("state") != REVIEW_SUCCESS[POLICY_ID]
            or summary.get("execution_authorized") is not False
            or summary.get("review_policy") != POLICY_ID
            or type(attempts) is not int or not 1 <= attempts <= 3):
        raise ValueError("Design cycle did not reach compatibility; operator review required.")
    last = history / f"{attempts:03d}"
    record = read(last / "attempt.json")
    if (record.get("state") != REVIEW_SUCCESS[POLICY_ID]
            or any(record.get(key) != status[key] for key in
                   ("request_id", "request_sha256", "candidate_sha256"))
            or record.get("findings") != []):
        raise ValueError("Active candidate is not the final compatible iteration.")
    active_review = workspace / PIPELINE_REL / "review_result.json"
    hashes = record.get("artifact_sha256", {})
    for name in ("compose.yaml", "deployment_request.json", "review_result.json"):
        path = last / name
        if path.resolve(strict=True) != path or sha(small_regular(path)) != hashes.get(name):
            raise ValueError("Archived iteration evidence changed.")
    if sha(small_regular(active_review)) != hashes.get("review_result.json"):
        raise ValueError("Published review changed after the final iteration.")
    result = read(active_review)
    if "hypothesis_sha256" in result:
        from .design_hypothesis import catalog
        h = result["hypothesis_sha256"]
        if (not isinstance(h, str) or hashes.get("design_hypothesis.json") != h
                or sha(canonical_file(last / "design_hypothesis.json")) != h
                or sha(canonical_file(workspace / PIPELINE_REL / "generated/design_hypothesis.json")) != h
                or result.get("capabilities_catalog_sha256") != catalog()[1]):
            raise ValueError("Reviewed hypothesis or capabilities catalog changed.")


def run_setup(workspace, approved_compose, digest_image, health_profile, receipt_file,
              *, keep_running=False, docker_sudo=False, call_factory=None, health_runner=None,
              probe_catalog=None, image_evidence_path=None, bounded_resources=False, experiment_approval_path=None):
    """Run only after an operator explicitly invokes this operation.

    approved_compose must be an independently reviewed, external copy of the
    exact candidate bytes; digest_image must be independently verified and
    preloaded on the dedicated local test VM.
    """
    if call_factory is None:
        if os.geteuid() == 0:
            raise ValueError("Run the Python orchestrator as an unprivileged operator, not root.")
        call_factory = lambda directory: lambda *args, **kwargs: docker_call(
            directory, *args, docker_sudo=docker_sudo, **kwargs)
    if health_runner is None:
        from lab.health_checks import check_health
        health_runner = check_health

    root = workspace.resolve(strict=True)
    status = workflow_status(root)
    if status["structural_review"] != "no_findings_in_checked_subset":
        raise ValueError("A published review with no findings is required.")
    if status["setup"] != "not_reported":
        raise ValueError("This request already has published evidence; do not overwrite it.")
    require_compatible_cycle(root, status)
    review_path = root / PIPELINE_REL / "review_result.json"
    review = unique_json(small_regular(review_path))
    evidence_hash = review.get("image_evidence_sha256")
    evidence_dir = root / PIPELINE_REL / "technical_evidence"
    image_evidence = None
    if evidence_hash is not None or evidence_dir.exists() or evidence_dir.is_symlink() or image_evidence_path is not None:
        if evidence_hash is None or image_evidence_path is None:
            raise ValueError("Evidence-bound review requires the same external technical bundle at setup.")
        from .image_inspector import load_bundle
        image_evidence, supplied_hash = load_bundle(image_evidence_path, root)
        if supplied_hash != evidence_hash:
            raise ValueError("Technical evidence bundle hash differs from review.")
    _, approved = external_file(approved_compose, root)
    _, profile_raw = external_file(health_profile, root)
    destination = external_destination(receipt_file, root)
    if sha(approved) != status["candidate_sha256"]:
        raise ValueError("Operator-approved bytes differ from the reviewed candidate.")
    experiment_approval_hash = None
    if "hypothesis_sha256" in review:
        if experiment_approval_path is None or not bounded_resources or keep_running:
            raise ValueError("Experiment candidate requires separate bounded experiment approval.")
        _, approval_raw = external_file(experiment_approval_path, root)
        approval = unique_json(approval_raw)
        if (not isinstance(approval, dict) or type(approval.get("schema_version")) is not int
                or approval["schema_version"] != 1
                or approval.get("approval") != "explicit_operator_invocation"
                or any(approval.get(k) != status[k] for k in ("request_id", "request_sha256", "candidate_sha256"))
                or approval.get("hypothesis_sha256") != review["hypothesis_sha256"]
                or approval.get("catalog_sha256") != review["capabilities_catalog_sha256"]
                or approval.get("bundle_sha256") != evidence_hash
                or approval.get("image_digest") != digest_image
                or approval.get("profile_sha256") != sha(profile_raw)
                or not isinstance(approval.get("experiment_id"), str)
                or type(approval.get("round")) is not int or approval["round"] not in range(1, 4)):
            raise ValueError("Experiment approval does not bind the reviewed candidate and independent inputs.")
        experiment_approval_hash = sha(approval_raw)
    elif experiment_approval_path is not None:
        raise ValueError("Experiment approval requires an experiment-reviewed hypothesis.")
    profile = unique_json(profile_raw)
    service, image, runtime = prepare_config(approved, digest_image, profile, image_evidence=image_evidence)
    if bounded_resources:
        runtime["services"][service].update(BOUNDED_RESOURCES)
    if not profile.get("readiness"):
        raise ValueError("At least one independent readiness check is required.")
    # Resolve before any Docker action. The optional catalog is an internal
    # dependency injection for tests; the CLI always imports the trusted lab.
    probe_binding = None
    if profile.get("versions"):
        if probe_catalog is None:
            from lab.health_checks import VERSION_PROBES
            probe_catalog = VERSION_PROBES
        probe_binding = bind_demo_probe(image, profile, service, probe_catalog)
    if type(profile.get("attempts", 12)) is not int or profile.get("attempts", 12) not in range(1, 61):
        raise ValueError("Readiness attempts must be between 1 and 60.")

    run_dir = Path(tempfile.mkdtemp(prefix="cve2patch-demo-", dir=destination.parent))
    project = "cve2patchdemo" + run_dir.name.rsplit("-", 1)[-1].lower()
    runtime_path = run_dir / "compose.yaml"
    runtime_raw = yaml.safe_dump(runtime, sort_keys=True).encode()
    runtime_path.write_bytes(runtime_raw)
    env_path = run_dir / ".env"
    env_path.write_text("")

    binding = {key: status[key] for key in ("request_id", "request_sha256", "candidate_sha256")}
    prefix = ("compose", "--project-name", project, "--project-directory", str(run_dir),
              "--file", str(runtime_path), "--env-file", str(env_path))
    cleanup_command = shlex.join([
        *docker_prefix(docker_sudo, interactive=True),
        *prefix, "down", "--volumes", "--remove-orphans",
    ])
    receipt = {
        **binding,
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "validation_scope": READY_SCOPE,
        "state": "setup_pending",
        "health": {"state": "not_executed", "checks": []},
        "supervised_setup": {
            "scope": "operator_approved_maintained_demo",
            "approval": "explicit_operator_invocation",
            "review_policy": POLICY_ID,
            "docker_access": "operator_sudo" if docker_sudo else "operator_direct",
            "profile_sha256": sha(profile_raw),
            "runtime_compose_sha256": sha(runtime_raw),
            "project": project,
            "image_digest": digest_image,
            "image_identity": "not_assessed",
            "application_version": "not_assessed",
            "stage": "preflight",
            "cleanup": "not_required",
        },
        "operator_run_directory": str(run_dir),
        "operator_cleanup_command": cleanup_command,
    }
    metadata = receipt["supervised_setup"]
    if bounded_resources:
        metadata["resource_limits"] = dict(BOUNDED_RESOURCES)
    if experiment_approval_hash is not None:
        metadata["experiment_approval_sha256"] = experiment_approval_hash
    if evidence_hash is not None:
        metadata["image_evidence_sha256"] = evidence_hash
    # An interrupted process leaves a pending receipt rather than silently
    # reusing the same receipt path.
    with destination.open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, indent=2)
        stream.write("\n")

    call = call_factory(run_dir)
    def compose(*args, **kwargs):
        if (runtime_path.resolve(strict=True) != runtime_path or runtime_path.read_bytes() != runtime_raw
                or env_path.resolve(strict=True) != env_path or env_path.read_bytes() != b""):
            raise ValueError("Private runtime configuration changed; operator review required.")
        return call(*prefix, *args, **kwargs)

    attempted = False
    verified = False
    try:
        # Recheck binding before operational side effects. The only Compose
        # input to Docker is the private generated runtime copy above.
        if workflow_status(root) != status:
            raise ValueError("Request changed after preflight.")
        require_compatible_cycle(root, status)
        if experiment_approval_hash is not None and sha(external_file(experiment_approval_path, root)[1]) != experiment_approval_hash:
            raise ValueError("Experiment approval changed after reservation.")
        pinned = inspect_image(call, digest_image)
        original = inspect_image(call, image)
        identity = pinned["Id"]
        if original["Id"] != identity:
            raise ValueError("Local image tag and approved digest have different identities.")
        if image_evidence is not None:
            from .image_inspector import metadata_from_inspect, json_bytes
            if (identity != image_evidence["metadata"]["image_id"]
                    or metadata_from_inspect(json_bytes([original]), image) != image_evidence["metadata"]):
                raise ValueError("Local image identity or metadata changed after inspection.")
        # No pull/build; the independently verified digest must already exist.
        metadata["stage"] = "startup"
        write_receipt(destination, receipt)
        attempted = True
        compose("up", "--detach", "--no-build", "--pull", "never", timeout=120)
        metadata["stage"] = "identity"
        container_id = verify_container(call, compose, service, runtime, identity, project,
                                        image_metadata=image_evidence["metadata"] if image_evidence else None)
        metadata["image_identity"] = "verified"
        metadata["image_id"] = identity
        metadata["stage"] = "readiness"

        def version_compose(*args, **kwargs):
            # Accept exactly the trusted lab invocation and translate only the
            # target to the actual, verified service. No arbitrary exec/logs.
            if probe_binding is None or tuple(args) != probe_binding[1]:
                raise ValueError("Version probe is not bound to the reviewed service.")
            return compose(*probe_binding[2], timeout=min(kwargs.get("timeout", 20), 20), merge_stderr=True)

        health = health_runner(profile, version_compose)
        # Recheck identity after the probes; don't attribute another service's
        # response to the approved application.
        metadata["stage"] = "identity"
        if verify_container(call, compose, service, runtime, identity, project,
                                        image_metadata=image_evidence["metadata"] if image_evidence else None) != container_id:
            raise ValueError("Container changed during verification.")
        verified = True
        metadata["stage"] = "readiness"
        if health.get("state") not in ("ok", "failed"):
            raise ValueError("Unexpected health result.")
        checks = [
            {key: check[key] for key in ("kind", "port", "status") if key in check}
            for check in health.get("checks", [])
            if check.get("kind") != "version"
        ]
        if health["state"] == "ok" and not checks:
            raise ValueError("Successful health report lacks readiness observations.")
        receipt["health"] = {"state": health["state"], "attempts": health.get("attempts"),
                             "checks": checks}
        if profile.get("versions"):
            receipt["version_checks"] = [
                {key: check[key] for key in ("probe", "observed") if key in check}
                for check in health.get("checks", [])
                if check.get("kind") == "version"
            ]
            if health["state"] == "ok" and len(receipt["version_checks"]) != len(profile["versions"]):
                raise ValueError("Successful report lacks configured version observations.")
            metadata["application_version"] = (
                "verified" if health["state"] == "ok" else
                "failed" if health.get("stage") == "version" else "not_assessed"
            )
        if health["state"] == "ok":
            receipt["state"] = "application_health_ok"
            metadata["stage"] = "complete"
        else:
            receipt["state"] = "application_health_failed"
            if health.get("stage") == "version":
                metadata["stage"] = "version"
    except (Exception, KeyboardInterrupt) as exc:
        # Keep diagnosis in the private receipt, not arbitrary logs.
        receipt["operator_failure_code"] = ("interrupted" if isinstance(exc, KeyboardInterrupt)
                                            else getattr(exc, "code", "operational_check_failed"))
        observation = exc if isinstance(exc, RuntimeNotRunning) else None
        # Compose up may itself return an error after the reviewed container
        # exits. Gather only a bounded identity-checked process-state record.
        if (observation is None and attempted and metadata["stage"] == "startup"
                and not isinstance(exc, KeyboardInterrupt) and
                getattr(exc, "code", None) == "docker_command_failed"):
            try:
                verify_container(call, compose, service, runtime, identity, project,
                                 image_metadata=image_evidence["metadata"] if image_evidence else None)
            except RuntimeNotRunning as observed:
                observation = observed
            except (OSError, RuntimeError, ValueError, TypeError, KeyError):
                pass
        if observation is not None:
            receipt["operator_failure_code"] = observation.code
            receipt["runtime_observation"] = observation.observation
        # Record stage, not arbitrary logs or exception text.
        if metadata["stage"] == "identity":
            verified = False
            metadata["image_identity"] = "failed"
        receipt["health"] = {"state": "failed", "checks": []}
        receipt["state"] = "application_health_failed"
    finally:
        if attempted:
            if keep_running and verified:
                metadata["cleanup"] = "kept_by_operator"
            else:
                try:
                    compose("down", "--volumes", "--remove-orphans", timeout=120)
                    metadata["cleanup"] = "removed"
                    receipt["cleanup"] = "container_removed"
                except (OSError, RuntimeError, ValueError, KeyboardInterrupt):
                    metadata["cleanup"] = "failed"
                    receipt["cleanup"] = "review_required"
        if metadata["cleanup"] in ("removed", "not_required"):
            receipt.pop("operator_cleanup_command", None)
        receipt["finished_at_utc"] = datetime.now(timezone.utc).isoformat()
        write_receipt(destination, receipt)

    # The receipt remains outside the agent workspace even if publication fails
    # (e.g. the request was changed). Only a bounded summary is published.
    publish_supervised_result(root, destination)
    return receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--image-evidence", type=Path, help="Same independent bundle used at review.")
    parser.add_argument("--approved-compose", type=Path, required=True)
    parser.add_argument("--image-digest", required=True)
    parser.add_argument("--health-profile", type=Path, required=True)
    parser.add_argument("--receipt-file", type=Path, required=True)
    parser.add_argument("--keep-running", action="store_true")
    parser.add_argument("--bounded-resources", action="store_true", help="Operator L1 test resource ceiling, no agent-defined limits.")
    parser.add_argument("--experiment-approval", type=Path, help="Independent approval bound to an experiment hypothesis.")
    parser.add_argument("--docker-sudo", action="store_true",
                        help="Operator-only: use existing sudo authorization for fixed Docker CLI calls.")
    args = parser.parse_args(argv)
    try:
        receipt = run_setup(args.workspace, args.approved_compose, args.image_digest,
                            args.health_profile, args.receipt_file, keep_running=args.keep_running, docker_sudo=args.docker_sudo,
                            image_evidence_path=args.image_evidence, bounded_resources=args.bounded_resources,
                            experiment_approval_path=args.experiment_approval)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, yaml.YAMLError) as exc:
        parser.exit(1, f"ERRORE setup supervisionato: {exc}\n")
    print(json.dumps(receipt, indent=2), flush=True)
    return int(receipt["state"] != "application_health_ok"
               or receipt["supervised_setup"]["cleanup"] == "failed")


if __name__ == "__main__":
    sys.exit(main())
