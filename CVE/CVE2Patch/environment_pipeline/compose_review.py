#!/usr/bin/env python3
"""Offline review of Compose candidates for approved, supported applications.

Reuses the lab's health profile validator. Does not run Docker, access a
network, determine a vulnerable release, or authorize deployment.
"""

import argparse
import json
import re
import sys
from pathlib import Path

import yaml


if __name__ == "__main__" and not __package__:
    from _script import script_package
    __package__ = script_package()


from .artifacts import digest, small_regular, unique_json


class UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in result:
                raise ValueError("Non-string or duplicate YAML key.")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


SERVICE_FIELDS = {
    "image",
    "ports",
    "environment",
    "volumes",
    "networks",
    "privileged",
    "cap_drop",
    "security_opt",
    "restart",
    "depends_on",
    "read_only",
}
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
HEX256 = re.compile(r"[0-9a-f]{64}\Z")
REQUEST_ID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z"
)
PIPELINE_REL = Path("CVE/CVE2Patch/environment_pipeline")
READY_SCOPE = "non_invasive_local_application_readiness_only"


def local_port(value):
    """Normalize only literal, single, loopback TCP port mappings."""
    if isinstance(value, str):
        m = re.fullmatch(r"127\.0\.0\.1:(\d{1,5}):(\d{1,5})(?:/tcp)?", value)
        if not m:
            raise ValueError("Port is not a literal loopback TCP binding.")
        published, target = map(int, m.groups())
    elif isinstance(value, dict):
        if (
            set(value) - {"host_ip", "published", "target", "protocol", "mode"}
            or value.get("host_ip") != "127.0.0.1"
            or value.get("protocol", "tcp") != "tcp"
            or value.get("mode", "ingress") != "ingress"
        ):
            raise ValueError("Port is not a literal loopback TCP binding.")
        vals = [value.get("published"), value.get("target")]
        if not all(type(v) in (str, int) and str(v).isdigit() for v in vals):
            raise ValueError("Port value is not a literal integer.")
        published, target = map(int, vals)
    else:
        raise ValueError("Unsupported port format.")
    if not 1 <= published <= 65535 or not 1 <= target <= 65535:
        raise ValueError("Invalid port number.")
    return {
        "host_ip": "127.0.0.1",
        "published": str(published),
        "target": target,
        "protocol": "tcp",
    }


def review(config, operator_reviewed_images=(), *, supervised=False, image_evidence=None):
    if supervised:
        from .demo_policy import assess_demo
        findings, normalized, _ = assess_demo(config, operator_reviewed_images, local_port, image_evidence=image_evidence)
        return findings, normalized
    findings = []
    normalized = {"services": {}}

    def flag(where, reason):
        findings.append({"location": where, "reason": reason})

    if not isinstance(config, dict):
        flag("compose", "Expected an object.")
        return findings, normalized
    if set(config) - {"services", "volumes", "networks"}:
        flag(
            "compose", "Unknown or unsupported top-level fields require manual review."
        )
    services = config.get("services")
    if not isinstance(services, dict) or not services:
        flag("services", "Missing services.")
        return findings, normalized

    volumes = config.get("volumes", {})
    networks = config.get("networks", {})
    if not isinstance(volumes, dict):
        flag("volumes", "Invalid named volume definitions.")
        volumes = {}
    if not isinstance(networks, dict):
        flag("networks", "Invalid bridge network definitions.")
        networks = {}
    for value in volumes.values():
        if value not in (None, {}):
            flag("volumes", "Non-default named volume requires manual review.")
    for value in networks.values():
        if value not in (None, {}, {"driver": "bridge"}):
            flag("networks", "Non-default network requires manual review.")

    seen_ports = set()
    for name, service in services.items():
        where = "service"
        if (
            not isinstance(name, str)
            or not NAME.fullmatch(name)
            or not isinstance(service, dict)
        ):
            flag(where, "Invalid service name or object.")
            continue
        for field in sorted(set(service) - SERVICE_FIELDS):
            if len(field) <= 64 and NAME.fullmatch(field):
                flag(where, f"{field}: requires manual review.")
            else:
                flag(where, "Unrecognized field requires manual review.")
        if service.get("privileged", False) is not False:
            flag(where, "Privileged service is prohibited by this review policy.")
        if service.get("security_opt", []) not in ([], ["no-new-privileges:true"]):
            flag(where, "Unreviewed security options.")
        if "cap_drop" in service and service["cap_drop"] != ["ALL"]:
            flag(where, "Unexpected capability settings.")
        if service.get("restart", "no") != "no":
            flag(where, "Automatic restart requires manual review.")
        image = service.get("image")
        if not isinstance(image, str) or not image or "$" in image:
            flag(where, "Explicit immutable or versioned image reference required.")
        elif not operator_reviewed_images or image not in operator_reviewed_images:
            flag(
                where, "Image/release has not been explicitly reviewed by the operator."
            )
        elif "@" not in image and (
            ":" not in image.rsplit("/", 1)[-1] or image.endswith(":latest")
        ):
            flag(where, "Unpinned default/latest image reference.")
        env = service.get("environment", {})
        if not isinstance(env, dict):
            flag(where, "Unreviewed environment format.")
        else:
            for k, v in env.items():
                if re.search(r"PASSWORD|TOKEN|SECRET|API.?KEY", k, re.I):
                    if not isinstance(v, str) or not re.fullmatch(
                        r"\$\{[A-Z_][A-Z0-9_]*(?::?\?[^{}]*)?\}", v
                    ):
                        flag(
                            where,
                            "Credential-like setting is not an environment placeholder.",
                        )
        declared = service.get("volumes", [])
        if not isinstance(declared, list):
            flag(where, "Invalid volume mapping list.")
        else:
            for mount in declared:
                m = (
                    re.fullmatch(r"([A-Za-z0-9_.-]+):(/[^:]+)(?::(?:rw|ro))?", mount)
                    if isinstance(mount, str)
                    else None
                )
                if not m or m.group(1) not in volumes:
                    flag(
                        where,
                        "Bind, anonymous or unknown volume requires manual review.",
                    )
        net = service.get("networks", [])
        if not isinstance(net, list) or not all(
            isinstance(n, str) and n in networks for n in net
        ):
            flag(
                where, "Non-default or unknown service networks require manual review."
            )
        ports = []
        raw_ports = service.get("ports", [])
        if not isinstance(raw_ports, list):
            flag(where, "Invalid port binding list.")
        else:
            for item in raw_ports:
                try:
                    parsed = local_port(item)
                    if parsed["published"] in seen_ports:
                        flag(where, "Duplicate published port.")
                    seen_ports.add(parsed["published"])
                    ports.append(parsed)
                except ValueError as exc:
                    flag(where, str(exc))
        normalized["services"][name] = {"ports": ports}
    return findings, normalized


def review_health_profile(profile, normalized, *, demo_image=None):
    # Same schema and deterministic binding checks as the reference lab.
    # The caller supplies review data for the approved supported app, not
    # entries from the private reference dataset. No probes are executed.
    lab = Path(__file__).resolve().parent.parent / "lab"
    if (
        not (lab / "health_checks.py").is_file()
        or not (lab / "launcher_support.py").is_file()
    ):
        raise ValueError(
            "Existing lab/health_checks.py or launcher_support.py not found."
        )
    from lab.health_checks import validate_profiles, validate_bindings, VERSION_PROBES
    from lab.launcher_support import LabError

    try:
        if not isinstance(profile, dict) or set(profile) - {
            "attempts",
            "readiness",
            "versions",
        }:
            raise ValueError(
                "Expected a single reviewed application profile using the existing schema."
            )
        validate_profiles({"review": {}}, {"review": profile}, {})
        bindings = normalized
        if demo_image is not None:
            from .demo_policy import bind_demo_probe
            services = normalized["services"]
            if len(services) != 1:
                raise ValueError("Expected one reviewed demo service.")
            actual = next(iter(services))
            probe = bind_demo_probe(demo_image, profile, actual, VERSION_PROBES)
            if probe is not None:
                # The lab validator checks the legacy service name. Adapt only
                # its validation view, never the candidate or runtime service.
                bindings = {"services": {probe[0]: services[actual]}}
        validate_bindings(profile, bindings)
    except (LabError, ValueError, KeyError, TypeError):
        return "review_required"
    return "schema_and_bindings_ok"


def bind_request(candidate, request_path, candidate_hash):
    """Bind an offline review to one exact request in its design workspace."""
    candidate, request_path = candidate.absolute(), request_path.absolute()
    pipeline = candidate.parent.parent
    if len(pipeline.parents) < 3:
        raise ValueError("Unexpected workspace path.")
    root = pipeline.parents[2]
    if (
        not re.fullmatch(r"CVE2Patch-agent-test\.[A-Za-z0-9]+", root.name)
        or pipeline != root / PIPELINE_REL
        or candidate != pipeline / "generated/compose.yaml"
        or request_path != pipeline / "generated/deployment_request.json"
        or candidate.resolve(strict=True) != candidate
        or request_path.resolve(strict=True) != request_path
    ):
        raise ValueError(
            "Request and candidate must be canonical files in the same design workspace."
        )
    raw = small_regular(request_path)
    req = unique_json(raw)
    fixed = {
        "schema_version": 1,
        "status": "pending_operator_review",
        "scope": "supported_application_design_review",
        "candidate": (PIPELINE_REL / "generated/compose.yaml").as_posix(),
        "validation": "not_executed",
        "deployment": "not_executed",
        "candidate_sha256": candidate_hash,
    }
    extra = {"request_id", "requested_at_utc"}
    if (
        not isinstance(req, dict)
        or set(req) != set(fixed) | extra
        or any(type(req.get(k)) is not type(v) or req[k] != v for k, v in fixed.items())
        or not isinstance(req["request_id"], str)
        or not REQUEST_ID.fullmatch(req["request_id"])
        or not isinstance(req["requested_at_utc"], str)
        or not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z", req["requested_at_utc"]
        )
    ):
        raise ValueError("Request schema or candidate hash mismatch.")
    return root, {
        "request_id": req["request_id"],
        "request_sha256": digest(raw),
        "candidate_sha256": candidate_hash,
    }

def normalize_container_health_report(report):
    if not isinstance(report, dict):
        raise ValueError("Invalid container health report.")

    status = report.get("Status")
    if status not in ("healthy", "unhealthy"):
        raise ValueError("Health result not conclusive.")

    logs = report.get("Log", [])
    if not isinstance(logs, list) or not 1 <= len(logs) <= 100:
        raise ValueError("Missing or invalid health observations.")

    checks = []

    for item in logs:
        if (
            not isinstance(item, dict)
            or type(item.get("ExitCode")) is not int
        ):
            raise ValueError("Invalid health observation.")

        checks.append({"exit_code": item["ExitCode"]})

    if (checks[-1]["exit_code"] == 0) != (status == "healthy"):
        raise ValueError("Inconsistent health status.")

    return {
        "evidence_type": "container_health",
        "state": "ok" if status == "healthy" else "failed",
        "checks": checks,
    }

def summarize_operator_result(path, root, binding):
    """Accept only existing, explicitly supplied local readiness evidence.

    Hashes link records; they do not prove the provenance or truth of a report.
    Never execute or relay commands, credentials, raw logs or arbitrary text.
    """
    path = path.absolute()
    if path.resolve(strict=True) != path or path.is_relative_to(root):
        raise ValueError(
            "The result must be supplied by the operator outside the agent workspace."
        )
    raw = small_regular(path)
    receipt = unique_json(raw)
    if (
        not isinstance(receipt, dict)
        or receipt.get("validation_scope") != READY_SCOPE
        or any(receipt.get(k) != v for k, v in binding.items())
    ):
        raise ValueError(
            "Operator result does not match the request, candidate and readiness scope."
        )
    if "container_health_report" in receipt:
        if "health" in receipt:
            raise ValueError("Ambiguous health evidence.")

        health = normalize_container_health_report(
            receipt["container_health_report"]
        )
    else:
        health = receipt.get("health")
    if not isinstance(health, dict) or health.get("state") not in (
        "ok",
        "failed",
        "not_executed",
        "not_configured",
    ):
        raise ValueError("Missing or invalid reported health state.")
    state = health["state"]
    evidence_type = health.get("evidence_type", "lab_readiness")
    checks = health.get("checks", [])
    attempts = health.get("attempts")

    if evidence_type not in ("lab_readiness", "container_health"):
        raise ValueError("Unsupported evidence type.")

    if (
        not isinstance(checks, list)
        or len(checks) > 100
        or not all(isinstance(item, dict) for item in checks)
    ):
        raise ValueError("Invalid check records.")

    if attempts is not None and (
        type(attempts) is not int or not 1 <= attempts <= 60
    ):
        raise ValueError("Invalid attempt count.")

    if evidence_type == "container_health":
        if attempts is not None:
            raise ValueError("Total attempts not established.")

        for check in checks:
            if (
                set(check) != {"exit_code"}
                or type(check["exit_code"]) is not int
            ):
                raise ValueError("Invalid health observation.")

        if state == "ok" and (
            not checks or checks[-1]["exit_code"] != 0
        ):
            raise ValueError("Missing successful observation.")

        if state in ("not_executed", "not_configured") and checks:
            raise ValueError("Inconsistent health observations.")

    if state == "ok" and (
        receipt.get("state") != "application_health_ok"
        or not checks
        or (evidence_type == "lab_readiness" and attempts is None)
    ):
        raise ValueError("Reported success lacks consistent check evidence.")

    if receipt.get("state") == "application_health_ok" and state != "ok":
        raise ValueError("Inconsistent reported health result.")

    cleanup = receipt.get("cleanup")

    if cleanup not in (
        "container_and_network_removed_volume_retained",
        "container_removed",
        "review_required",
    ):
        cleanup = "not_reported"
    return {
        **binding,
        "validation_scope": READY_SCOPE,
        "source": "operator_supplied_result",
        "source_sha256": digest(raw),
        "verification": "request_and_candidate_hashes_match; reported outcome not independently repeated",
        "health": {
            "state": state,
            "evidence_type": evidence_type,
            "attempts": attempts,
            "checks_recorded": len(checks),
        },
        "cleanup": cleanup,
        "deployment_by_reviewer": "not_executed",
        "vulnerability_validation": "not_assessed",
    }


def review_project(generated, evidence, checksum, *, primary=None, refs=None):
    """Return a bound offline report. Experiments also require a design hypothesis."""
    from .artifacts import canonical_file
    from .demo_policy import OFFLINE_POLICY, assess_project, finding, project_resources
    from .design_hypothesis import validate_hypothesis

    candidate = generated / "compose.yaml"
    raw = canonical_file(candidate)
    _, binding = bind_request(candidate, generated / "deployment_request.json", digest(raw))
    try:
        config = yaml.load(raw, Loader=UniqueLoader)
        findings = assess_project(config, evidence, local_port)
        if not findings and primary is not None:
            main = next(s for s in config["services"].values() if "ports" in s)
            if main["image"] != primary:
                findings.append(finding("wrong_application", "Publish only the primary image.", retryable=True))
    except (yaml.YAMLError, ValueError, RecursionError, TypeError):
        findings = [finding("invalid_project", "Invalid Compose document.", retryable=True)]
    result = {**binding, "review_policy": OFFLINE_POLICY, "findings": findings,
              "structural_review": None, "collection_sha256": checksum, "deployment": "not_executed",
              "authorization": "requires_independent_operator_review", "execution_authorized": False}
    if refs is not None:
        resources = project_resources(config) if not findings else set()
        permission = {"allow_writable_rootfs": any(b["allow_writable_rootfs"] for b in evidence.values())}
        extra, hh, ch = validate_hypothesis(generated / "design_hypothesis.json", refs, permission,
                                           project=resources)
        findings.extend(extra)
        result.update(hypothesis_sha256=hh, capabilities_catalog_sha256=ch)
    result["structural_review"] = "findings" if findings else "no_findings_in_checked_subset"
    return result


def publish(root, name, result):
    if name not in ("review_result.json", "deployment_result.json"):
        raise ValueError("Invalid result name.")
    target = root / PIPELINE_REL / name
    if target.parent.resolve(strict=True) != target.parent:
        raise ValueError("Noncanonical output directory.")
    # Exclusive creation: never overwrite existing experimental evidence.
    with target.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")


def main(argv=None, *, emit=True):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--image-evidence", type=Path, help="Independent technical evidence bundle outside the workspace.")
    parser.add_argument("--require-hypothesis", action="store_true", help="Validate the experiment hypothesis alongside Compose.")
    parser.add_argument("--hypothesis-ref", action="append", default=[])
    parser.add_argument("--supervised-policy", action="store_true",
                        help="Use the strict shared maintained-demo compatibility policy.")
    parser.add_argument(
        "--operator-reviewed-image",
        action="append",
        default=[],
        help="A maintained application image independently reviewed by the operator; no automatic support verification.",
    )
    parser.add_argument(
        "--health-profile",
        type=Path,
        help="One independently matched application readiness profile, not the full reference dataset.",
    )
    parser.add_argument(
        "--request", type=Path, help="Bind to an existing design review request."
    )
    parser.add_argument(
        "--operator-result",
        type=Path,
        help="Existing operator-supplied non-invasive readiness receipt outside the workspace (never executes a test).",
    )
    parser.add_argument(
        "--publish",
        action="store_true",
        help="Publish the review or existing receipt summary to the fixed agent-readable result file; requires --request.",
    )
    args = parser.parse_args(argv)
    if (args.operator_result or args.publish) and not args.request:
        parser.error("--operator-result and --publish require --request.")
    try:
        raw = small_regular(args.candidate)
        if args.supervised_policy and args.operator_result:
            parser.error("--supervised-policy is for offline review, not legacy evidence import.")
        image_evidence = None
        image_evidence_sha256 = None
        if args.image_evidence:
            if not args.supervised_policy or not args.request:
                raise ValueError("Technical evidence requires a bound supervised review.")
            from .image_inspector import load_bundle
            evidence_root, _ = bind_request(args.candidate, args.request, digest(raw))
            image_evidence, image_evidence_sha256 = load_bundle(args.image_evidence, evidence_root)
            if args.operator_reviewed_image != [image_evidence["metadata"]["image"]]:
                raise ValueError("The exact single reviewed image must match the evidence bundle.")
        try:
            config = yaml.load(raw, Loader=UniqueLoader)
        except (yaml.YAMLError, ValueError, RecursionError):
            if not args.supervised_policy:
                raise
            from .demo_policy import finding
            findings = [finding("invalid_yaml", "Compose YAML is invalid; correct syntax without weakening protections.", retryable=True)]
            normalized = {"services": {}}
        else:
            findings, normalized = review(config, args.operator_reviewed_image,
                                          supervised=args.supervised_policy, image_evidence=image_evidence)
        hypothesis_hash = catalog_hash = None
        if args.require_hypothesis:
            if image_evidence is None:
                raise ValueError("Hypothesis review requires independent image evidence.")
            from .design_hypothesis import validate_hypothesis
            extra, hypothesis_hash, catalog_hash = validate_hypothesis(
                args.candidate.absolute().parent / "design_hypothesis.json", args.hypothesis_ref, image_evidence)
            findings.extend(extra)
        elif args.hypothesis_ref:
            raise ValueError("Hypothesis references require hypothesis review.")
        profile_result = "not_supplied"
        if args.health_profile:
            if args.supervised_policy and findings:
                # A malformed or incomplete candidate cannot be matched to the
                # operator's profile yet. Recheck once structural review passes.
                profile_result = "deferred_until_structural_review"
            else:
                profile = json.loads(small_regular(args.health_profile))
                demo_image = (next(iter(config["services"].values()))["image"]
                              if args.supervised_policy else None)
                profile_result = review_health_profile(profile, normalized, demo_image=demo_image)
                if args.supervised_policy and profile_result != "schema_and_bindings_ok":
                    from .demo_policy import finding
                    findings.append(finding("health_profile_review", "Independent health profile schema or bindings require operator review."))
        result = {
            "candidate_sha256": digest(raw),
            "structural_review": (
                "findings" if findings else "no_findings_in_checked_subset"
            ),
            "health_profile": profile_result,
            "findings": findings,
            "deployment": "not_executed",
            "authorization": "requires_independent_operator_review",
            "limitations": "Offline subset review, not proof of safety, support, or runtime behavior.",
        }
        if args.supervised_policy:
            from .demo_policy import POLICY_ID
            result["review_policy"] = POLICY_ID
            if image_evidence_sha256 is not None:
                result["image_evidence_sha256"] = image_evidence_sha256
        if args.require_hypothesis:
            result["hypothesis_sha256"] = hypothesis_hash
            result["capabilities_catalog_sha256"] = catalog_hash
        if args.request:
            root, binding = bind_request(
                args.candidate, args.request, result["candidate_sha256"]
            )
            result.update(binding)
            output_name = "review_result.json"
            if args.operator_result:
                offline_review = result

                result = summarize_operator_result(args.operator_result, root, binding)

                result["offline_review"] = {
                    "structural_review": offline_review["structural_review"],
                    "health_profile": offline_review["health_profile"],
                    "findings": offline_review["findings"],
                }

                result["authorization"] = offline_review["authorization"]

                output_name = "deployment_result.json"
            if args.publish:
                publish(root, output_name, result)
        if emit:
            print(json.dumps(result, indent=2))
    except (OSError, ValueError, TypeError, RecursionError, yaml.YAMLError):
        print(
            "Review failed: invalid file, input or local profile; no execution.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
