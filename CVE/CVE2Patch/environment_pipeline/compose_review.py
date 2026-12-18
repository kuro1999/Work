#!/usr/bin/env python3
"""Offline review of Compose candidates for approved, supported applications.

Reuses the lab's health profile validator. Does not run Docker, access a
network, determine a vulnerable release, or authorize deployment.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

import yaml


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
    "image", "ports", "environment", "volumes", "networks",
    "privileged", "cap_drop", "security_opt", "restart",
    "depends_on", "read_only",
}
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")


def small_regular(path):
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 65536:
        raise ValueError("Expected a regular non-symlink file up to 64 KiB.")
    data = path.read_bytes()
    if not data or len(data) > 65536:
        raise ValueError("File length outside the review limit.")
    return data


def local_port(value):
    """Normalize only literal, single, loopback TCP port mappings."""
    if isinstance(value, str):
        m = re.fullmatch(r"127\.0\.0\.1:(\d{1,5}):(\d{1,5})(?:/tcp)?", value)
        if not m:
            raise ValueError("Port is not a literal loopback TCP binding.")
        published, target = map(int, m.groups())
    elif isinstance(value, dict):
        if (set(value) - {"host_ip", "published", "target", "protocol", "mode"} or
                value.get("host_ip") != "127.0.0.1" or
                value.get("protocol", "tcp") != "tcp" or
                value.get("mode", "ingress") != "ingress"):
            raise ValueError("Port is not a literal loopback TCP binding.")
        vals = [value.get("published"), value.get("target")]
        if not all(type(v) in (str, int) and str(v).isdigit() for v in vals):
            raise ValueError("Port value is not a literal integer.")
        published, target = map(int, vals)
    else:
        raise ValueError("Unsupported port format.")
    if not 1 <= published <= 65535 or not 1 <= target <= 65535:
        raise ValueError("Invalid port number.")
    return {"host_ip": "127.0.0.1", "published": str(published),
            "target": target, "protocol": "tcp"}


def review(config, operator_reviewed_images=()):
    findings = []
    normalized = {"services": {}}

    def flag(where, reason):
        findings.append({"location": where, "reason": reason})

    if not isinstance(config, dict):
        flag("compose", "Expected an object.")
        return findings, normalized
    if set(config) - {"services", "volumes", "networks"}:
        flag("compose", "Unknown or unsupported top-level fields require manual review.")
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
        if not isinstance(name, str) or not NAME.fullmatch(name) or not isinstance(service, dict):
            flag(where, "Invalid service name or object.")
            continue
        if set(service) - SERVICE_FIELDS:
            flag(where, "Unknown or execution-sensitive service fields require manual review.")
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
            flag(where, "Image/release has not been explicitly reviewed by the operator.")
        elif "@" not in image and (":" not in image.rsplit("/", 1)[-1] or image.endswith(":latest")):
            flag(where, "Unpinned default/latest image reference.")
        env = service.get("environment", {})
        if not isinstance(env, dict):
            flag(where, "Unreviewed environment format.")
        else:
            for k, v in env.items():
                if re.search(r"PASSWORD|TOKEN|SECRET|API.?KEY", k, re.I):
                    if not isinstance(v, str) or not re.fullmatch(r"\$\{[A-Z_][A-Z0-9_]*(?::?\?[^{}]*)?\}", v):
                        flag(where, "Credential-like setting is not an environment placeholder.")
        declared = service.get("volumes", [])
        if not isinstance(declared, list):
            flag(where, "Invalid volume mapping list.")
        else:
            for mount in declared:
                m = re.fullmatch(r"([A-Za-z0-9_.-]+):(/[^:]+)(?::(?:rw|ro))?", mount) if isinstance(mount, str) else None
                if not m or m.group(1) not in volumes:
                    flag(where, "Bind, anonymous or unknown volume requires manual review.")
        net = service.get("networks", [])
        if not isinstance(net, list) or not all(isinstance(n, str) and n in networks for n in net):
            flag(where, "Non-default or unknown service networks require manual review.")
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


def review_health_profile(profile, normalized):
    # Same schema and deterministic binding checks as the reference lab.
    # The caller supplies review data for the approved supported app, not
    # entries from the private reference dataset. No probes are executed.
    lab = Path(__file__).resolve().parent.parent / "lab"
    if not (lab / "health_checks.py").is_file() or not (lab / "launcher_support.py").is_file():
        raise ValueError("Existing lab/health_checks.py or launcher_support.py not found.")
    sys.path.insert(0, str(lab))
    from health_checks import validate_profiles, validate_bindings
    from launcher_support import LabError
    try:
        if not isinstance(profile, dict) or set(profile) - {"attempts", "readiness", "versions"}:
            raise ValueError("Expected a single reviewed application profile using the existing schema.")
        validate_profiles({"review": {}}, {"review": profile}, {})
        validate_bindings(profile, normalized)
    except (LabError, ValueError, KeyError, TypeError):
        return "review_required"
    return "schema_and_bindings_ok"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--operator-reviewed-image", action="append", default=[],
                        help="A maintained application image independently reviewed by the operator; no automatic support verification.")
    parser.add_argument("--health-profile", type=Path,
                        help="One independently matched application readiness profile, not the full reference dataset.")
    args = parser.parse_args()
    try:
        raw = small_regular(args.candidate)
        config = yaml.load(raw, Loader=UniqueLoader)
        findings, normalized = review(config, args.operator_reviewed_image)
        profile_result = "not_supplied"
        if args.health_profile:
            profile = json.loads(small_regular(args.health_profile))
            profile_result = review_health_profile(profile, normalized)
        result = {
            "candidate_sha256": hashlib.sha256(raw).hexdigest(),
            "structural_review": "findings" if findings else "no_findings_in_checked_subset",
            "health_profile": profile_result,
            "findings": findings,
            "deployment": "not_executed",
            "authorization": "requires_independent_operator_review",
            "limitations": "Offline subset review, not proof of safety, support, or runtime behavior.",
        }
        print(json.dumps(result, indent=2))
    except (OSError, ValueError, TypeError, RecursionError, yaml.YAMLError):
        print("Review failed: invalid file, input or local profile; no execution.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
