"""Maintained application demos only. Operator-side helpers for the experiment controller."""
import os
import time
import yaml

from .compose_review import UniqueLoader, local_port, review_health_profile
from .demo_policy import assess_project, bind_demo_probe, L1_RESOURCE_LIMITS
from .artifacts import json_bytes, write_new

from . import runtime_checks as setup


def check_profile(profile, services, target, release):
    """Require a positive application observation for each internal service."""
    versions = [v.get("expected") for v in profile.get("versions", [])]
    covered = set()
    assertions = set()
    for check in profile["readiness"]:
        fields = check.get("json_fields", {})
        links = check.get("dependencies", {})
        if (not isinstance(fields, dict) or not isinstance(links, dict)
                or (fields or links) and check.get("kind") != "http"):
            raise ValueError("JSON assertions require an HTTP check.")
        if "version" in fields:
            versions.append(fields["version"])
        for name, key in links.items():
            assertion = (check.get("port"), check.get("path"), key)
            if (name in covered or not isinstance(key, str) or not key or key == "version"
                    or type(check.get("port")) is not int or not isinstance(check.get("path"), str)
                    or type(check.get("status")) is not int or assertion in assertions
                    or fields.get(key) not in ("ok", "healthy", "ready", "up", "connected")
                    or not 200 <= check["status"] < 300):
                raise ValueError("Expected distinct positive dependency status fields.")
            assertions.add(assertion)
            covered.add(name)
    if covered != set(services) - {target}:
        raise ValueError("Bind each dependency to its application health field.")
    if release is not None and (not versions or any(version != release for version in versions)):
        raise ValueError("Health profile must verify the exact application release.")


def verify_observations(profile, observed):
    """Corroborate lab results before recording application or dependency health."""
    expected = profile["readiness"] + profile.get("versions", [])
    checks = observed.get("checks", [])
    if len(checks) != len(expected):
        raise ValueError("Incomplete health or version observations.")
    dependencies = {}
    for index, (spec, actual) in enumerate(zip(expected, checks)):
        if index >= len(profile["readiness"]):
            if (actual.get("kind"), actual.get("probe"), actual.get("observed")) != (
                    "version", spec["probe"], spec["expected"]):
                raise ValueError("Unexpected version observation.")
            continue
        if any(actual.get(k) != spec[k] for k in ("kind", "port")):
            raise ValueError("Unexpected readiness observation.")
        if spec["kind"] == "http":
            if (actual.get("path") != spec["path"] or actual.get("status") != spec["status"]
                    or actual.get("fields", {}) != spec.get("json_fields", {})):
                raise ValueError("Missing or incorrect HTTP evidence.")
            dependencies.update(spec.get("dependencies", {}))
    return dependencies


def prepare(raw, bundles, pins, profile, *, release=None):
    config = yaml.load(raw, Loader=UniqueLoader)
    images = {b["metadata"]["image"]: b for b in bundles}
    if not bundles or len(images) != len(bundles) or len(pins) != len(bundles):
        raise ValueError("Provide one digest per independent bundle, primary first.")
    if assess_project(config, images, local_port):
        raise ValueError("Project no longer passes offline policy.")
    approved = {image: setup.reviewed_pin(image, pin, images[image])
                for image, pin in zip(images, pins)}
    services, volumes, metadata = {}, {}, {}
    for index, (name, spec) in enumerate(config["services"].items()):
        image = spec["image"]
        metadata[name] = images[image]["metadata"]
        ports = [local_port(p) for p in spec.get("ports", [])]
        fields = setup.service_fields(approved[image], ports, spec, images[image]["approved_user"])
        fields.update(L1_RESOURCE_LIMITS)
        for key in ("depends_on", "environment", "tmpfs"):
            if key in spec:
                fields[key] = spec[key]
        for number, path in enumerate(spec.get("volumes", [])):
            label = f"data{index}_{number}"
            volumes[label] = {}
            fields.setdefault("volumes", []).append(label + ":" + path)
        services[name] = fields
    target = next(n for n, s in services.items() if s["ports"])
    primary = next(iter(images))
    if (not isinstance(profile, dict) or type(profile.get("attempts", 12)) is not int
            or not isinstance(profile.get("readiness"), list)
            or not isinstance(profile.get("versions", []), list)
            or not all(isinstance(c, dict) for c in profile["readiness"] + profile.get("versions", []))):
        raise ValueError("Invalid project readiness profile.")
    check_profile(profile, services, target, release)
    if (metadata[target]["image"] != primary or
            review_health_profile(profile, {"services": {target: services[target]}},
                                  demo_image=primary) != "schema_and_bindings_ok"):
        raise ValueError("Invalid target, project size or independent health bindings.")
    runtime = {"services": services}
    if volumes:
        runtime["volumes"] = volumes
    return runtime, metadata, target


def run(plan, directory, *, transport=None, health=None):
    """Run only the regenerated project in a private directory. Always attempt teardown."""
    runtime, metadata, target, profile = plan
    if transport is None and os.geteuid() == 0:
        raise ValueError("Operator must not run as root.")
    from lab.health_checks import check_health, VERSION_PROBES
    probe = bind_demo_probe(metadata[target]["image"], profile, target, VERSION_PROBES)
    run = setup.ComposeRun(directory, runtime, project_checks=True)
    call = transport or (lambda *a, **kw: setup.docker_call(run.directory, *a, docker_sudo=True, **kw))
    result = {"project": run.project, "runtime_sha256": run.checksum, "stage": "preflight",
              "services": {}, "cleanup": "not_required", "category": "preflight_failed"}
    write_new(directory / "runtime-plan.json", json_bytes(result))
    try:
        run.preflight(call, metadata, result)
        observed = run.check(target, profile, probe, health or check_health)
        result["attempts"] = observed.get("attempts")
        result["checks"] = [{k: c[k] for k in ("kind", "port", "status", "probe", "observed") if k in c}
                            for c in observed.get("checks", [])]
        if observed["state"] == "ok":
            dependencies = verify_observations(profile, observed)
            for summary, observation in zip(result["checks"], observed["checks"]):
                if "version" in observation.get("fields", {}):
                    summary["observed"] = observation["fields"]["version"]
            for _ in range(profile.get("attempts", 12) - 1):
                if not any(r["health"] == "starting" for r in result["services"].values()):
                    break
                time.sleep(2)
                result["stage"] = "identity"
                run.verify()
        result.update(stage="readiness", service=target)
        if observed["state"] == "failed":
            result["category"] = "version_failed" if observed.get("stage") == "version" else "readiness_failed"
        elif observed["state"] == "ok":
            result.update(category="runtime_validated", stage="complete", service=None)
            for name, record in result["services"].items():
                if name in dependencies:
                    record["application_check"] = dependencies[name]
                if (name == target or name in dependencies) and record["health"] == "not_configured":
                    record["health"] = "application_verified"
                elif record["health"] != "healthy":
                    result.update(category="health_unverified" if record["health"] == "not_configured"
                                  else "readiness_failed", service=name, stage="readiness")
                    break
        else:
            raise ValueError("Unknown health result.")
    except setup.RuntimeNotRunning as exc:
        result["category"] = "runtime_not_running"
        result["runtime_observation"] = exc.observation
    except (ValueError, KeyError, TypeError, OSError, RuntimeError) as exc:
        result["category"] = getattr(exc, "code", "verification_failed")
    finally:
        if run.attempted:
            result["cleanup"] = run.cleanup()
            if result["cleanup"] != "removed":
                result["category"] = "cleanup_failed"
    return result
