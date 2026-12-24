"""Maintained application demos only. Operator-side helpers for the experiment controller."""
import os
import time
import yaml

from .compose_review import UniqueLoader, local_port, review_health_profile
from .demo_policy import assess_project, bind_demo_probe, L1_RESOURCE_LIMITS
from .artifacts import json_bytes, write_new

from . import runtime_checks as setup


def prepare(raw, bundles, pins, profile):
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
        if "volumes" in spec:
            label = "data" + str(index)
            volumes[label] = {}
            fields["volumes"] = [label + ":/data"]
        services[name] = fields
    target = next(n for n, s in services.items() if s["ports"])
    primary = next(iter(images))
    if (not isinstance(profile, dict) or type(profile.get("attempts", 12)) is not int
            or not isinstance(profile.get("readiness"), list)
            or not isinstance(profile.get("versions", []), list)
            or not all(isinstance(c, dict) for c in profile["readiness"] + profile.get("versions", []))):
        raise ValueError("Invalid project readiness profile.")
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
            checks = result["checks"]
            expected = [(c["kind"], c["port"]) for c in profile["readiness"]]
            expected.extend(("version", c["probe"]) for c in profile.get("versions", []))
            if [(c.get("kind"), c.get("probe") if c.get("kind") == "version" else c.get("port"))
                    for c in checks] != expected:
                raise ValueError("Incomplete health or version observations.")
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
                if name == target and record["health"] == "not_configured":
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
