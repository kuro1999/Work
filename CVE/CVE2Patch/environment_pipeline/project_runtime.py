"""Maintained application demos only. Operator-side helpers for the experiment controller."""
from pathlib import Path
import json
import os
import secrets
import sys
import tempfile
import time
import yaml

from .compose_review import UniqueLoader, local_port, review_health_profile
from .demo_policy import assess_project, bind_demo_probe, parse_image, L1_RESOURCE_LIMITS
from .image_inspector import metadata_from_inspect, json_bytes, digest, write_new

# Existing operator CLI modules use sibling imports.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import supervised_setup as setup


def prepare(raw, bundles, pins, profile):
    config = yaml.load(raw, Loader=UniqueLoader)
    images = {b["metadata"]["image"]: b for b in bundles}
    if not bundles or len(images) != len(bundles) or len(pins) != len(bundles):
        raise ValueError("Provide one digest per independent bundle, primary first.")
    if assess_project(config, images, local_port):
        raise ValueError("Project no longer passes offline policy.")
    approved = {}
    for image, pin in zip(images, pins):
        repo, sha, _ = parse_image(pin, pinned=True)
        meta = images[image]["metadata"]
        if (repo + "@" + sha not in meta["repo_digests"] or
                (parse_image(image)[2] and parse_image(image)[1] != sha)):
            raise ValueError("Unbound project digest.")
        approved[image] = repo + "@" + sha
    services, volumes, metadata = {}, {}, {}
    for index, (name, spec) in enumerate(config["services"].items()):
        image = spec["image"]
        metadata[name] = images[image]["metadata"]
        fields = {"image": approved[image], "user": images[image]["approved_user"],
                  "read_only": spec["read_only"], "cap_drop": ["ALL"], "privileged": False,
                  "security_opt": ["no-new-privileges:true"], "restart": "no",
                  "ports": [local_port(p) for p in spec.get("ports", [])], **L1_RESOURCE_LIMITS}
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
    if (metadata[target]["image"] != primary or len(services) > 5 or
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
    sys.path.insert(0, str(setup.LAB))
    from health_checks import check_health, VERSION_PROBES
    probe = bind_demo_probe(metadata[target]["image"], profile, target, VERSION_PROBES)
    project = "demo" + secrets.token_hex(12)
    work = Path(tempfile.mkdtemp(dir=directory, prefix="runtime-"))
    path = work / "compose.yaml"
    raw = yaml.safe_dump(runtime, sort_keys=True).encode()
    write_new(path, raw)
    write_new(work / ".env", b"")
    call = transport or (lambda *a, **kw: setup.docker_call(work, *a, docker_sudo=True, **kw))
    def compose(*args, **kw):
        if (path.resolve(strict=True) != path or path.read_bytes() != raw or
                (work / ".env").resolve(strict=True) != work / ".env" or (work / ".env").read_bytes()):
            raise ValueError("Runtime input changed.")
        return call("compose", "--project-name", project, "--project-directory", str(work),
                    "--file", str(path), "--env-file", str(work / ".env"), *args, **kw)

    result = {"project": project, "runtime_sha256": digest(raw), "stage": "preflight",
              "services": {}, "cleanup": "not_required", "category": "preflight_failed"}
    write_new(directory / "runtime-plan.json", json_bytes(result))
    def verify():
        for name, meta in metadata.items():
            result["service"] = name
            cid = setup.verify_container(call, compose, name, runtime, meta["image_id"], project,
                                         image_metadata=meta)
            record = result["services"].setdefault(name, {"id": cid, "image_id": meta["image_id"]})
            if record["id"] != cid:
                raise ValueError("Container changed during readiness.")
            state = json.loads(call("container", "inspect", cid))[0]["State"]
            record["health"] = (state.get("Health") or {}).get("Status", "not_configured")
            if state.get("Running") is not True:
                raise setup.RuntimeNotRunning(state)
    def version(*args, **kw):
        if not probe or tuple(args) != probe[1]:
            raise ValueError("Unbound probe.")
        return compose(*probe[2], timeout=20, merge_stderr=True)

    def remaining():
        label = "label=com.docker.compose.project=" + project
        return any(call(kind, "ls", *extra, "--quiet", "--filter", label).strip()
                   for kind, extra in (("container", ["--all"]), ("network", []), ("volume", [])))
    attempted = False
    try:
        for name, meta in metadata.items():
            result["service"] = name
            image = runtime["services"][name]["image"]
            current = setup.inspect_image(call, meta["image"])
            if (setup.inspect_image(call, image)["Id"] != meta["image_id"] or
                    metadata_from_inspect(json_bytes([current]), meta["image"]) != meta):
                raise ValueError("Image drift.")
        if remaining():
            raise ValueError("Project already exists.")
        result.update(stage="startup", service=None)
        attempted = True
        compose("up", "--detach", "--no-build", "--pull", "never", timeout=120)
        result["stage"] = "identity"
        verify()
        result.update(stage="readiness", service=target)
        observed = (health or check_health)(profile, version)
        result["attempts"] = observed.get("attempts")
        result["checks"] = [{k: c[k] for k in ("kind", "port", "status", "probe", "observed") if k in c}
                            for c in observed.get("checks", [])]
        result["stage"] = "identity"
        verify()
        if observed["state"] == "ok":
            for _ in range(profile.get("attempts", 12) - 1):
                if not any(r["health"] == "starting" for r in result["services"].values()):
                    break
                time.sleep(2)
                verify()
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
    except setup.RuntimeNotRunning:
        result["category"] = "runtime_not_running"
    except (ValueError, KeyError, TypeError, OSError, RuntimeError) as exc:
        result["category"] = getattr(exc, "code", "verification_failed")
    finally:
        if attempted:
            result["cleanup"] = "failed"
            try:
                compose("down", "--volumes", "--remove-orphans", timeout=120)
                if not remaining():
                    result["cleanup"] = "removed"
            except (ValueError, OSError, RuntimeError):
                pass
            if result["cleanup"] != "removed":
                result["category"] = "cleanup_failed"
    return result
