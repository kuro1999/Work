"""Reviewed build, native platform checks and non-exploit application health checks."""
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path


class LabError(Exception):
    def __init__(self, message, state="review_required"):
        super().__init__(message)
        self.state = state


def probe(*args):
    try:
        return subprocess.run([str(x) for x in args], text=True, capture_output=True)
    except OSError as exc:
        raise LabError(str(exc), "command_failed") from exc


def native_image(image, platform):
    """Return inspected native image identity or None if absent/unavailable."""
    p = probe("sudo", "docker", "image", "inspect", "--platform", platform,
              "--format", "{{json .}}", image)
    if p.returncode:
        return None
    data = json.loads(p.stdout)
    if f'{data.get("Os")}/{data.get("Architecture")}' != platform:
        return None
    return {"id": data["Id"], "platform": platform, "repo_digests": data.get("RepoDigests") or []}


def ensure_image(image, platform):
    info = native_image(image, platform)
    if info:
        return info
    p = probe("sudo", "docker", "pull", "--platform", platform, image)
    if p.stdout:
        print(p.stdout, end="")
    if p.stderr:
        print(p.stderr, end="")
    message = (p.stdout + "\n" + p.stderr).lower()
    if p.returncode:
        if any(s in message for s in ("no matching manifest", "does not match the specified platform",
                                     "no match for platform", "does not match the requested platform")):
            raise LabError(f"{image}: no native {platform} variant reported by Docker.", "blocked_architecture")
        raise LabError(f"Image pull failed: {image}: {(p.stderr or p.stdout).strip()}", "image_pull_failed")
    info = native_image(image, platform)
    if not info:
        # Distinguish an inspect failure from a confirmed foreign image.
        local = probe("sudo", "docker", "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", image)
        if not local.returncode and local.stdout.strip() != platform:
            raise LabError(f"{image}: local image is {local.stdout.strip()}, expected {platform}.",
                           "blocked_architecture")
        raise LabError(f"Could not verify native image {image}.", "image_inspect_failed")
    return info


def reviewed_builds(row, config, source_dir, approvals):
    """Only turn an explicitly approved, unchanged build into a local image ref.
    Actual build occurs separately after Compose safety validation.
    """
    plans = []
    for name, service in config["services"].items():
        build = service.get("build")
        if not build:
            continue
        approval = approvals.get(row["cve_id"])
        if not approval or approval["service"] != name or not isinstance(build, dict):
            raise LabError(f"{name}: unreviewed local build.")
        if set(build) - {"context", "dockerfile"}:
            raise LabError(f"{name}: unsupported build parameters; review required.")
        context = Path(build.get("context", "")).resolve()
        file = context / build.get("dockerfile", "Dockerfile")
        if context != source_dir.resolve() or file.resolve() != (context / approval["dockerfile"]).resolve():
            raise LabError(f"{name}: unexpected build context or Dockerfile.")
        if not file.is_file() or file.is_symlink() or not file.resolve().is_relative_to(context):
            raise LabError(f"{name}: invalid Dockerfile.")
        data = file.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != approval["dockerfile_sha256"]:
            raise LabError(f"{name}: Dockerfile hash does not match the reviewed file.")
        if service.get("image"):
            raise LabError(f"{name}: unexpected explicit image with build.")
        lines = data.decode("utf-8").splitlines(keepends=True)
        if not lines or lines[0].strip() != "FROM " + approval["base_tag"]:
            raise LabError(f"{name}: unexpected base image.")
        # Pin the base in a temporary copy only; the upstream checkout is never changed.
        base = f'{approval["base_tag"]}@{approval["base_digest"]}'
        lines[0] = "FROM " + base + "\n"
        plans.append({"service": name, "image": approval["local_image"], "base": base,
                      "dockerfile_sha256": digest, "dockerfile": "".join(lines)})
        service.pop("build")
        service["image"] = approval["local_image"]
    return plans


def reviewed_mount(row, service, volume, source_dir, approvals):
    """Allow only an exact reviewed regular file, mounted read-only."""
    if row is None or source_dir is None:
        raise LabError(f"{service}: host bind/unknown volume requires manual review.")
    if set(volume) - {"type", "source", "target", "read_only", "bind"}:
        raise LabError(f"{service}: unsupported bind options require manual review.")
    options = volume.get("bind") or {}
    if not isinstance(options, dict) or set(options) - {"create_host_path"}:
        raise LabError(f"{service}: unsupported bind options require manual review.")
    root = Path(source_dir).resolve()
    src = Path(volume.get("source", ""))
    for approval in approvals.get(row["cve_id"], []):
        expected = root / approval["source"]
        if approval["service"] != service or approval["target"] != volume.get("target"):
            continue
        if not src.is_absolute() or src != expected:
            continue
        if not src.is_file() or src.is_symlink() or src.resolve() != expected or not src.is_relative_to(root):
            raise LabError(f"{service}: bind source must be a regular, non-symlink file in the reviewed source directory.")
        observed = hashlib.sha256(src.read_bytes()).hexdigest()
        if observed != approval["sha256"]:
            raise LabError(f"{service}: bind source hash does not match the reviewed file.")
        volume["read_only"] = True
        volume["bind"] = {"create_host_path": False}
        return {"service": service, "source": approval["source"], "target": approval["target"],
                "sha256": observed, "read_only": True}
    raise LabError(f"{service}: host bind/unknown volume requires manual review.")


def reviewed_runtime_options(row, config, approvals):
    """Apply only the reviewed, application-specific JVM compatibility option."""
    approval = approvals.get(row["cve_id"])
    if approval is None:
        return []
    expected = {"JAVA_TOOL_OPTIONS": "-XX:-UseContainerSupport"}
    if (row["cve_id"] != "CVE-2023-46604" or approval.get("service") != "activemq"
            or approval.get("image") != "vulhub/activemq:5.17.3"
            or approval.get("environment") != expected):
        raise LabError("Unexpected runtime compatibility approval; review required.")
    service = config["services"].get(approval["service"])
    if not service or service.get("image") != approval["image"]:
        raise LabError("Reviewed runtime option does not match the actual service and image.")
    environment = service.get("environment")
    if environment is None:
        environment = {}
    if not isinstance(environment, dict):
        raise LabError("Unexpected Compose environment format.")
    if "JAVA_TOOL_OPTIONS" in environment and environment["JAVA_TOOL_OPTIONS"] != expected["JAVA_TOOL_OPTIONS"]:
        raise LabError("Existing JAVA_TOOL_OPTIONS differs from the reviewed setting; review required.")
    service["environment"] = {**environment, **expected}
    return [dict(approval)]


def build_image(plan, platform, run):
    base = ensure_image(plan["base"], platform)
    # Reviewed Dockerfile has no COPY/ADD or external build-time downloads.
    # An empty temporary context prevents unrelated/untracked files entering the build.
    with tempfile.TemporaryDirectory(prefix="cve2patch-build-") as directory:
        path = Path(directory) / "Dockerfile"
        path.write_text(plan["dockerfile"])
        run("sudo", "docker", "build", "--platform", platform, "--network=none",
            "-t", plan["image"], "-f", path, directory)
    image = native_image(plan["image"], platform)
    if not image:
        raise LabError("Could not verify resulting local image.", "image_inspect_failed")
    return {**image, "build": {"base": plan["base"], "base_identity": base,
                               "dockerfile_sha256": plan["dockerfile_sha256"]}}
