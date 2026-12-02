"""Reviewed build, native platform checks and non-exploit application health checks."""
import hashlib
import json
import re
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import build_opener, ProxyHandler, HTTPRedirectHandler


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


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def check_health(row, compose_call, attempts=20, delay=2):
    kind = row.get("health_kind", "")
    if not kind:
        return {"state": "not_configured"}
    url = row["health_url"]
    parsed = urlsplit(url)
    if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or parsed.username or parsed.password:
        raise LabError("Health endpoint must be HTTP on IPv4 loopback.")
    version = row["expected_version"]
    if kind not in ("grafana_json", "vite_http", "apache_http"):
        raise LabError(f"Unknown health check: {kind}")
    if not version:
        raise LabError("Missing expected application version.")
    opener = build_opener(ProxyHandler({}), NoRedirect())
    last_error = "No response"
    for attempt in range(attempts):
        try:
            with opener.open(url, timeout=3) as response:
                status = response.status
                if status != 200:
                    raise ValueError(f"Unexpected HTTP status {status}")
                if kind == "grafana_json":
                    body = json.loads(response.read(65536))
                    if body.get("version") != version or body.get("database") != "ok":
                        raise ValueError("Grafana version or database check failed")
                    return {"state": "ok", "http_status": status, "response": body}
            if kind == "vite_http":
                output = compose_call("logs", "--no-color", "--tail", "100", "web", capture=True)
                match = re.search(r"\bVITE\s+v([\d.]+)\s+ready\b", output)
            else:
                output = compose_call("exec", "-T", "apache", "httpd", "-v", capture=True)
                match = re.search(r"Server version:\s*Apache/([\d.]+)", output)
            observed = match.group(1) if match else None
            if observed != version:
                raise ValueError(f"Expected version {version}, observed {observed}")
            return {"state": "ok", "http_status": status, "observed_version": observed}
        except (OSError, ValueError, AttributeError, LabError) as exc:
            last_error = str(exc)
        if attempt + 1 < attempts:
            time.sleep(delay)
    return {"state": "failed", "expected_version": version, "error": last_error}
