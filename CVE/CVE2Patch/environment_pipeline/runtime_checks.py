"""Shared operator-only Docker transport and runtime identity checks."""
import json
import os
import re
import secrets
import subprocess
import tempfile
from pathlib import Path

import yaml

from .artifacts import digest, json_bytes, write_new
from .demo_policy import DIGEST, L1_RESOURCE_LIMITS, parse_image


def reviewed_pin(image, pin, evidence):
    """Match the repository, exact digest when pinned and any independent metadata."""
    repo, tag, pinned = parse_image(image)
    reviewed_repo, checksum, _ = parse_image(pin, pinned=True)
    if repo != reviewed_repo or (pinned and tag != checksum):
        raise ValueError("The independently approved digest does not match the candidate repository.")
    canonical = reviewed_repo + "@" + checksum
    if evidence is not None and canonical not in evidence["metadata"]["repo_digests"]:
        raise ValueError("Approved digest is not bound to the independently inspected image.")
    return canonical


def service_fields(pin, ports, service, approved_user=None):
    """Build the common runtime fields only after policy review."""
    fields = {"image": pin, "ports": ports, "privileged": False,
              "security_opt": ["no-new-privileges:true"], "restart": "no"}
    if "cap_drop" in service:
        fields["cap_drop"] = ["ALL"]
    if "read_only" in service:
        fields["read_only"] = service["read_only"]
    if approved_user is not None:
        fields["user"] = approved_user
    return fields


def docker_prefix(docker_sudo=False, *, interactive=False):
    base = ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock"]
    return (["/usr/bin/sudo", *([] if interactive else ["-n"]), "-H", "--"] + base
            if docker_sudo else base)


class DockerCommandError(RuntimeError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class RuntimeNotRunning(ValueError):
    """Only for a container whose image and project/service labels match."""
    code = "runtime_not_running"

    def __init__(self, state):
        super().__init__("Reviewed application container is not running.")
        self.observation = {"running": False}
        if state.get("Status") in ("created", "exited", "dead", "restarting", "paused", "removing"):
            self.observation["status"] = state["Status"]
        if type(state.get("ExitCode")) is int and 0 <= state["ExitCode"] <= 255:
            self.observation["exit_code"] = state["ExitCode"]
        if type(state.get("OOMKilled")) is bool:
            self.observation["oom_killed"] = state["OOMKilled"]


# Operator-side limits for the new L1 experiment backend, never agent input.
BOUNDED_RESOURCES = L1_RESOURCE_LIMITS


def docker_call(run_dir, *args, timeout=30, docker_sudo=False, merge_stderr=False):
    # Explicit local Docker endpoint; don't inherit COMPOSE_* or DOCKER_*
    # environment overrides. The operator owns daemon access and CLI config.
    env = {k: os.environ[k] for k in ("HOME", "LANG", "LC_ALL") if k in os.environ}
    env["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    command = [*docker_prefix(docker_sudo), *map(str, args)]
    try:
        p = subprocess.run(
            command, cwd=run_dir, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE, text=True,
            check=True, timeout=timeout,
        )
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").lower()
        code = ("docker_access_denied" if any(x in detail for x in
                ("permission denied", "password is required", "not in the sudoers", "not allowed"))
                else "docker_command_failed")
        raise DockerCommandError(code) from exc
    except subprocess.TimeoutExpired as exc:
        raise DockerCommandError("docker_timeout") from exc
    except OSError as exc:
        raise DockerCommandError("docker_unavailable") from exc
    return p.stdout


def inspect_image(call, image):
    data = json.loads(call("image", "inspect", image))
    if (not isinstance(data, list) or len(data) != 1
            or not isinstance(data[0], dict)
            or not DIGEST.fullmatch(str(data[0].get("Id", "")))):
        raise ValueError("Unexpected local image identity.")
    return data[0]


def matching_storage(host, mounts, expected, project):
    tmp = host.get("Tmpfs") or {}
    if "tmpfs" in expected:
        if (set(tmp) != {"/tmp"} or
                set(tmp["/tmp"].split(",")) != set(expected["tmpfs"][0].split(":", 1)[1].split(","))):
            return False
    elif tmp:
        return False
    volumes = []
    for mount in mounts:
        if mount.get("Type") == "tmpfs" and mount.get("Destination") == "/tmp" and tmp:
            continue
        if mount.get("Type") != "volume" or not isinstance(mount.get("Destination"), str) or mount.get("RW") is not True:
            return False
        volumes.append((mount.get("Name"), mount["Destination"]))
    wanted = [(project + "_" + label, path) for label, path in
              (v.split(":", 1) for v in expected.get("volumes", []))]
    return len(volumes) == len(wanted) and set(volumes) == set(wanted)


def verify_container(call, compose, service, runtime, expected_id, project, *, image_metadata=None, records=None):
    ids = compose("ps", "--all", "--quiet", service).split()
    if len(ids) != 1 or not re.fullmatch(r"[0-9a-f]{12,64}", ids[0]):
        raise ValueError("Expected one container belonging to this project.")
    data = json.loads(call("container", "inspect", ids[0]))
    if not isinstance(data, list) or len(data) != 1:
        raise ValueError("Unexpected runtime identity.")
    item = data[0]
    labels = item.get("Config", {}).get("Labels", {}) or {}
    if (item.get("Image") != expected_id
            or labels.get("com.docker.compose.project") != project
            or labels.get("com.docker.compose.service") != service):
        raise ValueError("Running container identity does not match approval.")
    state = item.get("State", {})
    if state.get("Running") is False:
        raise RuntimeNotRunning(state)
    if state.get("Running") is not True:
        raise ValueError("Unknown runtime container state.")
    bindings = item.get("NetworkSettings", {}).get("Ports", {}) or {}
    wanted = {}
    for port in runtime["services"][service]["ports"]:
        wanted.setdefault(f"{port['target']}/tcp", []).append(
            ("127.0.0.1", port["published"])
        )
    actual = {}
    for key, entries in bindings.items():
        if entries:
            actual[key] = sorted((x["HostIp"], x["HostPort"]) for x in entries)
    if actual != {key: sorted(values) for key, values in wanted.items()}:
        raise ValueError("Runtime loopback port bindings do not match review.")
    expected = runtime["services"][service]
    if "command" in expected:
        # Docker inspect must corroborate the fixed hardened HTTPD profile.
        cfg = item.get("Config", {})
        host = item.get("HostConfig", {})
        tmp = host.get("Tmpfs") or {}
        if (cfg.get("User") != expected["user"] or cfg.get("Cmd") != expected["command"]
                or host.get("ReadonlyRootfs") is not True
                or set(host.get("CapDrop") or []) != {"ALL"}
                or sorted((host.get("SecurityOpt") or [])) not in (
                    ["no-new-privileges:true"], ["no-new-privileges"])
                or set(tmp) != {"/tmp"}
                or set(tmp["/tmp"].split(",")) != set(expected["tmpfs"][0].split(":", 1)[1].split(","))):
            raise ValueError("Runtime hardening does not match the approved fixed profile.")
    if image_metadata is not None:
        cfg = item.get("Config", {})
        host = item.get("HostConfig", {})
        if (cfg.get("User") != expected.get("user")
                or (cfg.get("Entrypoint") or []) != image_metadata["entrypoint"]
                or (cfg.get("Cmd") or []) != expected.get("command", image_metadata["cmd"])
                or host.get("ReadonlyRootfs") is not expected["read_only"]
                or host.get("Privileged") is not False
                or set(host.get("CapDrop") or []) != {"ALL"} or host.get("CapAdd")
                or sorted((host.get("SecurityOpt") or [])) not in (
                    ["no-new-privileges:true"], ["no-new-privileges"])
                or not isinstance(item.get("Mounts"), list)
                or not matching_storage(host, item["Mounts"], expected, project)
                or any(f"{k}={v}" not in (cfg.get("Env") or [])
                       for k, v in expected.get("environment", {}).items())):
            raise ValueError("Runtime differs from the evidence-bound non-root profile.")
    if "mem_limit" in expected:
        host = item.get("HostConfig", {})
        if (host.get("Memory") != BOUNDED_RESOURCES["mem_limit"]
                or host.get("NanoCpus") != int(BOUNDED_RESOURCES["cpus"] * 10**9)
                or host.get("PidsLimit") != BOUNDED_RESOURCES["pids_limit"]):
            raise ValueError("Runtime resource limits differ from the operator-side policy.")
    if records is not None:
        record = records.setdefault(service, {"id": ids[0], "image_id": expected_id})
        if record["id"] != ids[0]:
            raise ValueError("Container changed during verification.")
        record["health"] = (state.get("Health") or {}).get("Status", "not_configured")
    return ids[0]


class ComposeRun:
    """One private Compose invocation for an independently reviewed runtime."""
    DOWN = ("down", "--volumes", "--remove-orphans")

    def __init__(self, parent, runtime, *, project_checks):
        self.project_checks = project_checks
        prefix = "runtime-" if project_checks else "cve2patch-demo-"
        self.runtime = runtime
        self.directory = directory = Path(tempfile.mkdtemp(prefix=prefix, dir=parent))
        self.project = ("demo" + secrets.token_hex(12) if project_checks else
                        "cve2patchdemo" + directory.name.rsplit("-", 1)[-1].lower())
        self.path, self.env = directory / "compose.yaml", directory / ".env"
        self.raw = yaml.safe_dump(runtime, sort_keys=True).encode()
        self.checksum = digest(self.raw)
        write_new(self.path, self.raw)
        write_new(self.env, b"")
        self.prefix = ("compose", "--project-name", self.project, "--project-directory", str(directory),
                       "--file", str(self.path), "--env-file", str(self.env))
        self.ready = self.attempted = False
        self.records = {}
        self.identities = {}

    def compose(self, *args, **kwargs):
        for path, data in ((self.path, self.raw), (self.env, b"")):
            if path.resolve(strict=True) != path or path.read_bytes() != data:
                raise ValueError("Private runtime configuration changed; operator review required.")
        return self.call(*self.prefix, *args, **kwargs)

    def remaining(self):
        label = "label=com.docker.compose.project=" + self.project
        return any(self.call(kind, "ls", *extra, "--quiet", "--filter", label).strip()
                   for kind, extra in (("container", ["--all"]), ("network", []), ("volume", [])))

    def preflight(self, call, images, status, *, legacy_tag=None):
        """Require complete metadata except for the original tag-only single demo."""
        from .image_inspector import metadata_from_inspect

        self.ready = False
        self.call, self.status = call, status
        if self.project_checks:
            self.records = status["services"]
        if not images or images.keys() != self.runtime["services"].keys():
            raise ValueError("Missing service identity.")
        if legacy_tag is not None:
            if self.project_checks or len(images) != 1 or next(iter(images.values())) is not None:
                raise ValueError("Only a historical single-service demo can omit image evidence.")
        elif any(not isinstance(meta, dict) for meta in images.values()):
            raise ValueError("Missing image evidence.")
        for name, meta in images.items():
            if self.project_checks:
                status["service"] = name
            pin = self.runtime["services"][name]["image"]
            identity = inspect_image(call, pin)["Id"]
            image = legacy_tag if meta is None else meta["image"]
            current = inspect_image(call, image)
            if current["Id"] != identity:
                raise ValueError("Local image tag and approved digest have different identities.")
            if meta is not None and (identity != meta["image_id"] or
                    metadata_from_inspect(json_bytes([current]), meta["image"]) != meta):
                raise ValueError("Local image identity or metadata changed after inspection.")
            self.identities[name] = (identity, meta)
        if self.project_checks and self.remaining():
            raise ValueError("Project already exists.")
        self.ready = True

    def verify(self):
        for name, (identity, evidence) in self.identities.items():
            if self.project_checks:
                self.status["service"] = name
            verify_container(self.call, self.compose, name, self.runtime, identity, self.project,
                             image_metadata=evidence, records=self.records)

    def check(self, target, profile, probe, health, *, before_start=None):
        def version(*args, **kwargs):
            if probe is None or tuple(args) != probe[1]:
                raise ValueError("Version probe is not bound to the reviewed service.")
            return self.compose(*probe[2], timeout=min(kwargs.get("timeout", 20), 20), merge_stderr=True)

        if not self.ready or self.attempted or target not in self.identities:
            raise ValueError("Expected one preflight per runtime attempt.")
        status = self.status
        status["stage"] = "startup"
        if self.project_checks:
            status["service"] = None
        if before_start:
            before_start()
        self.attempted = True
        self.compose("up", "--detach", "--no-build", "--pull", "never", timeout=120)
        status["stage"] = "identity"
        self.verify()
        if self.project_checks:
            status["service"] = target
        else:
            status.update(image_identity="verified", image_id=self.identities[target][0])
        status["stage"] = "readiness"
        observed = health(profile, version)
        status["stage"] = "identity"
        self.verify()
        status["stage"] = "readiness"
        if self.project_checks:
            status["service"] = target
        return observed

    def cleanup(self):
        try:
            self.compose(*self.DOWN, timeout=120)
            if not self.project_checks or not self.remaining():
                return "removed"
        except (ValueError, OSError, RuntimeError):
            pass
        return "failed"
