"""Shared operator-only Docker transport and runtime identity checks."""
import json
import os
import re
import subprocess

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
        if mount.get("Type") != "volume" or mount.get("Destination") != "/data" or mount.get("RW") is not True:
            return False
        volumes.append(mount.get("Name"))
    return volumes == [project + "_" + v.split(":")[0] for v in expected.get("volumes", [])]


def verify_container(call, compose, service, runtime, expected_id, project, *, image_metadata=None):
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
    return ids[0]
