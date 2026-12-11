#!/usr/bin/env python3
"""CVE2Patch: reproducibility only. Run inside a dedicated, isolated Linux VM."""
import argparse
import csv
import hashlib
import json
import os
import subprocess
import sys
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from launcher_support import LabError, ensure_image, reviewed_builds, build_image, reviewed_mount, reviewed_runtime_options

from health_checks import check_health, validate_profiles, validate_bindings

HERE = Path(__file__).resolve().parent
CONFIG = json.loads((HERE / "lab_config.json").read_text())
PROFILES = json.loads((HERE / "health_profiles.json").read_text())
BLOCKS = CONFIG.get("blocked_cases", {})
HOME = Path(os.environ.get("CVE2PATCH_LAB_HOME", str(Path.home() / "CVE2Patch-lab"))).expanduser().resolve()
REPO = HOME / "vulhub"

def run(*args, capture=False, check=True, timeout=None, merge_stderr=False, close_stdin=False):
    try:
        p = subprocess.run([str(a) for a in args], text=True,
                           stdout=subprocess.PIPE if capture else None,
                           stdin=subprocess.DEVNULL if close_stdin else None,
                           stderr=subprocess.STDOUT if merge_stderr else None,
                           check=check, timeout=timeout)
        return p.stdout if capture else p.returncode
    except subprocess.TimeoutExpired as e:
        raise LabError(f"Command timeout ({timeout}s): {' '.join(map(str, args))}", "command_timeout") from e
    except (OSError, subprocess.CalledProcessError) as e:
        detail = getattr(e, "stdout", None)
        suffix = f" | {detail[-1000:].strip()}" if detail else ""
        raise LabError(f"Command failed: {' '.join(map(str, args))}: {e}{suffix}", "command_failed") from e


def cases():
    with (HERE / "development_set.csv").open(newline="") as f:
        entries = list(csv.DictReader(f))
        rows = {r["cve_id"]: r for r in entries}
    if len(rows) != len(entries):
        raise LabError("Duplicate CVE in development set.")
    validate_profiles(rows, PROFILES, BLOCKS)
    return rows


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n")
    tmp.replace(path)


def project(row):
    return "cve2patch-" + row["cve_id"].lower()


def results(row):
    return HOME / "managed_results" / row["cve_id"]


def source(row):
    if row["mode"] != "compose":
        raise LabError("Manual review needed for this local environment; no automatic launch.")
    base = (REPO / row["vulhub_path"]).resolve()
    if not base.is_relative_to(REPO.resolve()):
        raise LabError("Invalid Vulhub path.")
    for name in ("compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"):
        p = base / name
        if p.is_file() and p.resolve().is_relative_to(base) and run("git", "-C", REPO, "ls-files", "--error-unmatch", str(p.relative_to(REPO)), check=False, capture=True) == str(p.relative_to(REPO)) + "\n":
            return p
    raise LabError(f"No Compose file found in {base}; manual review needed.")


def preflight():
    if os.uname().machine != "x86_64":
        raise LabError("Expected the reference x86_64 laboratory VM.", "blocked_architecture")
    head = run("git", "-C", REPO, "rev-parse", "HEAD", capture=True).strip()
    if head != CONFIG["vulhub_commit"]:
        raise LabError("Vulhub checkout does not match the pinned commit. Run setup check.")
    if run("git", "-C", REPO, "diff", "--quiet", "HEAD", "--", check=False):
        raise LabError("Tracked Vulhub files changed. Review first.")
    run("systemctl", "is-active", "--quiet", "docker")
    run("systemctl", "is-active", "--quiet", CONFIG["falco_service"])
    run("sudo", "docker", "info", "--format", "{{.ServerVersion}}", capture=True)


def safe_config(config, row=None, source_dir=None, approvals=None, mount_evidence=None):
    """Conservative subset of Compose: refuse unusual host access."""
    if not config.get("services"):
        raise LabError("Empty Compose configuration.")
    for name, service in config["services"].items():
        for key in ("privileged", "devices", "device_cgroup_rules", "cap_add",
                    "security_opt", "pid", "ipc", "uts", "userns_mode", "cgroup", "cgroup_parent",
                    "volumes_from", "use_api_socket", "configs", "secrets", "provider",
                    "post_start", "pre_stop", "credential_spec", "runtime", "gpus",
                    "develop", "external_links", "links", "sysctls"):
            if service.get(key):
                raise LabError(f"{name}: {key} requires manual isolation review.")
        if service.get("network_mode") not in (None, "", "bridge", "none"):
            raise LabError(f"{name}: network_mode requires manual review.")
        # Reviewed builds are converted to images before this isolation check.
        if service.get("build") or not service.get("image"):
            raise LabError(f"{name}: local build or missing image requires manual review.")
        for volume in service.get("volumes", []):
            if not isinstance(volume, dict):
                raise LabError(f"{name}: host bind/unknown volume requires manual review.")
            if volume.get("type") == "bind":
                evidence = reviewed_mount(row, name, volume, source_dir, approvals or {})
                if mount_evidence is not None:
                    mount_evidence.append(evidence)
            elif volume.get("type") not in ("volume", "tmpfs"):
                raise LabError(f"{name}: host bind/unknown volume requires manual review.")
        # TeamCity: disable remote Java debugging.
        if row and row["cve_id"] == "CVE-2024-27198" and name == "web":
            environment = service.get("environment", {})
            if not isinstance(environment, dict):
                raise LabError("Unexpected TeamCity environment format.")

            opts = environment.get("TEAMCITY_SERVER_OPTS", "")
            environment["TEAMCITY_SERVER_OPTS"] = " ".join(
                opt for opt in opts.split()
                if not opt.startswith(("-agentlib:jdwp", "-Xrunjdwp"))
            )
            service["environment"] = environment

            service["ports"] = [
                port for port in service.get("ports", [])
                if not (
                    isinstance(port, dict)
                    and (
                        str(port.get("target")) == "5005"
                        or str(port.get("published")) == "5005"
                    )
                )
            ]
        for port in service.get("ports", []):
            if not isinstance(port, dict) or not port.get("published"):
                raise LabError(f"{name}: port requires manual review.")
            port["host_ip"] = "127.0.0.1"
        # Prevent unexpected service restart outside a deliberate session.
        service["restart"] = "no"
    for kind in ("networks", "volumes"):
        for name, entry in (config.get(kind) or {}).items():
            entry = entry or {}
            allowed_driver = (None, "bridge") if kind == "networks" else (None, "local")
            if entry.get("external") or entry.get("driver_opts") or entry.get("driver") not in allowed_driver:
                raise LabError(f"{kind}/{name}: external or custom resource requires manual review.")
            # Use only resources owned by this Compose project.
            if entry.get("name") and not entry["name"].startswith(config.get("name", "") + "_"):
                raise LabError(f"{kind}/{name}: custom resource name requires manual review.")
    if config.get("configs") or config.get("secrets"):
        raise LabError("Configs/secrets require manual review.")
    return config


def compose(row, file, *args, capture=False, timeout=None, merge_stderr=False,
            noninteractive=False):
    sudo = ("sudo", "-n") if noninteractive else ("sudo",)
    return run(*sudo, "docker", "compose", "-p", project(row),
               "--project-directory", file.parent if file.name != "compose.generated.json" else source(row).parent,
               "-f", file, *args, capture=capture, timeout=timeout, merge_stderr=merge_stderr, close_stdin=noninteractive)


def metadata():
    data = {"kernel": os.uname().release}
    for key, command in (("docker", ("docker", "--version")),
                         ("compose", ("docker", "compose", "version")),
                         ("falco", ("falco", "--version"))):
        try:
            data[key] = run(*command, capture=True, timeout=15).strip()
        except LabError:
            data[key] = None
    rules = {}
    for path in sorted(Path("/etc/falco").glob("*rules*.yaml")):
        try:
            rules[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            rules[str(path)] = None
    data["falco_rules_sha256"] = rules
    return data


def record(row, data):
    directory = results(row)
    path = directory / "run.json"
    previous = None
    if path.exists():
        previous = json.loads(path.read_text())
    # Preserve the last record produced by the previous launcher version.
    if previous and not previous.get("launcher_version"):
        legacy = directory / "history" / "legacy-v1.json"
        if not legacy.exists():
            write_json(legacy, previous)
    data = {"cve_id": row["cve_id"], "checked_at_utc": datetime.now(timezone.utc).isoformat(),
            "launcher_version": CONFIG["launcher_version"],
            "vulhub_commit": CONFIG["vulhub_commit"], **data}
    event = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ") + "-" + uuid.uuid4().hex[:8]
    write_json(directory / "history" / (event + ".json"), data)
    write_json(path, data)


def store_config(row, config, legacy, previous_runtime_config=None, previous_init_config=None, previous_health_config=None):
    path = results(row) / "compose.generated.json"
    if path.exists():
        old = json.loads(path.read_text())
        if old != config:
            if previous_health_config is not None and old == previous_health_config:
                backup = path.with_name("compose.pre-health-fix.json")
            elif previous_init_config is not None and old == previous_init_config:
                backup = path.with_name("compose.pre-init-order.json")
            elif previous_runtime_config is not None and old == previous_runtime_config:
                backup = path.with_name("compose.v1.2.json")
            elif legacy is not None and old == legacy:
                backup = path.with_name("compose.v1.json")
            else:
                raise LabError("Generated Compose differs from previous run; review results before continuing.")
            # Back up only an exactly recognized earlier normalized configuration.
            if not backup.exists():
                write_json(backup, old)
            elif json.loads(backup.read_text()) != old:
                raise LabError("Existing Compose backup differs; review results before continuing.")
    write_json(path, config)
    return path


def native_platform(config):
    platform = "linux/" + CONFIG["reference_arch"]
    for service in config["services"].values():
        requested = service.get("platform")
        if requested and requested != platform:
            raise LabError(f"Compose requests {requested}, expected {platform}.", "blocked_architecture")
        service["platform"] = platform
        service["pull_policy"] = "never"
    return platform


def start(row):
    stage, path = "preflight", None
    identities = {}
    attempted_up = False
    was_running = False
    data = {"health": {"state": "not_run"}, "image_identities": identities}
    try:
        block = BLOCKS.get(row["cve_id"])
        if block:
            data["documented_block"] = block
            raise LabError(block["reason"], block["state"])
        src = source(row)
        preflight()
        data.update(metadata())
        active = run("sudo", "docker", "ps", "--filter", "label=com.docker.compose.project",
                     "--format", '{{.Label "com.docker.compose.project"}}', capture=True).splitlines()
        was_running = project(row) in active
        if any(p.startswith("cve2patch-") and p != project(row) for p in active):
            raise LabError("Stop the other managed CVE before starting this one.")
        if was_running:
            raise LabError("This project is already running; stop it before testing a new start.")
        existing = run("sudo", "docker", "ps", "-a", "--filter",
                       f"label=com.docker.compose.project={project(row)}", "--format", "{{.ID}}", capture=True)
        data["clean_start"] = not existing.strip()
        stage = "compose_config"
        config = json.loads(compose(row, src, "config", "--format", "json", capture=True))
        if config.get("name") != project(row) or not config.get("services"):
            raise LabError("Unexpected Compose project name or empty services.")
        plans = reviewed_builds(row, config, src.parent, CONFIG.get("reviewed_builds", {}))
        mounts = []
        config = safe_config(config, row, src.parent, CONFIG.get("reviewed_mounts", {}), mounts)
        data["reviewed_mounts"] = mounts
        profile = PROFILES[row["cve_id"]]
        validate_bindings(profile, config)
        # Compare with v1 prior to adding the native-platform and no-pull settings.
        legacy = json.loads(json.dumps(config)) if not plans else None
        stage = "image_prepare"
        platform = native_platform(config)
        before_runtime = json.loads(json.dumps(config))
        runtime_options = reviewed_runtime_options(row, config, CONFIG.get("reviewed_runtime_options", {}))
        data["reviewed_runtime_options"] = runtime_options
        previous_runtime_config = before_runtime if runtime_options else None
        previous_init_config = None
        previous_health_config = None
        init_services = set()

        # Rocket.Chat: recognize initialization service.
        if row["cve_id"] == "CVE-2021-22911":
            services = config["services"]

            if set(services) != {
                "rocketchat", "mongo", "mongo-init-replica"
            }:
                raise LabError("Unexpected Rocket.Chat services.")

            init_services = {"mongo-init-replica"}

        if row["cve_id"] == "CVE-2020-11978":
            services = config["services"]
            initializer = services.get("airflow-init", {})

            if initializer.get("command") != ["initdb"]:
                raise LabError("Unexpected initialization service.")

            previous_init_config = json.loads(json.dumps(config))
            init_services = {"airflow-init"}

            for name in (
                "airflow-webserver",
                "airflow-scheduler",
                "airflow-worker",
                "flower"
            ):
                services[name].setdefault("depends_on", {})["airflow-init"] = {
                    "condition": "service_completed_successfully",
                    "required": True
                }

            previous_health_config = json.loads(json.dumps(config))

            scheduler_probe = (
                "import json, sys, urllib.request; "
                "opener = urllib.request.build_opener(urllib.request.ProxyHandler({})); "
                "d = json.load(opener.open('http://airflow-webserver:8080/health', timeout=5)); "
                "sys.exit(0 if d['scheduler']['status'] == 'healthy' "
                "and d['metadatabase']['status'] == 'healthy' else 1)"
            )

            worker_probe = (
                "import socket, sys; "
                "from airflow.executors.celery_executor import app; "
                "node = 'celery@' + socket.gethostname(); "
                "r = app.control.ping(destination=[node], timeout=5); "
                "sys.exit(0 if any(x.get(node, {}).get('ok') == 'pong' "
                "for x in r) else 1)"
            )

            services["airflow-scheduler"]["healthcheck"]["test"] = [
                "CMD", "python", "-c", scheduler_probe
            ]

            services["airflow-worker"]["healthcheck"]["test"] = [
                "CMD", "python", "-c", worker_probe
            ]

        data["platform"] = platform
        for plan in plans:
            identities[plan["image"]] = build_image(plan, platform, run)
        for service in config["services"].values():
            image = service["image"]
            if image not in identities:
                identities[image] = ensure_image(image, platform)
        data["images"] = {image: info["repo_digests"] for image, info in identities.items()}
        stage = "compose_config"
        path = store_config(row, config, legacy, previous_runtime_config, previous_init_config, previous_health_config)
        data["compose_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        stage = "container_start"
        attempted_up = True
        compose(row, path, "up", "-d", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "90")
        compose(row, path, "ps", "-a")
        stage = "health"
        data["health_profile_sha256"] = hashlib.sha256(json.dumps(profile, sort_keys=True).encode()).hexdigest()
        data["health"] = check_health(profile, lambda *args, **kwargs: compose(row, path, *args, **kwargs))
        state = {"ok": "application_health_ok", "failed": "application_health_failed",
                 "not_configured": "containers_started_application_check_pending"}[data["health"]["state"]]
        if state == "application_health_failed":
            raise LabError("Application health check failed.", state)
        # A service might exit after Compose initially reports running.
        running = compose(row, path, "ps", "--status", "running", "--services",
                          capture=True, timeout=15, noninteractive=True).splitlines()
        data["running_services_after_health"] = running
        if set(running) != set(config["services"]) - init_services:
            raise LabError("A required service is not running.", "application_health_failed")

        if init_services:
            output = compose(
                row, path, "ps", "-a", "--format", "json",
                capture=True, timeout=15, noninteractive=True
            ).strip()

            if output.startswith("["):
                states = json.loads(output)
            else:
                states = [
                    json.loads(line)
                    for line in output.splitlines()
                    if line.strip()
                ]

            completed = {
                item["Service"]
                for item in states
                if item.get("State") == "exited"
                and item.get("ExitCode") == 0
            }

            if not init_services.issubset(completed):
                raise LabError(
                    "Initialization did not complete successfully.",
                    "application_health_failed"
                )

            data["completed_init_services"] = sorted(init_services)
        data.update(state=state, stage="complete")
    except (LabError, ValueError, OSError, KeyboardInterrupt) as exc:
        state = getattr(exc, "state", "interrupted" if isinstance(exc, KeyboardInterrupt) else "command_failed")
        if state == "command_failed" and stage == "container_start":
            state = "container_start_failed"
        if state == "command_failed" and stage == "image_prepare":
            state = "image_prepare_failed"
        data.update(state=state, stage=stage, error=str(exc) or "Interrupted by user")
        # Capture diagnostics and clean up only a project started by this attempt.
        if attempted_up and path is not None:
            try:
                ids = compose(
                    row, path, "ps", "-a", "-q",
                    capture=True, timeout=15,
                    noninteractive=True
                ).split()

                if ids:
                    data["docker_health_diagnostics"] = run(
                        "sudo", "-n", "docker", "inspect",
                        "--format", "{{.Name}} {{json .State.Health}}",
                        *ids, capture=True, timeout=20
                    )
            except (LabError, OSError) as exc:
                data["health_diagnostics_error"] = str(exc)
            try:
                logs = compose(row, path, "logs", "--no-color", "--tail", "50", capture=True, timeout=15, noninteractive=True)
                data["container_logs_tail"] = logs[-16000:]
            except (LabError, OSError):
                pass
            if not was_running:
                try:
                    compose(row, path, "down", timeout=45, noninteractive=True)
                    data["cleanup"] = "completed"
                except LabError as cleanup:
                    data["cleanup"] = str(cleanup)
        record(row, data)
        print(f"Result: {state}\nEvidence: {results(row)}")
        raise
    record(row, data)
    print(f"Result: {data['state']}\nEvidence: {results(row)}")


def clean_success_count(directory, latest):
    """Count only independently recreated projects with the latest successful fingerprint."""
    if latest.get("state") != "application_health_ok":
        return 0
    fields = ("compose_sha256", "health_profile_sha256", "vulhub_commit", "kernel")
    if not all(latest.get(k) for k in fields) or not latest.get("image_identities"):
        return 0
    count = 0
    for path in (directory / "history").glob("*.json"):
        event = json.loads(path.read_text())
        if (event.get("state") == "application_health_ok" and event.get("clean_start") is True
                and all(event.get(k) == latest.get(k) for k in fields)
                and event.get("image_identities") == latest.get("image_identities")):
            count += 1
    return count


def summary(table):
    counts = Counter()
    verified_twice = 0
    for row in table.values():
        directory = results(row)
        path = directory / "run.json"
        latest = json.loads(path.read_text()) if path.exists() else {}
        block = BLOCKS.get(row["cve_id"])
        state = block["state"] if block else latest.get("state", "not_tested")
        repeats = 0 if block else clean_success_count(directory, latest)
        if not block and state == "application_health_ok" and not latest.get("health_profile_sha256"):
            state = "legacy_application_health_ok"
        counts[state] += 1
        verified_twice += repeats >= 2
        print(f'{row["cve_id"]:<16} {row["product"]:<24} {state:<45} clean={repeats}')
        if block:
            print(f"  Documented block: {block['reason']} (last recorded run: {latest.get('state', 'none')})")
    print("\nLatest states (configured blocks distinguished from measured runs):")
    for state, count in sorted(counts.items()):
        print(f"  {state}: {count}")
    print(f"  Matching clean successes >= 2: {verified_twice}")
    print("Environment checks only; no exploit or Falco detection validation.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["list", "summary", "start", "status", "stop"])
    parser.add_argument("cve", nargs="?")
    args = parser.parse_args()
    table = cases()
    if args.command == "summary":
        if args.cve:
            parser.error("summary takes no CVE ID")
        summary(table)
        return
    if args.command == "list":
        if args.cve:
            parser.error("list takes no CVE ID")
        for r in table.values():
            state = BLOCKS.get(r["cve_id"], {}).get("state", r["mode"])
            print(f'{r["selection_order"]:>2}  {r["cve_id"]:<16} {r["product"]:<24} {r["attack_vector"]:<8} {state}')
        return
    if not args.cve or args.cve.upper() not in table:
        parser.error("Choose a CVE from the development set (use list).")
    row = table[args.cve.upper()]
    if args.command == "start":
        start(row)
    else:
        path = results(row) / "compose.generated.json"
        # Failed preflight may have an audit record but no Compose file.
        if args.command == "status":
            if row["cve_id"] in BLOCKS:
                print(json.dumps(BLOCKS[row["cve_id"]], indent=2))
            if path.is_file():
                compose(row, path, "ps", "-a")
            else:
                print("No managed Compose file yet.")
            if (results(row) / "run.json").is_file():
                print((results(row) / "run.json").read_text())
        else:
            if not path.is_file():
                print("No managed Compose file; nothing to stop.")
                return
            compose(row, path, "down")  # intentionally no -v


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Interrupted by user.", file=sys.stderr)
        sys.exit(130)
    except (LabError, ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
