#!/usr/bin/env python3
"""CVE2Patch: reproducibility only. Run inside a dedicated, isolated Linux VM."""
import argparse
import csv
import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import build_opener, ProxyHandler

HERE = Path(__file__).resolve().parent
CONFIG = json.loads((HERE / "lab_config.json").read_text())
HOME = Path(os.environ.get("CVE2PATCH_LAB_HOME", str(Path.home() / "CVE2Patch-lab"))).expanduser().resolve()
REPO = HOME / "vulhub"

class LabError(Exception):
    pass


def run(*args, capture=False, check=True):
    try:
        p = subprocess.run([str(a) for a in args], text=True,
                           stdout=subprocess.PIPE if capture else None,
                           check=check)
        return p.stdout if capture else p.returncode
    except (OSError, subprocess.CalledProcessError) as e:
        raise LabError(f"Command failed: {' '.join(map(str, args))}: {e}") from e


def cases():
    with (HERE / "development_set.csv").open(newline="") as f:
        return {r["cve_id"]: r for r in csv.DictReader(f)}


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
    head = run("git", "-C", REPO, "rev-parse", "HEAD", capture=True).strip()
    if head != CONFIG["vulhub_commit"]:
        raise LabError("Vulhub checkout does not match the pinned commit. Run setup check.")
    if run("git", "-C", REPO, "diff", "--quiet", "HEAD", "--", check=False):
        raise LabError("Tracked Vulhub files changed. Review first.")
    run("systemctl", "is-active", "--quiet", "docker")
    run("systemctl", "is-active", "--quiet", CONFIG["falco_service"])
    run("sudo", "docker", "info", "--format", "{{.ServerVersion}}", capture=True)


def safe_config(config):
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
        # Start only prebuilt images here, no automatic Dockerfile execution.
        if service.get("build") or not service.get("image"):
            raise LabError(f"{name}: local build or missing image requires manual review.")
        for volume in service.get("volumes", []):
            if not isinstance(volume, dict) or volume.get("type") not in ("volume", "tmpfs"):
                raise LabError(f"{name}: host bind/unknown volume requires manual review.")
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


def compose(row, file, *args, capture=False):
    return run("sudo", "docker", "compose", "-p", project(row),
               "--project-directory", file.parent if file.name != "compose.generated.json" else source(row).parent,
               "-f", file, *args, capture=capture)


def check_health(row):
    if not row["health_url"]:
        return {"state": "not_configured"}
    opener = build_opener(ProxyHandler({}))
    for _ in range(20):
        try:
            with opener.open(row["health_url"], timeout=3) as response:
                body = json.load(response)
            if body.get("version") == row["expected_version"] and body.get("database") == "ok":
                return {"state": "ok", "response": body}
        except (OSError, ValueError):
            pass
        time.sleep(2)
    return {"state": "failed", "expected_version": row["expected_version"]}


def record(row, config, health):
    images = {}
    for service in config["services"].values():
        image = service["image"]
        try:
            images[image] = json.loads(run("sudo", "docker", "image", "inspect", image,
                                           "--format", "{{json .RepoDigests}}", capture=True))
        except (LabError, ValueError):
            images[image] = None
    rules = {}
    for path in sorted(Path("/etc/falco").glob("*rules*.yaml")):
        try:
            rules[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            rules[str(path)] = None
    data = {"cve_id": row["cve_id"], "checked_at_utc": datetime.now(timezone.utc).isoformat(),
            "vulhub_commit": CONFIG["vulhub_commit"], "kernel": os.uname().release,
            "docker": run("docker", "--version", capture=True).strip(),
            "compose": run("docker", "compose", "version", capture=True).strip(),
            "falco": run("falco", "--version", capture=True).strip(),
            "falco_rules_sha256": rules, "images": images, "health": health,
            "state": {"ok": "application_health_ok", "failed": "application_health_failed",
                      "not_configured": "containers_started_application_check_pending"}[health["state"]]}
    write_json(results(row) / "run.json", data)
    return data["state"]


def start(row):
    src = source(row)
    preflight()
    active = run("sudo", "docker", "ps", "--filter", "label=com.docker.compose.project",
                 "--format", '{{.Label "com.docker.compose.project"}}', capture=True).splitlines()
    if any(p.startswith("cve2patch-") and p != project(row) for p in active):
        raise LabError("Stop the other managed CVE before starting this one.")
    config = json.loads(compose(row, src, "config", "--format", "json", capture=True))
    if config.get("name") != project(row):
        raise LabError("Unexpected Compose project name.")
    config = safe_config(config)
    path = results(row) / "compose.generated.json"
    if path.exists() and json.loads(path.read_text()) != config:
        raise LabError("Generated Compose differs from previous run; review results before continuing.")
    write_json(path, config)
    # No automatic build; no exploit or vulnerability check is performed.
    compose(row, path, "up", "-d", "--no-build", "--wait", "--wait-timeout", "90")
    compose(row, path, "ps", "-a")
    health = check_health(row)
    state = record(row, config, health)
    print(f"Result: {state}\nEvidence: {results(row)}")
    if health["state"] == "failed":
        raise LabError("Application health check failed. Review logs/status and stop when done.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["list", "start", "status", "stop"])
    parser.add_argument("cve", nargs="?")
    args = parser.parse_args()
    table = cases()
    if args.command == "list":
        if args.cve:
            parser.error("list takes no CVE ID")
        for r in table.values():
            print(f'{r["selection_order"]:>2}  {r["cve_id"]:<16} {r["product"]:<24} {r["attack_vector"]:<8} {r["mode"]}')
        return
    if not args.cve or args.cve.upper() not in table:
        parser.error("Choose a CVE from the development set (use list).")
    row = table[args.cve.upper()]
    if args.command == "start":
        start(row)
    else:
        path = results(row) / "compose.generated.json"
        if not path.is_file():
            raise LabError("No managed Compose file yet. Nothing to manage.")
        # Never act on the earlier manually-created Compose project.
        if args.command == "status":
            compose(row, path, "ps", "-a")
            if (results(row) / "run.json").is_file():
                print((results(row) / "run.json").read_text())
        else:
            compose(row, path, "down")  # intentionally no -v


if __name__ == "__main__":
    try:
        main()
    except (LabError, ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
