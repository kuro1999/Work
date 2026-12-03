"""Bounded local readers for the reference Linux VM. No exploit execution."""
import json
import os
import platform
import shutil
import subprocess
import time
from pathlib import Path

from storage import CollectionError, sha256

SUDO = ["sudo", "-n"]


def command(args, timeout=30):
    try:
        p = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, errors="replace", timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise CollectionError(f"Command unavailable or timed out: {args[0]}: {e}") from e
    if p.returncode:
        raise CollectionError(f"Command failed ({p.returncode}): {' '.join(args)}: {p.stderr[-800:]}")
    return p.stdout


def preflight(lab_config):
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise CollectionError("Expected dedicated Linux x86_64 VM.")
    if os.geteuid() == 0:
        raise CollectionError("Use normal VM user after sudo -v, not sudo python.")
    required = ("sudo", "docker", "systemctl", "journalctl", "falco", "sysdig", "timeout", "prlimit")
    missing = [c for c in required if not shutil.which(c)]
    if missing:
        raise CollectionError("Missing prerequisites: " + ", ".join(missing))
    command(SUDO + ["true"])
    command(["systemctl", "is-active", "--quiet", "docker"])
    command(["systemctl", "is-active", "--quiet", lab_config["falco_service"]])
    help_text = command(["sysdig", "--help"])
    if "--modern-bpf" not in help_text or "-M" not in help_text:
        raise CollectionError("Sysdig build must support modern eBPF and timed capture.")
    return {
        "kernel": platform.release(),
        "docker": command(["docker", "--version"]).strip(),
        "compose": command(["docker", "compose", "version"]).strip(),
        "falco": command(["falco", "--version"]).strip(),
        "sysdig": command(["sysdig", "--version"]).strip(),
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "falco_invocation_id": invocation(lab_config["falco_service"]),
    }


def invocation(service):
    value = command(["systemctl", "show", service, "--property=InvocationID", "--value"]).strip()
    if not value:
        raise CollectionError("Cannot identify active Falco service invocation.")
    return value


def active_containers(project):
    raw = command(SUDO + ["docker", "ps", "--filter", "label=com.docker.compose.project",
                          "--format", "{{.ID}} {{.Label \"com.docker.compose.project\"}}"])
    running = [line.split() for line in raw.splitlines() if line.strip()]
    if any(len(r) != 2 for r in running):
        raise CollectionError("Unexpected docker ps output.")
    if any(name.startswith("cve2patch-") and name != project for _, name in running):
        raise CollectionError("Another managed CVE is running.")
    ids = [cid for cid, name in running if name == project]
    if not ids:
        raise CollectionError("No active target containers; start via lab.py.")
    data = json.loads(command(SUDO + ["docker", "inspect", *ids]))
    result = []
    for c in data:
        labels = c["Config"]["Labels"]
        if labels.get("com.docker.compose.project") != project or not c["State"]["Running"]:
            raise CollectionError("Container changed during inspection.")
        if c["HostConfig"].get("Privileged") or c["HostConfig"].get("NetworkMode") == "host":
            raise CollectionError("Unexpected privileged or host-network container.")
        for bindings in (c["NetworkSettings"].get("Ports") or {}).values():
            for binding in bindings or []:
                if binding["HostIp"] != "127.0.0.1":
                    raise CollectionError("Non-loopback published port; review isolation.")
        result.append({
            "id": c["Id"], "name": c["Name"].lstrip("/"),
            "service": labels.get("com.docker.compose.service"),
            "image_id": c["Image"], "image_ref": c["Config"]["Image"],
            "started_at": c["State"]["StartedAt"],
            "restart_count": c["RestartCount"],
            "log_driver": c["HostConfig"]["LogConfig"]["Type"],
        })
    return sorted(result, key=lambda x: x["id"])


def falco_fingerprint():
    """Fingerprint local configuration files, not their sensitive contents."""
    result = {}
    root = Path("/etc/falco")
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.suffix in (".yaml", ".yml"):
            try:
                result[str(p)] = sha256(p)
            except OSError:
                result[str(p)] = None
    return result


def bounded_output(args, path, limit_mib, timeout):
    """Fixed command, separate stderr and limited output file. No shell."""
    path = Path(path)
    privileged = args[:2] == SUDO
    payload = args[2:] if privileged else args
    wrapper = (SUDO if privileged else []) + [
        "timeout", "--signal=TERM", "--kill-after=5s", str(timeout),
        "prlimit", f"--fsize={limit_mib * 1024 * 1024}", "--", *payload]
    with path.open("xb") as out, path.with_suffix(path.suffix + ".stderr").open("xb") as err:
        try:
            p = subprocess.run(wrapper, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                               timeout=timeout + 10, check=False)
            status = {"returncode": p.returncode, "ok": p.returncode == 0}
        except (OSError, subprocess.TimeoutExpired) as exc:
            status = {"returncode": None, "ok": False, "error": str(exc)}
    status["bytes"] = path.stat().st_size
    status["empty"] = status["bytes"] == 0
    status["size_limit_reached"] = status["bytes"] >= limit_mib * 1024 * 1024
    status["ok"] = status["ok"] and not status["size_limit_reached"]
    return status


def trace_capture(path, seconds, cfg, on_ready):
    """Capture a bounded unfiltered host-wide stream; stop only our own invocation."""
    trace = path / "events.scap"
    trace.touch(mode=0o600, exist_ok=False)
    hard_timeout = seconds + cfg["startup_grace_seconds"] + 15
    args = SUDO + ["timeout", "--signal=INT", "--kill-after=5s", str(hard_timeout),
                   "prlimit", f'--fsize={cfg["trace_max_mib"] * 1024 * 1024}', "--",
                   "sysdig", "--modern-bpf", "-q", "-v", "-M", str(seconds), "-s", str(cfg["snaplen_bytes"]),
                   "-w", str(trace)]
    ready = False
    interrupted = False
    start = time.monotonic()
    with (path / "sysdig.stdout.log").open("xb") as out, (path / "sysdig.stderr.log").open("xb") as err:
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=out, stderr=err)
        try:
            while proc.poll() is None:
                if not ready and trace.stat().st_size > 0:
                    ready = True
                    on_ready()
                time.sleep(0.25)
            rc = proc.wait()
        except KeyboardInterrupt:
            interrupted = True
            # Terminal interrupts normally reach the timeout wrapper as well.
            # Do not signal unrelated processes; its hard timeout is the final bound.
            print("\nInterrupted: waiting for this bounded collector to stop...", flush=True)
            rc = proc.wait(timeout=hard_timeout + 10)
        finally:
            # Never start another capture while this one is still running.
            if proc.poll() is None:
                proc.wait(timeout=hard_timeout + 10)
    elapsed = time.monotonic() - start
    size = trace.stat().st_size
    capped = size >= cfg["trace_max_mib"] * 1024 * 1024
    return {"ok": rc == 0 and ready and not interrupted and size > 0 and not capped and elapsed >= seconds - 2,
            "size_limit_reached": capped,
            "returncode": rc, "ready_observed": ready, "interrupted": interrupted,
            "wall_seconds": round(elapsed, 3), "bytes": size,
            "capture_scope": "host_wide_unfiltered_supported_events",
            "drops": None, "drops_note": "Unknown unless explicitly established from collector diagnostics."}


def decode_trace(path, cfg, containers=()):
    """Offline lightweight event index. Keep the original trace authoritative."""
    trace = path / "events.scap"
    index = path / "events_index.tsv"
    result = bounded_output(
        ["sysdig", "-r", str(trace), "-p", "*%evt.num\t%evt.rawtime\t%evt.type\t%container.id"],
        index, cfg["log_max_mib"], cfg["offline_timeout_seconds"])
    count = malformed = 0
    first_ns = last_ns = None
    target_counts = {c["id"]: 0 for c in containers}
    with index.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) == 4 and parts[0].strip().isdigit() and parts[1].strip().isdigit():
                count += 1
                stamp = int(parts[1])
                first_ns = stamp if first_ns is None else min(first_ns, stamp)
                last_ns = stamp if last_ns is None else max(last_ns, stamp)
                cid = parts[3].strip()
                if len(cid) >= 12:
                    matches = [full for full in target_counts if full.startswith(cid)]
                    if len(matches) == 1:
                        target_counts[matches[0]] += 1
            else:
                malformed += 1
    result.update(decoded_events=count, malformed_lines=malformed,
                  first_event_ns=first_ns, last_event_ns=last_ns,
                  target_event_counts=target_counts,
                  target_counts_note="Only events with unambiguous matching container ID; missing context is not assigned.")
    result["ok"] = result["ok"] and count > 0 and malformed == 0
    return result


def journal(path, service, start_ns, end_ns, cfg):
    # journalctl accepts fractional Unix timestamp syntax.
    start = f"@{start_ns // 10**9}.{(start_ns % 10**9) // 1000:06d}"
    end = f"@{end_ns // 10**9}.{(end_ns % 10**9) // 1000:06d}"
    raw = path / "falco.journal.jsonl"
    status = bounded_output(SUDO + ["journalctl", "-b", "-u", service, "--since", start,
                            "--until", end, "--no-pager", "-o", "json"],
                            raw, cfg["log_max_mib"], cfg["command_timeout_seconds"])
    alerts = 0
    other = malformed = drop_notices = 0
    with raw.open(encoding="utf-8", errors="replace") as source, (path / "falco.jsonl").open("x", encoding="utf-8") as dest:
        for line in source:
            try:
                record = json.loads(line)
                msg = record.get("MESSAGE")
                if isinstance(msg, str) and ("event drop" in msg.lower() or "syscall drop" in msg.lower()):
                    drop_notices += 1
                try:
                    alert = json.loads(msg) if isinstance(msg, str) else None
                except ValueError:
                    alert = None
                if isinstance(alert, dict) and isinstance(alert.get("rule"), str) and "output" in alert:
                    dest.write(json.dumps(alert, ensure_ascii=False) + "\n")
                    alerts += 1
                else:
                    other += 1
            except (ValueError, AttributeError):
                malformed += 1
    status.update(parsed_json_alerts=alerts, other_journal_entries=other,
                  malformed_journal_lines=malformed, drop_notice_lines=drop_notices,
                  alert_count_complete=False,
                  note="Only JSON rule alerts are parsed; plain alerts remain in raw journal. No alert does not imply no event.")
    status["ok"] = status["ok"] and malformed == 0
    return status


def application_logs(path, containers, start_ns, end_ns, cfg):
    start = f"{start_ns // 10**9}.{start_ns % 10**9:09d}"
    end = f"{end_ns // 10**9}.{end_ns % 10**9:09d}"
    d = path / "application"
    d.mkdir(mode=0o700)
    result = {}
    for c in containers:
        # Docker logs may legitimately put application stderr on the stderr stream.
        filename = c["id"] + ".log"
        result[c["id"]] = bounded_output(SUDO + ["docker", "logs", "--timestamps", "--since", start,
                                                        "--until", end, c["id"]], d / filename,
                                         cfg["log_max_mib"], cfg["command_timeout_seconds"])
        result[c["id"]]["service"] = c["service"]
        result[c["id"]]["note"] = "Read both .log and .log.stderr; Docker exposes stdout and stderr separately."
    return result
