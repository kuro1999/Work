"""Experimental lifecycle: correlate lab evidence, capture windows and manual labels."""
import fcntl
import hashlib
import subprocess
from datetime import datetime
import json
import shutil
import time
from contextlib import contextmanager

import collectors as c
import storage as s
from storage import CollectionError

CONFIG = s.read_json(s.HERE / "collection_config.json")
SCENARIOS = s.read_json(s.HERE / "scenarios.json")


def lab_config():
    return s.read_json(s.LAB / "lab_config.json")


def check_config():
    if CONFIG.get("schema_version") != s.SCHEMA_VERSION or SCENARIOS.get("schema_version") != s.SCHEMA_VERSION:
        raise CollectionError("Unexpected collection schema; replace all module files together.")
    limits = {
        "default_seconds": (15, 180), "minimum_seconds": (10, 180),
        "maximum_seconds": (15, 300), "startup_grace_seconds": (5, 60),
        "trace_max_mib": (16, 1024), "log_max_mib": (1, 128),
        "min_free_mib": (1024, 16384), "snaplen_bytes": (1, 256),
        "command_timeout_seconds": (5, 120), "offline_timeout_seconds": (10, 300),
    }
    for k, (lo, hi) in limits.items():
        v = CONFIG.get(k)
        if type(v) is not int or not lo <= v <= hi:
            raise CollectionError(f"Invalid collection configuration: {k}")
    if not CONFIG["minimum_seconds"] <= CONFIG["default_seconds"] <= CONFIG["maximum_seconds"]:
        raise CollectionError("Invalid acquisition duration range.")


@contextmanager
def lock():
    root = s.private_dir(s.ROOT)
    with (root / ".collection.lock").open("a") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise CollectionError("Another collection command is active.") from exc
        yield


def ensure_disk(path, containers=1):
    # Reserve room for capture, index, journal, application stdout/stderr and free space.
    required = (CONFIG["min_free_mib"] + CONFIG["trace_max_mib"] +
                CONFIG["log_max_mib"] * (6 + 2 * containers)) * 1024**2
    if shutil.disk_usage(path).free < required:
        raise CollectionError(f"Insufficient disk space: require {required // 1024**2} MiB free.")


def target(cve):
    row = s.case(cve)
    cfg = lab_config()
    block = cfg.get("blocked_cases", {}).get(cve)
    if block:
        raise CollectionError(f"{block['state']}: {block['reason']}")
    lab_path = s.HOME / "managed_results" / cve
    lab_run = s.read_json(lab_path / "run.json")
    compose_path = lab_path / "compose.generated.json"
    if (lab_run.get("cve_id") != cve or lab_run.get("state") != "application_health_ok"
            or lab_run.get("launcher_version") != cfg["launcher_version"]
            or lab_run.get("health", {}).get("state") != "ok"
            or lab_run.get("vulhub_commit") != cfg["vulhub_commit"]
            or not lab_run.get("health_profile_sha256")
            or lab_run.get("compose_sha256") != s.sha256(compose_path)):
        raise CollectionError("Current lab run is not a verified, matching launcher 1.4 health result.")
    profile = s.read_json(s.LAB / "health_profiles.json")[cve]
    if hashlib.sha256(json.dumps(profile, sort_keys=True).encode()).hexdigest() != lab_run["health_profile_sha256"]:
        raise CollectionError("Health profile changed since the lab start.")
    compose = s.read_json(compose_path)
    project = "cve2patch-" + cve.lower()
    if compose.get("name") != project:
        raise CollectionError("Unexpected Compose project.")
    containers = c.active_containers(project)
    if set(x["service"] for x in containers) != set(compose["services"]):
        raise CollectionError("Active service set differs from normalized Compose.")
    identities = lab_run.get("image_identities", {})
    checked = datetime.fromisoformat(lab_run["checked_at_utc"])
    for x in containers:
        if datetime.fromisoformat(x["started_at"].replace("Z", "+00:00")) > checked:
            raise CollectionError("Container was started/restarted after the recorded health check.")
        ref = compose["services"][x["service"]]["image"]
        if x["image_id"] != identities.get(ref, {}).get("id"):
            raise CollectionError(f"Image ID differs from lab evidence for {x['service']}.")
    return row, lab_run, compose_path, containers


def versions():
    return c.preflight(lab_config())


def begin(cve, initial_state):
    row, lab_run, compose, containers = target(cve)
    env = versions()
    if any(lab_run.get(k) != env[k] for k in ("kernel", "docker", "compose", "falco")):
        raise CollectionError("Runtime versions differ from the lab health run.")
    with lock():
        p = s.new_run(cve)
        ensure_disk(p, len(containers))
        # Snapshot exact launcher evidence. It will not be overwritten by later starts.
        s.write_json(p / "lab_run.json", lab_run)
        shutil.copyfile(compose, p / "compose.generated.json")
        s.write_json(p / "collection_config.json", CONFIG)
        s.write_json(p / "metadata.json", {
            "schema_version": s.SCHEMA_VERSION, "cve_id": cve, "run_id": p.name,
            "created_at_utc": s.utc(), "manifest_entry": row,
            "manifest_sha256": s.sha256(s.LAB / "development_set.csv"),
            "lab_run_source": str(s.HOME / "managed_results" / cve / "run.json"),
            "lab_run_snapshot_sha256": s.sha256(p / "lab_run.json"),
            "lab_compose_sha256": s.sha256(p / "compose.generated.json"),
            "collection_config_sha256": s.sha256(p / "collection_config.json"),
            "environment": env, "containers": containers,
            "falco_configs_sha256": c.falco_fingerprint(),
            "initial_state_operator_note": initial_state,
            "scenario": SCENARIOS["default"]
        })
        (p / "evidence").mkdir(mode=0o700)
        s.write_json(p / "ground_truth.json", {
            "schema_version": s.SCHEMA_VERSION, "cve_id": cve, "run_id": p.name,
            "reproduction_status": "not_tested",
            "expected_effect": None, "observed_effect": None,
            "verification_method": None, "evidence_files": [],
            "verified_manually": False,
            "observation_description": None,
            "state_control_notes": None
        })
        case_path = p.parent.parent
        obs = case_path / "observability.json"
        if not obs.exists():
            s.write_json(obs, {"schema_version": s.SCHEMA_VERSION, "cve_id": cve,
                               "observability_status": "not_assessed",
                               "supporting_run_ids": [], "observation_points": [],
                               "candidate_falco_fields": [], "validated_falco_fields": [],
                               "limitations": []})
        if not (case_path / "analysis.md").exists():
            (case_path / "analysis.md").write_text(
                f"# {cve}\n\n## Vulnerability and expected effect\n\n## Evidence and observed system events\n\n"
                "## Falco observation points and limits\n\n## Conclusions\n", encoding="utf-8")
        s.event(p, "run_created")
    return p


def check_run(p):
    meta = s.read_json(p / "metadata.json")
    if meta.get("schema_version") != s.SCHEMA_VERSION:
        raise CollectionError("This run belongs to an older collection schema; preserve it and create a new run.")
    if (p / "quality.json").exists():
        raise CollectionError("Run already finalized; create a new run.")
    if s.sha256(p / "lab_run.json") != meta["lab_run_snapshot_sha256"]:
        raise CollectionError("Lab snapshot hash differs.")
    if s.sha256(p / "compose.generated.json") != meta["lab_compose_sha256"]:
        raise CollectionError("Compose snapshot hash differs.")
    if s.sha256(p / "collection_config.json") != meta["collection_config_sha256"]:
        raise CollectionError("Collection config snapshot hash differs.")
    if s.read_json(p / "collection_config.json") != CONFIG:
        raise CollectionError("Collection configuration changed during trial.")
    return meta


def action_markers_status(d, window):
    path = d / "actions.jsonl"
    if not path.exists():
        return "not_recorded"
    try:
        marks = [json.loads(line) for line in path.read_text().splitlines()]
        valid = (len(marks) == 2 and [m["label"] for m in marks] == ["action_start", "action_end"]
                 and window["ready_ns"] <= marks[0]["timestamp_ns"] < marks[1]["timestamp_ns"] <= window["end_ns"])
        return "valid" if valid else "invalid"
    except (ValueError, KeyError, TypeError):
        return "invalid"


def mark(cve, run_id, label):
    p = s.run_dir(cve, run_id)
    check_run(p)
    d = p / s.OBSERVATION_DIR
    w = s.read_json(d / "window.json")
    if w.get("state") != "ready":
        raise CollectionError("Capture is not in its ready window.")
    stamp = time.time_ns()
    s.append_jsonl(d / "actions.jsonl", {"label": label, "time_utc": s.utc(), "timestamp_ns": stamp})
    print(f"Marker {label}: {s.utc()}")


def capture(p, seconds):
    with lock():
        meta = check_run(p)
        if not CONFIG["minimum_seconds"] <= seconds <= CONFIG["maximum_seconds"]:
            raise CollectionError("Duration outside configured limits.")
        cve = meta["cve_id"]
        _, current_run, _, containers = target(cve)
        if current_run != s.read_json(p / "lab_run.json") or containers != meta["containers"]:
            raise CollectionError("Target or launcher record changed; start a new experimental run.")
        env = versions()
        if env != meta["environment"] or c.falco_fingerprint() != meta["falco_configs_sha256"]:
            raise CollectionError("Collector environment, Falco invocation or configuration changed; start new run.")
        ensure_disk(p, len(containers))
        d = p / s.OBSERVATION_DIR
        try:
            d.mkdir(mode=0o700)
        except FileExistsError as exc:
            raise CollectionError("Observation already attempted; do not overwrite. Create a new run.") from exc
        window = {"kind": "observation", "requested_seconds": seconds, "start_ns": time.time_ns(),
                  "start_utc": s.utc(), "state": "starting", "ready_ns": None}
        s.write_json(d / "window.json", window)
        s.event(p, "capture_started")
        result = {"kind": "observation", "acquired": False, "errors": [], "warnings": []}

        def ready():
            window.update(state="ready", ready_ns=time.time_ns(), ready_utc=s.utc())
            s.write_json(d / "window.json", window)
            s.event(p, "capture_file_open")
            print("CAPTURE OPEN: observe the target; mark action_start/action_end if performing manual interaction.", flush=True)

        print(f"Starting observation: {seconds}s requested. Wait for CAPTURE OPEN.", flush=True)
        try:
            result["trace"] = c.trace_capture(d, seconds, CONFIG, ready)
        except (CollectionError, OSError, KeyboardInterrupt, TimeoutError, subprocess.TimeoutExpired) as exc:
            result["errors"].append(f"trace: {exc}")
        finally:
            window.update(end_ns=time.time_ns(), end_utc=s.utc(), state="closed")
            s.write_json(d / "window.json", window)
            s.event(p, "capture_closed")
        # Extract the exact same time interval even when trace acquisition failed.
        for key, collect in (
            ("falco", lambda: c.journal(d, lab_config()["falco_service"], window["start_ns"], window["end_ns"], CONFIG)),
            ("application", lambda: c.application_logs(d, containers, window["start_ns"], window["end_ns"], CONFIG)),
            ("decode", lambda: c.decode_trace(d, CONFIG, containers)),
        ):
            try:
                result[key] = collect()
            except Exception as exc:
                result["errors"].append(f"{key}: {type(exc).__name__}: {exc}")
        try:
            after = c.active_containers("cve2patch-" + cve.lower())
            s.write_json(d / "containers_after.json", after)
            if after != containers:
                result["warnings"].append("Container state changed during window; inspect ground truth.")
                result["target_stable"] = False
            else:
                result["target_stable"] = True
        except (CollectionError, ValueError, OSError, KeyError) as exc:
            result["warnings"].append(f"Target post-check failed: {exc}")
            result["target_stable"] = False
        try:
            result["falco_stable"] = (c.invocation(lab_config()["falco_service"]) == env["falco_invocation_id"]
                                      and c.falco_fingerprint() == meta["falco_configs_sha256"])
        except (CollectionError, OSError) as exc:
            result["warnings"].append(f"Falco post-check failed: {exc}")
            result["falco_stable"] = False
        result["action_markers_status"] = action_markers_status(d, window)
        if result["action_markers_status"] == "invalid":
            result["warnings"].append("Action marker sequence is invalid; cannot establish a manual action interval.")
        elif result["action_markers_status"] == "not_recorded":
            result["warnings"].append("No manual action interval recorded.")
        if window["end_ns"] <= window["start_ns"]:
            result["errors"].append("Wall clock moved backwards.")
        if not result["falco_stable"]:
            result["errors"].append("Falco restarted or changed configuration during capture.")
        result["warnings"].append("Capture completeness/drop count is not established automatically.")
        if not any(result.get("decode", {}).get("target_event_counts", {}).values()):
            result["warnings"].append("No decoded events attributed to target IDs; inspect missing context or workload.")
        if result.get("falco", {}).get("empty"):
            result["warnings"].append("Falco journal interval is empty; check output routing.")
        if any(v is None for v in meta["falco_configs_sha256"].values()):
            result["warnings"].append("Some Falco config files could not be fingerprinted.")
        if result.get("falco", {}).get("drop_notice_lines", 0):
            result["warnings"].append("Possible Falco event-drop notices in journal; review raw evidence.")
        if not result.get("falco", {}).get("parsed_json_alerts", 0):
            result["warnings"].append("No parsed JSON rule alerts; inspect raw journal, including plain-text output.")
        logs = result.get("application", {})
        result["acquired"] = bool(not result["errors"] and result.get("trace", {}).get("ok")
                                  and result.get("falco", {}).get("ok")
                                  and result.get("decode", {}).get("ok")
                                  and logs and all(x.get("ok") for x in logs.values()))
        s.write_json(d / "capture_result.json", result)
        s.event(p, "capture_result", acquired=result["acquired"])
        print(json.dumps(result, indent=2))
        return result["acquired"]


def ground_truth(p):
    gt = s.read_json(p / "ground_truth.json")
    meta = s.read_json(p / "metadata.json")
    if gt.get("cve_id") != meta["cve_id"] or gt.get("run_id") != p.name:
        raise CollectionError("Ground truth identity mismatch.")
    status = gt.get("reproduction_status")
    if status not in ("not_tested", "confirmed", "not_confirmed", "inconclusive"):
        raise CollectionError("Invalid reproduction_status.")
    if status in ("confirmed", "not_confirmed"):
        for field in ("expected_effect", "observed_effect", "verification_method"):
            if not isinstance(gt.get(field), str) or not gt[field].strip():
                raise CollectionError(f"Ground truth requires {field}.")
        if gt.get("verified_manually") is not True:
            raise CollectionError("Ground truth requires explicit manual verification.")
        evidence = gt.get("evidence_files")
        if not isinstance(evidence, list) or not evidence:
            raise CollectionError("Ground truth requires at least one independent evidence file.")
        for item in evidence:
            if not isinstance(item, str):
                raise CollectionError("Evidence filenames must be strings.")
            f = p / item
            root = (p / "evidence").resolve()
            if not f.resolve().is_relative_to(root) or not f.is_file() or f.is_symlink() or f.stat().st_size == 0:
                raise CollectionError(f"Missing, empty or unsafe evidence file: {item}")
    return gt


def finish(p):
    with lock():
        meta = check_run(p)
        gt = ground_truth(p)
        path = p / s.OBSERVATION_DIR / "capture_result.json"
        capture_result = s.read_json(path) if path.exists() else {"acquired": False, "state": "missing_or_interrupted"}
        acquired = bool(capture_result.get("acquired"))
        annotations = all(isinstance(gt.get(k), str) and gt[k].strip()
                          for k in ("observation_description", "state_control_notes"))
        observation_review = bool(acquired and annotations)
        reproduction_review = bool(observation_review
                                   and capture_result.get("action_markers_status") == "valid"
                                   and gt["reproduction_status"] in ("confirmed", "not_confirmed"))
        status = "acquired_pending_review" if acquired else "incomplete"
        s.event(p, "run_finalized", capture_status=status)
        quality = {"schema_version": s.SCHEMA_VERSION, "cve_id": meta["cve_id"], "run_id": p.name,
                   "finished_at_utc": s.utc(), "capture_status": status,
                   "reproduction_status": gt["reproduction_status"],
                   "manual_annotations_complete": annotations,
                   "eligible_for_observation_review": observation_review,
                   "eligible_for_reproduction_review": reproduction_review,
                   "observability_status": "not_assessed",
                   "capture_result": capture_result,
                   "files": s.files_manifest(p),
                   "note": "Acquisition success is not scientific validity; inspect the diagnostics, observed events, and any independent ground truth before accepting."}
        s.write_json(p / "quality.json", quality)
        return quality


def verify(p):
    q = s.read_json(p / "quality.json")
    observed = s.files_manifest(p)
    return observed == q["files"]


def summary():
    rows = []
    blocks = lab_config().get("blocked_cases", {})
    for cve in s.manifest():
        base = s.ROOT / cve
        runs = sorted((base / "runs").glob("*"))
        obs_path = base / "observability.json"
        obs = s.read_json(obs_path) if obs_path.exists() else {}
        if cve in blocks:
            b = blocks[cve]
            rows.append(dict(cve_id=cve, run_id="", capture_status=b["state"],
                             reproduction_status="not_tested", observability_status="not_assessed", reason=b["reason"]))
            continue
        if not runs:
            rows.append(dict(cve_id=cve, run_id="", capture_status="not_started",
                             reproduction_status="not_tested", observability_status="not_assessed", reason=""))
        for p in runs:
            if not p.is_dir() or not s.RUN_PATTERN.fullmatch(p.name):
                continue
            qpath = p / "quality.json"
            q = s.read_json(qpath) if qpath.is_file() else {}
            # Never propagate a case-level annotation to unrelated runs.
            assessment = obs.get("observability_status", "not_assessed") if p.name in obs.get("supporting_run_ids", []) else "not_assessed"
            rows.append(dict(cve_id=cve, run_id=p.name, capture_status=q.get("capture_status", "open_or_interrupted"),
                             reproduction_status=q.get("reproduction_status", "not_tested"),
                             observability_status=assessment, reason=""))
    return s.write_index(rows), rows
