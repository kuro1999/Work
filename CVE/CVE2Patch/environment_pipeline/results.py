"""Classify documentary outcomes and independently verified receipts."""

import os
import stat
import tempfile
import uuid
from pathlib import Path

from .artifacts import digest, json_bytes, write_new

DOCUMENTARY_REPORT_DIR = ".cve2patch-documentary-reports"


def documentary_input_id(case_id, source_hash):
    """Stable provenance key; not an approval or a unique evaluation ID."""
    if case_id is None or source_hash is None:
        return None
    return digest(f"cve2patch-input/v1\0{case_id.upper()}\0{source_hash}".encode("utf-8"))


def log_documentary_report(report):
    """Write one operator-only offline assessment report outside the workspace."""
    logged = dict(report)
    logged["evaluation_id"] = uuid.uuid4().hex
    filename = logged["evaluation_id"] + ".json"
    logged["logging"] = {"status": "saved", "file": filename}
    try:
        directory = Path.home().resolve(strict=True) / DOCUMENTARY_REPORT_DIR
        directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise ValueError("Report directory must be owned and private.")
        # Publish only a complete file. Linking is exclusive (no replacement).
        with tempfile.TemporaryDirectory(prefix=".pending-", dir=directory) as staging:
            staged = Path(staging) / filename
            write_new(staged, json_bytes(logged))
            os.link(staged, directory / filename, follow_symlinks=False)
    except (OSError, ValueError):
        # Preserve the input assessment; do not claim a report has been saved.
        logged["logging"] = {"status": "not_saved", "file": None,
                             "reason_code": "report_write_failed"}
        logged["exit_code"] = 1
    return logged


def documentary_outcome(findings, *, input_error=False):
    """Classify formal input checks, never design or runtime success."""
    if input_error:
        status, exit_code = "input_error", 1
    elif findings:
        status, exit_code = "review_required", 2
    else:
        status, exit_code = "input_checked", 0
    codes = list(dict.fromkeys(item["code"] for item in findings))
    return {
        "status": status,
        "exit_code": exit_code,
        "evaluation": {
            "scope": "documentary_input_only",
            "stage": "input_audit",
            "reason_codes": codes or ["formal_input_checks_passed"],
            "agent_design": "not_executed",
            "structural_review": "not_executed",
            "runtime_validation": "not_executed",
        },
        "execution_authorized": False,
    }


def design_outcome(observation=None, *, reason=None):
    """Summarize an existing offline review, without granting authorization."""
    structural = "not_verified"
    design = "not_confirmed"
    evidence = {}
    if reason == "request_not_created":
        status, code = "design_incomplete", 2
        structural = "not_executed"
        design = "request_not_created"
    elif reason == "preparation_failed":
        status, code = "design_error", 1
        structural = "not_executed"
        design = "not_executed"
    elif reason is not None:
        status, code = "design_error", 1
    else:
        # The operator workflow returns these hashes after checking the binding.
        keys = ("request_sha256", "candidate_sha256")
        valid = (
            isinstance(observation, dict)
            and all(isinstance(observation.get(key), str) and len(observation[key]) == 64
                    and all(c in "0123456789abcdef" for c in observation[key]) for key in keys)
            and observation.get("execution_by_workflow") == "not_executed"
            and observation.get("approval") == "requires_independent_operator_review"
        )
        if not valid:
            status, code, reason = "design_error", 1, "invalid_review_observation"
        else:
            evidence = {key: observation[key] for key in keys}
            design = "request_present"
            observed = observation.get("structural_review")
            if observed == "no_findings_in_checked_subset":
                structural = observed
                status, code, reason = "offline_review_passed", 0, "no_findings_in_checked_subset"
            elif observed == "findings":
                structural = observed
                status, code, reason = "structural_review_failed", 2, "structural_findings_reported"
            else:
                structural = "not_executed" if observed == "not_executed" else "unknown"
                status, code, reason = "review_required", 2, "review_outcome_not_confirmed"
    return {
        "status": status,
        "exit_code": code,
        "evaluation": {
            "scope": "supervised_offline_design",
            "stage": "preparation" if reason == "preparation_failed" else "design_review",
            "reason_codes": [reason],
            "agent_design": design,
            "structural_review": structural,
            "runtime_validation": "not_executed",
            "evidence": evidence,
        },
        "deployment": "not_executed",
        "execution_authorized": False,
        "limitations": "Offline observation only; independent operator approval remains required.",
    }


def classify(receipt, observation, approval):
    if (receipt != observation or receipt.get("runtime_sha256") != approval["runtime_sha256"]
            or any(receipt.get(k) != approval[k] for k in ("request_id", "request_sha256", "candidate_sha256"))
            or receipt["category"] == "runtime_validated" and (
                receipt["cleanup"] != "removed" or receipt["stage"] != "complete"
                or receipt["service"] is not None)):
        raise ValueError("Unverified runtime observation.")
    result = {k: receipt[k] for k in ("category", "service", "stage", "cleanup")}
    result["repairable"] = result["cleanup"] == "removed" and result["category"] == "readiness_failed"
    if result["category"] == "runtime_not_running":
        state = receipt.get("runtime_observation", {})
        if state.get("oom_killed") is True:
            result["category"] = "resource_constraint"
        elif state.get("running") is False and state.get("status") == "exited":
            result["category"] = "startup_failure"
    return result
