"""Classify bounded documentary outcomes and independently verified receipts."""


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
