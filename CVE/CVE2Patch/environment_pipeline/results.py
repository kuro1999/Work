"""Validate the private receipt and publish a bounded project outcome."""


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
