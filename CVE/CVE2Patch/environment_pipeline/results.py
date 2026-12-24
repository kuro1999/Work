"""Receipt validation and outcome classification. Preserve historical serialized categories."""
from .artifacts import canonical_file, digest, unique_json
from .compose_review import PIPELINE_REL, READY_SCOPE
from .demo_policy import POLICY_ID, L1_RESOURCE_LIMITS
from .store import read

BINDING = ("request_id", "request_sha256", "candidate_sha256")
RESOURCE_LIMITS = L1_RESOURCE_LIMITS


def classify(receipt):
    """No log interpretation or guessed root causes; uncertain events stop."""
    m = receipt["supervised_setup"]
    stage = m["stage"]
    cleanup = m["cleanup"]
    result = {"stage": stage, "cleanup": cleanup, "health": receipt["health"]["state"],
              "repairable": False, "category": "unknown_failure"}
    if cleanup == "failed" or cleanup == "kept_by_operator":
        result["category"] = "cleanup_requires_operator"
        return result
    if receipt["state"] == "application_health_ok":
        if (cleanup != "removed" or stage != "complete" or m["image_identity"] != "verified"
                or result["health"] != "ok"):
            raise ValueError("Successful run lacks complete cleanup/identity/readiness evidence.")
        result["category"] = "runtime_validated"
        return result
    if receipt["state"] != "application_health_failed" or result["health"] != "failed":
        raise ValueError("Pending or inconsistent receipt; operator recovery required.")
    code = receipt.get("operator_failure_code")
    observation = receipt.get("runtime_observation")
    if code == "interrupted":
        result["category"] = "interrupted"
    elif code == "runtime_not_running" and isinstance(observation, dict) and observation.get("running") is False:
        if observation.get("oom_killed") is True:
            result["category"] = "resource_constraint"
        elif observation.get("status") == "exited":
            result["category"] = "startup_failure"
            result["repairable"] = cleanup == "removed"
        if observation.get("status") in ("created", "exited", "dead", "restarting", "paused", "removing"):
            result["container_status"] = observation["status"]
        for k in ("exit_code", "oom_killed"):
            value = observation.get(k)
            if k == "exit_code" and type(value) is int and 0 <= value <= 255 or k == "oom_killed" and type(value) is bool:
                result[k] = value
    elif stage == "preflight" or code in ("docker_access_denied", "docker_unavailable", "docker_timeout"):
        result["category"] = "infrastructure_or_preflight_failure"
    elif stage == "identity":
        result["category"] = "identity_verification_failed"
    elif stage == "version":
        result["category"] = "version_check_failed"
    elif stage == "readiness" and code is None and m["image_identity"] == "verified":
        result["category"] = "readiness_failure"
        result["repairable"] = cleanup == "removed"
    return result


def validate_receipt(store, workspace, receipt_path, profile_hash, image_digest):
    raw = canonical_file(receipt_path)
    receipt = unique_json(raw)
    published = read(workspace / PIPELINE_REL / "deployment_result.json")
    m = receipt["supervised_setup"]
    binding = store.state["binding"]
    if (any(receipt.get(k) != binding[k] or published.get(k) != binding[k] for k in BINDING)
            or receipt.get("validation_scope") != READY_SCOPE or published.get("validation_scope") != READY_SCOPE
            or published.get("source_sha256") != digest(raw) or published.get("source") != "operator_supplied_result"
            or published.get("health", {}).get("state") != receipt["health"]["state"]
            or published.get("vulnerability_validation") != "not_assessed"
            or m.get("scope") != "operator_approved_maintained_demo"
            or m.get("approval") != "explicit_operator_invocation" or m.get("review_policy") != POLICY_ID
            or m.get("image_evidence_sha256") != store.config["bundle_sha256"]
            or m.get("profile_sha256") != profile_hash or m.get("image_digest") != image_digest
            or m.get("resource_limits") != RESOURCE_LIMITS
            or m.get("experiment_approval_sha256") != store.state["approval_sha256"]
            or not isinstance(receipt.get("finished_at_utc"), str)
            or m.get("cleanup") != published.get("supervised_setup", {}).get("cleanup")):
        raise ValueError("Runtime receipt or published summary binding mismatch.")
    return receipt, published


def classify_project(receipt, observation, approval):
    if (receipt != observation or observation["runtime_sha256"] != approval["runtime_sha256"]
            or observation["category"] == "runtime_validated" and observation["cleanup"] != "removed"):
        raise ValueError("Unverified runtime observation.")
    result = {k: observation[k] for k in ("category", "service", "stage", "cleanup")}
    result["repairable"] = (result["cleanup"] == "removed"
                            and result["category"] == "readiness_failed")
    return result
