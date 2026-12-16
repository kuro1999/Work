"""Deterministic recommendation only; no provider calls or tool execution."""
import argparse
import json
from pathlib import Path

POLICY = json.loads(Path(__file__).with_name("routing_policy.json").read_text(encoding="utf-8"))
TIERS = [t["id"] for t in POLICY["tiers"]]
STOP_REASONS = {"missing_input", "denied", "safety_stop", "quota_limit"}
OUTCOMES = ["new", "passed", "quality_failed", "unavailable", *sorted(STOP_REASONS)]


def route(task, data, outcome="new", current=None, escalations=0, free_available=True):
    def result(action, reason, tier=None):
        model = next((t for t in POLICY["tiers"] if t["id"] == tier), None)
        return {"policy_version": POLICY["version"], "action": action,
                "reason": reason, "tier": tier,
                "model": model["model"] if model else None,
                "model_ref": model["model_ref"] if model else None,
                "escalations_used": escalations,
                "automatic_execution": False}
    if task not in POLICY["task_tiers"] or data not in POLICY["data_classes"]:
        return result("stop", "Unknown or unsupported input; operator review required.")
    if data == "restricted":
        return result("stop", "Restricted context must not be sent to a model.")
    if outcome not in OUTCOMES or escalations < 0:
        return result("stop", "Invalid routing state.")
    if outcome in STOP_REASONS:
        return result("stop", "No escalation for " + outcome + ".")
    if outcome == "passed":
        return result("finish", "Independent review accepted the output.")
    minimum = TIERS.index(POLICY["task_tiers"][task])
    if data == "project_approved" or not free_available:
        minimum = max(1, minimum)
    if outcome == "new":
        return result("select_manually", "Initial model recommendation.", TIERS[minimum])
    if current not in TIERS:
        return result("stop", "Current tier required for escalation review.")
    if escalations >= POLICY["max_escalations"]:
        return result("stop", "Escalation budget reached.")
    next_level = max(minimum, TIERS.index(current) + 1)
    if next_level >= len(TIERS):
        return result("stop", "No higher tier; operator review required.")
    return result("approval_required", "Operator must review quality or availability before switching.", TIERS[next_level])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--task", required=True, choices=POLICY["task_tiers"])
    p.add_argument("--data", required=True, choices=POLICY["data_classes"])
    p.add_argument("--outcome", default="new", choices=OUTCOMES)
    p.add_argument("--current", choices=TIERS)
    p.add_argument("--escalations", type=int, default=0)
    p.add_argument("--no-free", action="store_true", help="Free model unavailable or not approved")
    args = p.parse_args()
    print(json.dumps(route(args.task, args.data, args.outcome, args.current,
                           args.escalations, not args.no_free), indent=2))


if __name__ == "__main__":
    main()
