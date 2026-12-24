"""Bounded offline design/review loop for maintained application demos only.

The active generated files remain compatible with the existing request plugin.
Each completed attempt is copied out before releasing the active request.
No Docker, privilege elevation or operational approvals occur here.
"""
import hashlib
import json
from pathlib import Path
import subprocess
from datetime import datetime, timezone

import yaml

from .compose_review import PIPELINE_REL, bind_request, small_regular, unique_json, UniqueLoader
from .demo_policy import POLICY_ID, contract_prompt, OFFLINE_POLICY, OFFLINE_CONTRACT


def canonical_file(path):
    if path.resolve(strict=True) != path:
        raise ValueError("Noncanonical iteration artifact.")
    return small_regular(path)


def exists(path):
    return path.exists() or path.is_symlink()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, ensure_ascii=False)
        stream.write("\n")


def semantic_digest(raw):
    # Prevent spending another LLM turn on the same valid YAML with only
    # whitespace/comments or order differences. Fall back to byte hash.
    try:
        config = yaml.load(raw, Loader=UniqueLoader)
        return sha(yaml.safe_dump(config, sort_keys=True).encode())
    except (ValueError, TypeError, RecursionError, yaml.YAMLError):
        return sha(raw)


def snapshot(paths, target):
    hashes = {}
    for name, path in paths.items():
        if exists(path):
            raw = canonical_file(path)
            with (target / name).open("xb") as stream:
                stream.write(raw)
            hashes[name] = sha(raw)
    return hashes


def retire(path, digest):
    # Delete only the active copy after its exact bytes have been archived.
    if sha(canonical_file(path)) != digest:
        raise ValueError("Active artifact changed after archival; stop.")
    path.unlink()


def verify_review(paths, policy=POLICY_ID):
    raw = canonical_file(paths["compose.yaml"])
    _, binding = bind_request(paths["compose.yaml"], paths["deployment_request.json"], sha(raw))
    result = unique_json(canonical_file(paths["review_result.json"]))
    if (not isinstance(result, dict) or result.get("review_policy") != policy
            or any(result.get(key) != value for key, value in binding.items())
            or result.get("deployment") != "not_executed"
            or result.get("authorization") != "requires_independent_operator_review"):
        raise ValueError("Review does not match the candidate/request/shared policy.")
    findings = result.get("findings")
    if not isinstance(findings, list):
        raise ValueError("Malformed review findings.")
    for item in findings:
        if (not isinstance(item, dict) or type(item.get("retryable")) is not bool
                or item.get("category") not in ("review_required", "forbidden")
                or not isinstance(item.get("code"), str)
                or not isinstance(item.get("reason"), str)):
            raise ValueError("Malformed classified finding.")
    if result.get("structural_review") != ("findings" if findings else "no_findings_in_checked_subset"):
        raise ValueError("Inconsistent review result.")
    return binding, findings, semantic_digest(raw)


def run_demo_cycle(workspace, approved_images, max_attempts, design, review, *, image_evidence=None,
                   require_hypothesis=False, on_attempt=None, prompt_suffix="", project_offline=False):
    """Run a new, explicit demo experiment; safe stop on interruption.

    Callbacks run the existing agent and offline reviewer. Starting a new
    experiment never overwrites a previous review/iteration directory.
    """
    policy = OFFLINE_POLICY if project_offline else POLICY_ID
    if type(max_attempts) is not int or not 1 <= max_attempts <= 3:
        raise ValueError("Demo cycle supports one to three total attempts.")
    workspace = workspace.resolve(strict=True)
    pipeline = workspace / PIPELINE_REL
    generated = pipeline / "generated"
    if not pipeline.is_dir() or pipeline.resolve(strict=True) != pipeline:
        raise ValueError("Missing or noncanonical pipeline directory.")
    if not exists(generated):
        generated.mkdir()
    if not generated.is_dir() or generated.resolve(strict=True) != generated:
        raise ValueError("Missing or noncanonical generated directory.")
    paths = {
        "compose.yaml": generated / "compose.yaml",
        "README.md": generated / "README.md",
        "deployment_request.json": generated / "deployment_request.json",
        "review_result.json": pipeline / "review_result.json",
    }
    if require_hypothesis:
        paths["design_hypothesis.json"] = generated / "design_hypothesis.json"
    history = pipeline / "iterations"
    if exists(history) or any(exists(paths[name]) for name in
                              ("deployment_request.json", "review_result.json")) or exists(pipeline / "deployment_result.json"):
        raise ValueError("Demo cycle requires a fresh workspace; existing experimental evidence is preserved.")
    history.mkdir(mode=0o700, exist_ok=False)
    write_json(history / "experiment.json", {
        "review_policy": policy, "max_attempts": max_attempts,
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "scope": "maintained_demo_offline_design", "execution_authorized": False,
        "operator_reviewed_images": list(approved_images),
    })
    base_prompt = (
        "Leggi la scheda applicativa e procedi secondo le istruzioni dell'Environment Designer. "
        + (OFFLINE_CONTRACT if project_offline else contract_prompt(approved_images, image_evidence=image_evidence))
        + prompt_suffix
    )
    prompt = base_prompt
    seen_requests, seen_candidates = set(), set()
    terminal = "attempt_limit"
    for attempt in range(1, max_attempts + 1):
        target = history / f"{attempt:03d}"
        target.mkdir(mode=0o700)
        write_json(target / "started.json", {
            "attempt": attempt, "started_at_utc": datetime.now(timezone.utc).isoformat(),
        })
        try:
            if on_attempt is not None:
                on_attempt()
            design_state = design(workspace, prompt)
            if design_state is not None or not exists(paths["deployment_request.json"]):
                terminal = design_state or "request_not_created"
                hashes = snapshot(paths, target)
                write_json(target / "attempt.json", {"attempt": attempt, "state": terminal,
                           "artifact_sha256": hashes})
                break
            if exists(paths["review_result.json"]) or exists(pipeline / "deployment_result.json"):
                raise ValueError("Unexpected result appeared during design.")
            canonical_file(paths["README.md"])
            review(workspace)
            binding, findings, semantic = verify_review(paths, policy)
            hashes = snapshot(paths, target)
            if hashes.get("compose.yaml") != binding["candidate_sha256"] or hashes.get("deployment_request.json") != binding["request_sha256"]:
                raise ValueError("Artifacts changed during archival.")
            if require_hypothesis:
                reviewed = unique_json(canonical_file(paths["review_result.json"]))
                if ("hypothesis_sha256" not in reviewed or
                        reviewed["hypothesis_sha256"] != hashes.get("design_hypothesis.json")):
                    raise ValueError("Hypothesis changed after review.")
            repeated_request = binding["request_id"] in seen_requests
            # A hypothesis-only finding may be repaired without changing the
            # Compose. Distinguish the reviewed declaration in that case.
            comparison = (semantic, hashes.get("design_hypothesis.json")) if require_hypothesis and any(
                f["code"].startswith("hypothesis_") for f in findings) else semantic
            repeated_candidate = comparison in seen_candidates
            seen_requests.add(binding["request_id"])
            seen_candidates.add(comparison)
            if repeated_request:
                terminal = "repeated_request"
            elif repeated_candidate:
                terminal = "repeated_candidate"
            elif not findings:
                terminal = "offline_review_passed" if project_offline else "compatible_awaiting_operator"
            elif any(item["category"] == "forbidden" or not item["retryable"] for item in findings):
                terminal = "operator_review_required"
            elif attempt >= max_attempts:
                terminal = "attempt_limit"
            else:
                terminal = "retry"
            write_json(target / "attempt.json", {
                **binding, "attempt": attempt, "state": terminal,
                "semantic_sha256": semantic, "artifact_sha256": hashes,
                "findings": findings,
            })
            if terminal != "retry":
                break
            # The plugin still writes to the original canonical generated path.
            # Keep candidate and README available to the agent. Only release
            # request and review after their exact historical copies exist.
            retire(paths["review_result.json"], hashes["review_result.json"])
            retire(paths["deployment_request.json"], hashes["deployment_request.json"])
            feedback = [{"code": f["code"], "reason": f["reason"], "location": f.get("location", "compose")} for f in findings]
            prompt = (base_prompt + "\nCorrezione offline, tentativo "
                      + str(attempt + 1) + "/" + str(max_attempts)
                      + ". Il candidato precedente è nella directory generated. "
                      "Valuta questi finding deterministici: "
                      + json.dumps(feedback, ensure_ascii=False)
                      + ". Correggi solo le incompatibilità correggibili, conserva le "
                      "protezioni necessarie, modifica gli artefatti motivando le modifiche, "
                      "richiedi una NUOVA revisione tramite il plugin. Non avviare alcun ambiente.")
        except (OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError, KeyboardInterrupt):
            # A partially completed attempt is preserved for human inspection.
            # Never continue automatically after interruption or binding errors.
            if not (target / "attempt.json").exists():
                try:
                    hashes = snapshot({k: v for k, v in paths.items() if not (target / k).exists()}, target)
                    write_json(target / "attempt.json", {"attempt": attempt, "state": "interrupted_or_invalid",
                               "preserved_artifact_sha256": hashes})
                except (OSError, ValueError):
                    pass
            write_json(history / "summary.json", {"attempts": attempt, "state": "interrupted_or_invalid",
                       "execution_authorized": False})
            raise
    summary = {"workspace": str(workspace), "attempts": attempt, "state": terminal,
               "review_policy": policy, "execution_authorized": False}
    write_json(history / "summary.json", summary)
    print(json.dumps(summary, indent=2, ensure_ascii=False), flush=True)
    return summary
