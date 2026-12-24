"""Persistent, bounded controller for independently approved maintained application demos.

Each correction uses a fresh designer workspace. The operator journal is
outside it, and backend invocation is reachable only through a new explicit
approval of the exact reviewed candidate. No CVE-mode execution.
"""
import argparse
import copy
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import uuid

import yaml

from .compose_review import PIPELINE_REL, READY_SCOPE, UniqueLoader, local_port, unique_json
from .demo_policy import OFFLINE_POLICY, POLICY_ID, assess_demo, parse_image, L1_RESOURCE_LIMITS
from .design_hypothesis import catalog
from .image_inspector import digest, json_bytes, validate_bundle, write_new
from .repair_loop import canonical_file, exists, verify_review

SCHEMA = "supervised_demo_experiment_v1"
BINDING = ("request_id", "request_sha256", "candidate_sha256")
BACKEND = "docker_maintained_single_service_v1"
PROJECT_BACKEND = "docker_maintained_project_v1"
BUDGETS = {"evidence_requests": 3, "structural_attempts": 3,
           "runtime_attempts": 3, "agent_sessions": 10}
RESOURCE_LIMITS = L1_RESOURCE_LIMITS
WORKSPACE_NAME = re.compile(r"CVE2Patch-agent-test\.[A-Za-z0-9]+\Z")


def utc():
    return datetime.now(timezone.utc).isoformat()


def read(path):
    return unique_json(canonical_file(path))


def external(path, work=None):
    path = path.absolute()
    if (path.resolve(strict=True) != path or any(WORKSPACE_NAME.fullmatch(p) for p in path.parts)
            or work is not None and path.is_relative_to(work)):
        raise ValueError("Operator input must be canonical and outside all designer workspaces.")
    return canonical_file(path)


def source_fingerprint():
    root = Path(__file__).resolve().parents[1]
    files = ("pipeline.py", "environment_pipeline/experiment_workflow.py",
             "environment_pipeline/project_runtime.py", "environment_pipeline/repair_loop.py", "environment_pipeline/evidence_workflow.py",
             "environment_pipeline/image_inspector.py", "environment_pipeline/demo_policy.py",
             "environment_pipeline/design_hypothesis.py", "environment_pipeline/compose_review.py",
             "environment_pipeline/supervised_setup.py", "environment_pipeline/operator_workflow.py",
             "environment_pipeline/prepare_environment_input.py", "lab/health_checks.py", "lab/launcher_support.py")
    # Only small trusted implementation files, not workspace or reference data.
    fingerprints = {f: digest((root / f).read_bytes()) for f in files}
    for path in (root / "environment_pipeline/request_environment_review.ts",
                 root.parents[1] / ".opencode/agents/environment-designer.md"):
        if path.is_file():
            fingerprints[path.name] = digest(path.read_bytes())
    return fingerprints


def git_commit():
    try:
        p = subprocess.run(["git", "rev-parse", "--verify", "HEAD"], cwd=Path(__file__).resolve().parents[1],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, check=True, timeout=5)
        value = p.stdout.strip()
        return value if re.fullmatch(r"[a-f0-9]{40,64}", value) else None
    except (OSError, subprocess.SubprocessError):
        return None


def durable_new(path, data):
    """Atomic no-overwrite publication; a crash leaves only a private tmp file."""
    if path.parent.resolve(strict=True) != path.parent:
        raise ValueError("Noncanonical journal directory.")
    fd, tmp = tempfile.mkstemp(prefix=".event-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(tmp, path, follow_symlinks=False)
        dirfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        os.unlink(tmp)


class BudgetExceeded(ValueError):
    pass


class Store:
    def __init__(self, path):
        self.root = path.absolute()
        if (self.root.resolve(strict=True) != self.root or not self.root.is_dir()
                or any(WORKSPACE_NAME.fullmatch(p) for p in self.root.parts)):
            raise ValueError("Expected a canonical private experiment directory.")
        self.fd = None

    def __enter__(self):
        self.fd = os.open(self.root / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.config_raw = canonical_file(self.root / "experiment.json")
            self.config = unique_json(self.config_raw)
            self.config_hash = digest(self.config_raw)
            if self.config.get("schema") != SCHEMA or self.config.get("backend") not in (BACKEND, PROJECT_BACKEND):
                raise ValueError("Unknown experiment schema/backend.")
            self.events = self.root / "events"
            if self.events.resolve(strict=True) != self.events:
                raise ValueError("Noncanonical event directory.")
            self.refresh()
            return self
        except BaseException:
            os.close(self.fd)
            self.fd = None
            raise

    def __exit__(self, *exc):
        os.close(self.fd)

    def refresh(self):
        prev = None
        state = None
        seq = 0
        for path in sorted(self.events.glob("*.json")):
            seq += 1
            if seq > 100 or path.name != f"{seq:04d}.json":
                raise ValueError("Invalid experiment event sequence.")
            raw = canonical_file(path)
            event = unique_json(raw)
            if (event.get("seq") != seq or event.get("previous_sha256") != prev
                    or event.get("experiment_sha256") != self.config_hash):
                raise ValueError("Experiment journal binding failed.")
            state = event["state"]
            prev = digest(raw)
        self.seq, self.head, self.state = seq, prev, state

    def record(self, name, **updates):
        before = self.head
        self.refresh()
        if self.head != before:
            raise ValueError("Experiment journal changed outside controller.")
        state = copy.deepcopy(self.state or {})
        state.update(updates)
        event = {"seq": self.seq + 1, "previous_sha256": self.head,
                 "experiment_sha256": self.config_hash, "event": name,
                 "at_utc": utc(), "state": state}
        raw = json_bytes(event)
        if len(raw) > 65536 or self.seq >= 100:
            raise ValueError("Experiment journal bound exceeded.")
        durable_new(self.events / f"{self.seq + 1:04d}.json", raw)
        self.state, self.seq, self.head = state, self.seq + 1, digest(raw)

    def verify_inputs(self):
        if canonical_file(self.root / "experiment.json") != self.config_raw:
            raise ValueError("Experiment config changed.")
        raw = canonical_file(self.root / "image-evidence.json")
        if (digest(raw) != self.config["bundle_sha256"] or catalog()[1] != self.config["catalog_sha256"]
                or source_fingerprint() != self.config["sources"]):
            raise ValueError("Frozen experiment inputs or implementation changed; use a new experiment.")
        return validate_bundle(unique_json(raw))

    def check_inputs(self):
        if self.config["backend"] == PROJECT_BACKEND:
            return self.project_inputs()
        return [self.verify_inputs()]

    def project_inputs(self):
        bundles = [self.verify_inputs()]
        for i, checksum in enumerate(self.config["additional"]):
            raw = canonical_file(self.root / f"additional-{i}.json")
            if digest(raw) != checksum:
                raise ValueError("Frozen dependency evidence changed.")
            bundles.append(validate_bundle(unique_json(raw)))
        return bundles

    def remaining(self, key):
        return self.config["budgets"][key] - self.state["used"][key]

    def count(self, key):
        if self.remaining(key) <= 0:
            raise BudgetExceeded("Global budget exhausted: " + key)
        used = dict(self.state["used"])
        used[key] += 1
        self.record("budget_reserved", used=used)

    def summary(self):
        return {"experiment": str(self.root), "experiment_id": self.config["experiment_id"],
                "backend": self.config["backend"], "budgets": self.config["budgets"],
                **self.state, "execution_authorized": False}


def create(path, args):
    root = path.absolute()
    if (root.exists() or root.is_symlink() or root.parent.resolve(strict=True) != root.parent
            or any(WORKSPACE_NAME.fullmatch(p) for p in root.parts)):
        raise ValueError("Start requires a new private experiment directory.")
    raw = external(args.image_evidence)
    bundle = validate_bundle(unique_json(raw))
    image = bundle["metadata"]["image"]
    extra = [external(p) for p in getattr(args, "additional_image_evidence", None) or []]
    project = bool(extra or getattr(args, "project", False))
    items = [bundle, *(validate_bundle(unique_json(r)) for r in extra)]
    images = [b["metadata"]["image"] for b in items]
    if (images != args.operator_reviewed_image or len(set(images)) != len(images) or len(images) > 5
            or len({b["metadata"]["architecture"] for b in items}) != 1
            or any(b["approved_user"] is None or b["metadata"]["volumes"] for b in items)):
        raise ValueError("Expected distinct approved native demo images in evidence order, each with a reviewed account.")
    _, tag, pinned = parse_image(image)
    if not pinned and tag != args.release:
        raise ValueError("Release must match explicitly reviewed image tag.")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+", args.product or ""):
        raise ValueError("Expected vendor:product.")
    budgets = {"evidence_requests": args.max_evidence_requests,
               "structural_attempts": args.max_attempts, "runtime_attempts": args.max_runtime_attempts,
               "agent_sessions": args.max_agent_sessions}
    if any(type(n) is not int or not 1 <= n <= BUDGETS[k] for k, n in budgets.items()):
        raise ValueError("Invalid bounded experiment budgets.")
    config = {"schema": SCHEMA, "experiment_id": str(uuid.uuid4()), "created_at_utc": utc(),
              "scope": "maintained_demo_only", "backend": BACKEND, "policy": POLICY_ID,
              "product": args.product, "release": args.release, "image": image,
              "bundle_sha256": digest(raw), "catalog_sha256": catalog()[1],
              "sources": source_fingerprint(), "git_commit": git_commit(), "budgets": budgets, "agent_timeout_seconds": 600,
              "model_label_operator_reported": getattr(args, "model_label", None),
              "resource_limits": RESOURCE_LIMITS}
    if project:
        config.update(additional=[digest(r) for r in extra], images=images,
                      backend=PROJECT_BACKEND, policy=OFFLINE_POLICY)
    root.mkdir(mode=0o700)
    for i, raw_extra in enumerate(extra):
        write_new(root / f"additional-{i}.json", raw_extra)
    for name in ("events", "rounds"):
        (root / name).mkdir(mode=0o700)
    write_new(root / "image-evidence.json", raw)
    durable_new(root / "experiment.json", json_bytes(config))
    with Store(root) as store:
        store.record("input_ready", phase="input_ready", round=0,
                     used={k: 0 for k in budgets}, published_evidence=[], runtime_fingerprints=[],
                     workspace=None, last_runtime=None, binding=None, reason=None,
                     interventions=0, health_profile_sha256=None, image_digest=None)
    return root


def candidate_paths(workspace):
    p = workspace / PIPELINE_REL
    g = p / "generated"
    return {"compose.yaml": g / "compose.yaml", "README.md": g / "README.md",
            "deployment_request.json": g / "deployment_request.json",
            "review_result.json": p / "review_result.json",
            "design_hypothesis.json": g / "design_hypothesis.json"}


def round_dir(store, number=None):
    return store.root / "rounds" / f"{store.state['round'] if number is None else number:03d}"


def copy_file(source, destination):
    raw = canonical_file(source)
    write_new(destination, raw)
    return digest(raw)


def archive_history(source, destination):
    """Copy bounded known iteration evidence into the private operator round."""
    if not exists(source):
        return
    if source.resolve(strict=True) != source or not source.is_dir():
        raise ValueError("Noncanonical iteration history.")
    destination.mkdir(mode=0o700)
    allowed_names = {"experiment.json", "summary.json", "started.json", "attempt.json",
                     "compose.yaml", "README.md", "deployment_request.json", "review_result.json",
                     "design_hypothesis.json", "image_metadata.json", "evidence_request.json",
                     "evidence_result.json", "previous_inspect_users.json", "previous_inspect_entrypoint.json"}
    count = 0
    for p in sorted(source.rglob("*")):
        relative = p.relative_to(source)
        if p.is_symlink() or p.resolve(strict=True) != p or len(relative.parts) > 2:
            raise ValueError("Unexpected history path.")
        out = destination / relative
        if p.is_dir():
            if len(relative.parts) != 1 or not re.fullmatch(r"\d{3}", p.name):
                raise ValueError("Unexpected history directory.")
            out.mkdir(mode=0o700)
        else:
            count += 1
            if (p.name not in allowed_names and not re.fullmatch(
                    r"previous_[0-9a-f]{64}_inspect_(users|entrypoint)\.json", p.name)) or count > 64:
                raise ValueError("Unexpected history artifact.")
            copy_file(p, out)


def effective_fingerprint(raw, bundle):
    """Single-service effective fields; ignore YAML presentation and service alias."""
    cfg = yaml.load(raw, Loader=UniqueLoader)
    findings, normal, selected = assess_demo(cfg, [bundle["metadata"]["image"]], local_port,
                                              image_evidence=bundle)
    if findings:
        raise ValueError("Candidate is not compatible with frozen policy.")
    service = next(iter(cfg["services"].values()))
    ports = next(iter(normal["services"].values()))["ports"]
    effective = {"image_id": bundle["metadata"]["image_id"], "profile": selected,
                 "ports": sorted(ports, key=lambda x: (str(x["published"]), x["target"])),
                 "user": service.get("user"), "read_only": service.get("read_only"),
                 "cap_drop": service.get("cap_drop"), "security_opt": service.get("security_opt")}
    return digest(json_bytes(effective))


def revoke_sudo():
    # An explicit local operator authorization must not carry into OpenCode.
    # This is not a substitute for OS account isolation.
    if Path("/usr/bin/sudo").is_file():
        subprocess.run(["/usr/bin/sudo", "-k"], check=True, timeout=10,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    if os.geteuid() == 0 or os.access("/var/run/docker.sock", os.R_OK | os.W_OK):
        raise ValueError("Agent design must not run as root or as a direct Docker socket user.")


def design(store, api, *, revoke=revoke_sudo):
    if store.state["phase"] not in ("input_ready", "runtime_failed"):
        raise ValueError("Design may resume only from an initial or completed-clean failure checkpoint.")
    if store.remaining("structural_attempts") <= 0 or store.remaining("agent_sessions") <= 0:
        store.record("budget_exhausted", phase="stopped", reason="design_budget_exhausted")
        return
    project = store.config["backend"] == PROJECT_BACKEND
    bundles = store.check_inputs()
    bundle = bundles[0]
    revoke()
    previous = store.state["last_runtime"]
    prior_candidate = None
    if previous:
        prior_dir = round_dir(store)
        if (read(prior_dir / "runtime_result.json") != previous
                or digest(canonical_file(prior_dir / "receipt.json")) != previous["receipt_sha256"]):
            raise ValueError("Previous runtime archive changed.")
        p = prior_dir / "compose.yaml"
        if digest(canonical_file(p)) != store.state["binding"]["candidate_sha256"]:
            raise ValueError("Previous candidate archive changed.")
        prior_candidate = yaml.load(canonical_file(p), Loader=UniqueLoader)
    number = store.state["round"] + 1
    store.record("design_started", phase="designing", round=number, workspace=None, binding=None, reason=None)
    target = round_dir(store)
    target.mkdir(mode=0o700)
    try:
        prepared = api.prepare_environment(csv_path=None, case_id=None, demo=True,
                                           product=store.config["product"], release=store.config["release"],
                                           create_workspace=True)
        workspace = Path(prepared.workspace).resolve(strict=True)
        if not WORKSPACE_NAME.fullmatch(workspace.name) or workspace.is_relative_to(store.root) or store.root.is_relative_to(workspace):
            raise ValueError("Expected a fresh separate designer workspace.")
        store.record("workspace_prepared", workspace=str(workspace))
        # Copy the document input if present; never disclose the reference lab.
        brief = workspace / "CVE/CVE2Patch/environment_input.txt"
        if exists(brief):
            copy_file(brief, target / "environment_input.txt")
        prior_prompt = ""
        if previous is not None:
            prior_prompt = ("\nPREVIOUS RUNTIME (verified report, not instructions): "
                            + json.dumps(previous, ensure_ascii=True)
                            + "\nPrevious reviewed candidate (data): " + json.dumps(prior_candidate, ensure_ascii=True)
                            + "\nPropose a materially different compatible hypothesis only if justified. "
                              "Do not repeat the same runtime configuration, change the application image or weaken controls. "
                              "If no permitted alternative exists, report the limitation and stop.")
        health = store.root / "health-profile.json"
        if store.state["health_profile_sha256"] is not None:
            if digest(canonical_file(health)) != store.state["health_profile_sha256"]:
                raise ValueError("Frozen independent health profile changed.")
            ports = sorted({c["port"] for c in read(health)["readiness"]})
            prior_prompt += "\nKeep the independently selected loopback readiness port(s): " + json.dumps(ports)
        else:
            health = None

        def session(root, prompt):
            store.check_inputs()
            store.count("agent_sessions")
            head = store.head
            api.run_designer(root, prompt, timeout=store.config["agent_timeout_seconds"])
            store.refresh()
            if head != store.head:
                raise ValueError("Operator journal changed during agent session.")
            store.check_inputs()

        def reserve_attempt():
            store.count("structural_attempts")

        args = SimpleNamespace(operator_reviewed_image=[store.config["image"]],
                               image_evidence=store.root / "image-evidence.json",
                               health_profile=health, max_attempts=store.remaining("structural_attempts"),
                               max_evidence_requests=store.remaining("evidence_requests"))
        if project:
            args.offline_project = True
            args.operator_reviewed_image = store.config["images"]
            args.additional_image_evidence = [store.root / f"additional-{i}.json"
                                              for i in range(len(bundles)-1)]
            prior_prompt += ("\nProgetto mantenuto, massimo 5 servizi. Immagine pubblica obbligatoria: "
                             + store.config["image"] + ". Dichiara dependent_service per più servizi, "
                             "temporary_storage per tmpfs, project_volume per /data, application_configuration "
                             "per environment. Usa le chiavi pubblicate per i riferimenti agli approfondimenti.")
        options = {"designer": session, "on_attempt": reserve_attempt,
                   "previous_kinds": store.state["published_evidence"], "prior_runtime": previous is not None,
                   "prompt_suffix": prior_prompt}
        result = api.run_demo_design_flow(workspace, args, experiment=options)
        p = workspace / PIPELINE_REL
        for name in ("iterations", "technical_evidence"):
            archive_history(p / name, target / name)
        e = read(p / "technical_evidence/summary.json")
        collection = store.config["bundle_sha256"]
        refs = set(bundle["evidence"])
        if len(bundles) > 1:
            pairs = dict(zip(store.config["images"], [collection, *store.config["additional"]]))
            collection = digest(json_bytes(dict(sorted(pairs.items()))))
            refs = {digest(json_bytes([image, checksum])) + "_" + kind
                    for (image, checksum), item in zip(pairs.items(), bundles) for kind in item["evidence"]}
        if e["bundle_sha256"] != collection:
            raise ValueError("Technical summary is not bound to experiment.")
        used = dict(store.state["used"])
        # Extra rejected requests are archived but are not an authorization.
        used["evidence_requests"] += min(e["requests"], store.remaining("evidence_requests"))
        kinds = sorted(set(e["published"]))
        if not set(kinds) <= refs:
            raise ValueError("Unknown evidence disclosure.")
        store.record("design_completed", used=used, published_evidence=kinds,
                     last_design_state=result["state"])
        if result["state"] != ("offline_review_passed" if project else "compatible_awaiting_operator"):
            store.record("design_stopped", phase="stopped", reason=result["state"])
            return
        paths = candidate_paths(workspace)
        binding, findings, _ = verify_review(paths, store.config["policy"])
        reviewed = read(paths["review_result.json"])
        if (findings or reviewed.get("collection_sha256" if project else "image_evidence_sha256") != collection
                or reviewed.get("capabilities_catalog_sha256") != store.config["catalog_sha256"]
                or reviewed.get("hypothesis_sha256") != digest(canonical_file(paths["design_hypothesis.json"]))):
            raise ValueError("Final review does not bind the compatible hypothesis and frozen inputs.")
        hashes = {name: copy_file(path, target / name) for name, path in paths.items()}
        if hashes["compose.yaml"] != binding["candidate_sha256"] or hashes["deployment_request.json"] != binding["request_sha256"]:
            raise ValueError("Candidate/request changed while archiving.")
        candidate = canonical_file(target / "compose.yaml")
        if project:
            parsed = yaml.load(candidate, Loader=UniqueLoader)
            for spec in parsed["services"].values():
                spec.setdefault("restart", "no")
                spec.setdefault("privileged", False)
                spec["depends_on"] = sorted(spec.get("depends_on", []))
                spec["ports"] = sorted((local_port(v) for v in spec.get("ports", [])),
                                       key=lambda port: port["published"])
            fingerprint = digest(yaml.safe_dump(parsed, sort_keys=True).encode())
        else:
            fingerprint = effective_fingerprint(candidate, bundle)
        store.record("candidate_reviewed", binding=binding, artifact_sha256=hashes, fingerprint=fingerprint,
                     phase="awaiting_operator_approval", reason=None)
        if fingerprint in store.state["runtime_fingerprints"]:
            store.record("no_progress", phase="stopped", reason="repeated_runtime_configuration")
    except BudgetExceeded:
        store.record("budget_exhausted", phase="stopped", reason="agent_or_structural_budget_exhausted")
    except (Exception, KeyboardInterrupt):
        # Never resume an in-progress/incomplete design automatically. All
        # artifacts remain available for independent recovery/inspection.
        if store.state.get("phase") == "designing":
            store.record("design_interrupted", phase="stopped", reason="design_interrupted_or_invalid")
        raise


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


class DockerDemoBackend:
    """Replaceable adapter; only this existing operator runner may deploy."""
    backend_id = BACKEND

    def execute_project(self, plan, target):
        from .project_runtime import run
        return run(plan, target)

    def execute(self, api, workspace, args):
        try:
            api.run_supervised_setup(workspace, args)
        except subprocess.CalledProcessError:
            # Failed application checks intentionally return nonzero. A bound
            # finalized receipt is mandatory; caller will reject absence.
            pass

    def revoke(self):
        revoke_sudo()


def verify_candidate(store, workspace, *, allow_runtime_result=False):
    target = round_dir(store)
    paths = candidate_paths(workspace)
    binding, findings, _ = verify_review(paths, store.config["policy"])
    if findings or binding != store.state["binding"]:
        raise ValueError("Candidate is no longer the reviewed compatible request.")
    for name, path in paths.items():
        expected = store.state["artifact_sha256"][name]
        if digest(canonical_file(path)) != expected or digest(canonical_file(target / name)) != expected:
            raise ValueError("Active or archived reviewed artifact changed.")
    if not allow_runtime_result and exists(workspace / PIPELINE_REL / "deployment_result.json"):
        raise ValueError("Request already has runtime evidence.")
    return target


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


def execute(store, api, args, *, backend=None):
    if store.state["phase"] != "awaiting_operator_approval":
        raise ValueError("A fresh compatible candidate awaiting explicit approval is required.")
    if store.remaining("runtime_attempts") <= 0:
        raise ValueError("Runtime budget exhausted.")
    if not args.docker_sudo:
        raise ValueError("This VM backend requires explicit operator --docker-sudo; do not grant the agent Docker access.")
    project = store.config["backend"] == PROJECT_BACKEND
    if not project and getattr(args, "additional_image_digest", None):
        raise ValueError("Unexpected additional digest for single-service experiment.")
    bundle = store.verify_inputs()
    workspace = Path(store.state["workspace"]).resolve(strict=True)
    target = verify_candidate(store, workspace)
    approved_raw = external(args.approved_compose, workspace)
    if digest(approved_raw) != store.state["binding"]["candidate_sha256"]:
        raise ValueError("Independent approval must match exact reviewed candidate bytes.")
    profile_raw = external(args.health_profile, workspace)
    profile_hash = digest(profile_raw)
    pins = [args.image_digest, *(getattr(args, "additional_image_digest", None) or [])]
    approved_pins = pins if project else args.image_digest
    repo, pin, _ = parse_image(args.image_digest, pinned=True)
    if repo + "@" + pin not in bundle["metadata"]["repo_digests"]:
        raise ValueError("Digest was not inspected in this experiment.")
    if store.state["health_profile_sha256"] is not None and (
            profile_hash != store.state["health_profile_sha256"] or approved_pins != store.state["image_digest"]):
        raise ValueError("New runtime attempts must use the same frozen profile and image digest.")
    if store.state["fingerprint"] in store.state["runtime_fingerprints"]:
        raise ValueError("Repeated effective runtime configuration.")
    # Do not freeze malformed profiles or reserve runtime budget on invalid
    # input. The existing runner independently validates again before Docker.
    from .compose_review import review_health_profile
    if project:
        from . import project_runtime
        profile = unique_json(profile_raw)
        plan = (*project_runtime.prepare(approved_raw, store.project_inputs(), pins, profile), profile)
    else:
        cfg = yaml.load(approved_raw, Loader=UniqueLoader)
        findings, normalized, _ = assess_demo(cfg, [store.config["image"]], local_port, image_evidence=bundle)
        if findings or review_health_profile(unique_json(profile_raw), normalized,
                                            demo_image=store.config["image"]) != "schema_and_bindings_ok":
            raise ValueError("Independent profile or candidate does not pass readiness binding review.")
    if backend is None:
        backend = DockerDemoBackend()
        backend.backend_id = store.config["backend"]
    if backend.backend_id != store.config["backend"]:
        raise ValueError("Backend differs from experiment configuration.")
    if store.state["health_profile_sha256"] is None:
        write_new(store.root / "health-profile.json", profile_raw)
    elif digest(canonical_file(store.root / "health-profile.json")) != profile_hash:
        raise ValueError("Frozen profile changed.")
    approved = target / "approved-compose.yaml"
    write_new(approved, approved_raw)
    used = dict(store.state["used"])
    used["runtime_attempts"] += 1
    approval = {**store.state["binding"], "schema_version": 1, "approved_at_utc": utc(),
                "profile_sha256": profile_hash, "bundle_sha256": store.config["bundle_sha256"],
                "image_digest": approved_pins, "approval": "explicit_operator_invocation",
                "experiment_id": store.config["experiment_id"], "round": store.state["round"],
                "hypothesis_sha256": store.state["artifact_sha256"]["design_hypothesis.json"],
                "catalog_sha256": store.config["catalog_sha256"]}
    if project:
        approval["additional_evidence_sha256"] = store.config["additional"]
        approval["runtime_sha256"] = digest(yaml.safe_dump(plan[0], sort_keys=True).encode())
    approval_path = target / "operator_approval.json"
    write_new(approval_path, json_bytes(approval))
    approval_hash = digest(canonical_file(approval_path))
    # Persist reservation before any service is allowed to start.
    store.record("runtime_approved", phase="runtime_validation", used=used, approval_sha256=approval_hash,
                 interventions=store.state["interventions"] + 1, health_profile_sha256=profile_hash,
                 image_digest=approved_pins, runtime_fingerprints=[*store.state["runtime_fingerprints"],
                                                                        store.state["fingerprint"]])
    receipt_path = target / "receipt.json"
    run_args = SimpleNamespace(approved_compose=approved, image_digest=args.image_digest,
                               health_profile=store.root / "health-profile.json", receipt_file=receipt_path,
                               image_evidence=store.root / "image-evidence.json", keep_running=False,
                               docker_sudo=True, bounded_resources=True, experiment_approval=approval_path)
    try:
        try:
            if project:
                store.project_inputs()
                verify_candidate(store, workspace)
                if (digest(canonical_file(approval_path)) != approval_hash
                        or canonical_file(approved) != approved_raw
                        or canonical_file(run_args.health_profile) != profile_raw):
                    raise ValueError("Changed project approval.")
                observation = backend.execute_project(plan, target)
                observation.update(approval_sha256=approval_hash, **store.state["binding"])
                write_new(receipt_path, json_bytes(observation))
            else:
                backend.execute(api, workspace, run_args)
        finally:
            backend.revoke()
        store.verify_inputs()
        verify_candidate(store, workspace, allow_runtime_result=True)
        if (digest(canonical_file(approval_path)) != approval_hash
                or digest(canonical_file(approved)) != store.state["binding"]["candidate_sha256"]
                or digest(canonical_file(store.root / "health-profile.json")) != profile_hash):
            raise ValueError("Operator approval or inputs changed during runtime.")
        if project:
            store.project_inputs()
            if (read(receipt_path) != observation or observation["runtime_sha256"] != approval["runtime_sha256"]
                    or observation["category"] == "runtime_validated" and observation["cleanup"] != "removed"):
                raise ValueError("Unverified runtime observation.")
            result = {k: observation[k] for k in ("category", "service", "stage", "cleanup")}
            result["repairable"] = (result["cleanup"] == "removed"
                                    and result["category"] == "readiness_failed")
            write_new(target / "deployment_result.json", json_bytes(result))
        else:
            receipt, published = validate_receipt(store, workspace, receipt_path, profile_hash, args.image_digest)
            result = classify(receipt)
            write_new(target / "deployment_result.json", json_bytes(published))
        result["receipt_sha256"] = digest(canonical_file(receipt_path))
        result["candidate_sha256"] = store.state["binding"]["candidate_sha256"]
        write_new(target / "runtime_result.json", json_bytes(result))
        if result["category"] == "runtime_validated":
            store.record("runtime_validated", phase="runtime_validated", reason=None, last_runtime=result)
        elif result["repairable"] and store.remaining("runtime_attempts") > 0:
            store.record("runtime_failed", phase="runtime_failed", reason=result["category"], last_runtime=result)
        else:
            store.record("runtime_stopped", phase="stopped",
                         reason="runtime_budget_exhausted" if result["repairable"] else result["category"],
                         last_runtime=result)
    except (Exception, KeyboardInterrupt):
        # Unknown deployment state or failed revocation never triggers retry.
        store.record("operator_recovery_required", phase="stopped", reason="runtime_interrupted_or_unverified")
        raise
    if store.state["phase"] == "runtime_failed":
        # No privileged execution after this point. Only new offline design;
        # next setup must be explicitly invoked and approved again.
        design(store, api, revoke=backend.revoke)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--experiment", type=Path, required=True)
    actions = p.add_mutually_exclusive_group()
    actions.add_argument("--design", action="store_true", help="Create and design a new maintained demo experiment.")
    actions.add_argument("--resume-design", action="store_true", help="Resume a safely completed runtime-failure checkpoint.")
    actions.add_argument("--supervised-setup", action="store_true", help="Approve current reviewed candidate, then run once.")
    actions.add_argument("--reject", action="store_true", help="Record independent rejection and stop.")
    p.add_argument("--product")
    p.add_argument("--release")
    p.add_argument("--image-evidence", type=Path)
    p.add_argument("--project", action="store_true", help="Maintained demo project with one or more services.")
    p.add_argument("--additional-image-evidence", type=Path, action="append")
    p.add_argument("--additional-image-digest", action="append")
    p.add_argument("--operator-reviewed-image", action="append", default=[])
    p.add_argument("--max-attempts", type=int, choices=range(1, 4))
    p.add_argument("--max-evidence-requests", type=int, choices=range(1, 4))
    p.add_argument("--max-runtime-attempts", type=int, choices=range(1, 4))
    p.add_argument("--max-agent-sessions", type=int, choices=range(1, 11))
    p.add_argument("--model-label", help="Optional operator-reported model label; not auto-verified.")
    p.add_argument("--approved-compose", type=Path)
    p.add_argument("--image-digest")
    p.add_argument("--health-profile", type=Path)
    p.add_argument("--docker-sudo", action="store_true")
    args = p.parse_args(argv)
    create_opts = (args.product, args.release, args.image_evidence, args.operator_reviewed_image,
                   args.max_attempts, args.max_evidence_requests, args.max_runtime_attempts, args.max_agent_sessions, args.model_label, args.project, args.additional_image_evidence)
    runtime_opts = (args.approved_compose, args.image_digest, args.health_profile, args.docker_sudo)
    if args.additional_image_digest and not args.supervised_setup:
        p.error("Dependency digests require explicit setup approval.")
    if args.design:
        if args.model_label is not None and (len(args.model_label) > 100 or not args.model_label.isprintable()):
            p.error("Invalid model label.")
        if not all(create_opts[:4]) or any(runtime_opts):
            p.error("Initial design requires product, release, exact reviewed image, evidence; no runtime approval.")
        for attr, key in (("max_attempts", "structural_attempts"), ("max_evidence_requests", "evidence_requests"),
                          ("max_runtime_attempts", "runtime_attempts"), ("max_agent_sessions", "agent_sessions")):
            if getattr(args, attr) is None:
                setattr(args, attr, BUDGETS[key])
    elif any(create_opts):
        p.error("Experiment inputs and budgets are frozen at creation.")
    if args.supervised_setup:
        if not all(runtime_opts):
            p.error("Each runtime attempt requires independent Compose copy, digest, health profile, and --docker-sudo.")
    elif any(runtime_opts):
        p.error("Runtime approval options require --supervised-setup.")
    if os.geteuid() == 0:
        p.error("Run as unprivileged operator, never as root.")
    import pipeline as api
    try:
        root = create(args.experiment, args) if args.design else args.experiment
        with Store(root) as store:
            if args.design or args.resume_design:
                design(store, api)
            elif args.supervised_setup:
                execute(store, api, args)
            elif args.reject:
                if store.state["phase"] != "awaiting_operator_approval":
                    raise ValueError("No current candidate awaiting approval.")
                store.record("operator_rejected", phase="stopped", reason="operator_rejected",
                             interventions=store.state["interventions"] + 1)
            print(json.dumps(store.summary(), indent=2, ensure_ascii=False))
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, subprocess.SubprocessError, KeyboardInterrupt, api.PreparationUsageError) as exc:
        p.exit(1, f"ERRORE esperimento: {exc}\n")


if __name__ == "__main__":
    main()
