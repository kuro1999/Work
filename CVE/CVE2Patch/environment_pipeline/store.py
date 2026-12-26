"""Private experiment storage, input snapshots, journal and archive."""
import copy
from datetime import datetime, timezone
import fcntl
import os
from pathlib import Path
import re
import subprocess
import tempfile

from .artifacts import canonical_file, digest, exists, json_bytes, unique_json, write_new
from .demo_policy import OFFLINE_POLICY, catalog, reviewed_demo_images
from .image_inspector import validate_bundle

SCHEMA = "supervised_demo_experiment_v1"
BACKEND = "docker_maintained_project_v1"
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
    files = ("pipeline.py", "environment_pipeline/requirements_link.py", "environment_pipeline/requirements.py", "environment_pipeline/experiment_workflow.py",
             "environment_pipeline/__init__.py", "environment_pipeline/_script.py",
             "environment_pipeline/store.py", "environment_pipeline/results.py",
             "environment_pipeline/artifacts.py", "environment_pipeline/runtime_checks.py", "lab/__init__.py",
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
            if (self.config.get("schema") != SCHEMA or self.config.get("backend") != BACKEND
                    or self.config.get("policy") != OFFLINE_POLICY):
                raise ValueError("Incompatible experiment. Use its original checkout or start a new directory.")
            self.events = self.root / "events"
            if self.events.resolve(strict=True) != self.events:
                raise ValueError("Noncanonical event directory.")
            self.refresh()
            images = self.config["images"] if self.config.get("requirements_link") else []
            self.scope = reviewed_demo_images(images)
            self.scope.__enter__()
            return self
        except BaseException:
            os.close(self.fd)
            self.fd = None
            raise

    def __exit__(self, *exc):
        self.scope.__exit__(*exc)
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

    def check_inputs(self):
        if canonical_file(self.root / "experiment.json") != self.config_raw:
            raise ValueError("Experiment config changed.")
        raw = canonical_file(self.root / "image-evidence.json")
        if (digest(raw) != self.config["bundle_sha256"] or catalog()[1] != self.config["catalog_sha256"]
                or source_fingerprint() != self.config["sources"]):
            raise ValueError("Frozen experiment inputs or implementation changed; use a new experiment.")
        bundles = [validate_bundle(unique_json(raw))]
        for i, checksum in enumerate(self.config["additional"]):
            raw = canonical_file(self.root / f"additional-{i}.json")
            if digest(raw) != checksum:
                raise ValueError("Frozen dependency evidence changed.")
            bundles.append(validate_bundle(unique_json(raw)))
        for name, checksum in self.config.get("requirements_files", {}).items():
            if name not in ("requirements.json", "requirements_input.txt", "requirements_review.json"):
                raise ValueError("Unknown frozen requirements file.")
            if digest(canonical_file(self.root / name)) != checksum:
                raise ValueError("Frozen requirements changed.")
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
                "requirements_files": self.config.get("requirements_files"),
                **self.state, "execution_authorized": False}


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
