"""Private, append-only experiment storage. Python standard library only."""
import csv
import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

HERE = Path(__file__).resolve().parent
LAB = HERE.parent / "lab"
HOME = Path(os.environ.get("CVE2PATCH_LAB_HOME", str(Path.home() / "CVE2Patch-lab"))).expanduser().resolve()
ROOT = HOME / "experiments"
SCHEMA_VERSION = 2
OBSERVATION_DIR = "observation"
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}")
RUN_PATTERN = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{12}")


class CollectionError(RuntimeError):
    pass


def utc():
    return datetime.now(timezone.utc).isoformat()


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path):
    with Path(path).open(encoding="utf-8") as f:
        return json.load(f)


def write_json(path, data):
    path = Path(path)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    try:
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def append_jsonl(path, data):
    payload = (json.dumps(data, ensure_ascii=False) + "\n").encode()
    fd = os.open(path, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
    try:
        if os.write(fd, payload) != len(payload):
            raise CollectionError("Incomplete timeline write.")
    finally:
        os.close(fd)


def event(path, kind, **fields):
    append_jsonl(path / "timeline.jsonl", {"time_utc": utc(), "event": kind, **fields})


def private_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or path.stat().st_uid != os.getuid():
        raise CollectionError(f"Unexpected directory owner or symlink: {path}")
    if path.stat().st_mode & 0o077:
        raise CollectionError(f"Directory is not private: {path}; review permissions before continuing.")
    return path


def manifest():
    with (LAB / "development_set.csv").open(newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    result = {r["cve_id"]: r for r in rows}
    if len(result) != len(rows) or not all(CVE_PATTERN.fullmatch(c) for c in result):
        raise CollectionError("Invalid or duplicated CVE in lab manifest.")
    return result


def case(cve):
    cve = cve.upper()
    rows = manifest()
    if cve not in rows:
        raise CollectionError("CVE outside the frozen development set.")
    return rows[cve]


def case_dir(cve):
    return ROOT / case(cve)["cve_id"]


def run_dir(cve, run_id):
    if not RUN_PATTERN.fullmatch(run_id):
        raise CollectionError("Invalid run ID.")
    p = case_dir(cve) / "runs" / run_id
    if not p.is_dir() or p.is_symlink() or not (p / "metadata.json").is_file():
        raise CollectionError("Unknown or incomplete run.")
    for d in (ROOT, p.parent.parent, p.parent, p):
        private_dir(d)
    return p


def new_run(cve):
    base = private_dir(private_dir(private_dir(ROOT) / case(cve)["cve_id"]) / "runs")
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex[:12]
    p = base / run_id
    p.mkdir(mode=0o700)
    return p


def files_manifest(path):
    return [
        {"path": str(p.relative_to(path)), "bytes": p.stat().st_size, "sha256": sha256(p)}
        for p in sorted(path.rglob("*"))
        if p.is_file() and not p.is_symlink() and p != path / "quality.json"
    ]


def write_index(rows):
    private_dir(ROOT)
    path = ROOT / "index.csv"
    fields = ("cve_id", "run_id", "capture_status", "reproduction_status", "observability_status", "reason")
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="", dir=ROOT, delete=False) as f:
        tmp = Path(f.name)
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    tmp.replace(path)
    return path
