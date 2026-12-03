#!/usr/bin/env python3
"""CVE2Patch collection CLI. Passive experiment acquisition in an isolated VM."""
import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

import collectors as c
import experiment as e
import storage as s


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="Check installed tools; does not collect data.")
    smoke = sub.add_parser("smoke", help="Short capture/decode compatibility test; no CVE interaction.")
    smoke.add_argument("--isolated-lab", action="store_true", required=True)
    init = sub.add_parser("init", help="Create a new trial tied to current healthy lab environment.")
    init.add_argument("cve", type=str.upper)
    init.add_argument("--initial-state", required=True, help="Record how initial state was established.")
    init.add_argument("--isolated-lab", action="store_true", required=True)
    capture = sub.add_parser("capture", help="Collect one phase; never executes a scenario.")
    capture.add_argument("cve", type=str.upper)
    capture.add_argument("run_id")
    capture.add_argument("phase", choices=s.PHASES)
    capture.add_argument("--seconds", type=int, default=e.CONFIG["default_seconds"])
    capture.add_argument("--isolated-lab", action="store_true", required=True)
    mark = sub.add_parser("mark", help="Mark manual action boundaries from another terminal.")
    mark.add_argument("cve", type=str.upper)
    mark.add_argument("run_id")
    mark.add_argument("phase", choices=("benign", "vulnerability"))
    mark.add_argument("label", choices=("action_start", "action_end"))
    for name in ("finish", "verify"):
        command = sub.add_parser(name)
        command.add_argument("cve", type=str.upper)
        command.add_argument("run_id")
    sub.add_parser("summary", help="Rebuild index.csv from all runs and documented blocks.")
    return p


def main():
    os.umask(0o077)
    args = parser().parse_args()
    if os.geteuid() == 0:
        raise s.CollectionError("Run as normal VM user, not root.")
    e.check_config()
    if args.command == "check":
        print(json.dumps(e.versions(), indent=2))
        return 0
    if args.command == "smoke":
        with e.lock():
            env = e.versions()
            root = s.private_dir(s.ROOT / "diagnostics")
            d = Path(tempfile.mkdtemp(prefix="smoke-", dir=root))
            e.ensure_disk(d)
            print(f"Smoke evidence: {d}")
            trace = c.trace_capture(d, e.CONFIG["minimum_seconds"], e.CONFIG,
                                    lambda: print("Capture file opened.", flush=True))
            decoded = c.decode_trace(d, e.CONFIG)
            result = {"environment": env, "trace": trace, "decode": decoded,
                      "falco_invocation_unchanged": c.invocation(e.lab_config()["falco_service"]) == env["falco_invocation_id"]}
            s.write_json(d / "result.json", result)
            print(json.dumps(result, indent=2))
            return 0 if trace["ok"] and decoded["ok"] and result["falco_invocation_unchanged"] else 1
    if args.command == "init":
        if not args.initial_state.strip():
            raise s.CollectionError("Initial state note must not be empty.")
        p = e.begin(args.cve, args.initial_state)
        print(f"RUN_ID={p.name}\nPATH={p}")
        return 0
    if args.command == "capture":
        return 0 if e.capture(s.run_dir(args.cve, args.run_id), args.phase, args.seconds) else 1
    if args.command == "mark":
        e.mark(args.cve, args.run_id, args.phase, args.label)
        return 0
    if args.command == "finish":
        result = e.finish(s.run_dir(args.cve, args.run_id))
        print(json.dumps({k: v for k, v in result.items() if k not in ("files", "phase_results")}, indent=2))
        return 0
    if args.command == "verify":
        ok = e.verify(s.run_dir(args.cve, args.run_id))
        print("Integrity OK" if ok else "Integrity mismatch")
        return 0 if ok else 1
    if args.command == "summary":
        with e.lock():
            path, rows = e.summary()
        for row in rows:
            print(row["cve_id"], row["run_id"] or "-", row["capture_status"], row["reproduction_status"])
        print(f"Index: {path}")
        return 0
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("Interrupted; partial artifacts remain on disk.", file=sys.stderr)
        sys.exit(130)
    except (s.CollectionError, OSError, ValueError, KeyError, TypeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
