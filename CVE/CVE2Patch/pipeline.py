#!/usr/bin/env python3
"""CLI minima: gathering locale, OpenCode, readback verificato."""
import argparse
import csv
import json
from pathlib import Path

from environment_pipeline.documentary import read_case


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cve", required=True, help="Identificativo CVE")
    parser.add_argument("--csv", type=Path,
                        default=Path(__file__).resolve().parent / "output/initial_pool.csv")
    args = parser.parse_args()
    try:
        report = read_case(args.csv, args.cve)
    except (OSError, ValueError, csv.Error, RecursionError) as error:
        report = {"status": "input_error", "error": str(error)}
    print(json.dumps(report, ensure_ascii=True, indent=2))
    return 0 if report["status"] == "matched_input" else 1


if __name__ == "__main__":
    raise SystemExit(main())
