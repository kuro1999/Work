import contextlib
import csv
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import pipeline
from environment_pipeline.prepare_environment_input import (
    DOCUMENTARY_COLUMNS, PreparationResult, documentary_input_report,
    prepare_environment, select_case,
)


CASE = "CVE-2000-99999"
ENTRY = "cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*"
OTHER = "cpe:2.3:a:example:gadget:*:*:*:*:*:*:*:*"
OS_ENTRY = "cpe:2.3:o:example:system:*:*:*:*:*:*:*:*"


class DocumentaryInputTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "sample.csv"
        self.row = {"cve_id": CASE, "description": "Synthetic record",
                    "vulnerable_cpe": json.dumps([ENTRY]), "platform_basis": "linux_direct",
                    "references": json.dumps(["https://example.invalid/advisory"])}

    def write(self, rows=None, columns=DOCUMENTARY_COLUMNS):
        with self.path.open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=columns)
            writer.writeheader()
            for row in [self.row] if rows is None else rows:
                writer.writerow({k: row[k] for k in columns})

    def audit(self, case=CASE):
        return documentary_input_report(self.path, case)

    def assertFinding(self, report, code):
        self.assertIn(code, [x["code"] for x in report["findings"]])
        self.assertEqual(report["status"], "review_required")
        self.assertEqual(report["exit_code"], 2)
        self.assertIn(code, report["evaluation"]["reason_codes"])
        self.assertFalse(report["execution_authorized"])

    def test_complete_reproducible_and_redacted(self):
        self.write()
        original = self.path.read_bytes()
        result = self.audit(CASE.lower())
        self.assertEqual(result["status"], "input_checked")
        self.assertEqual(result["schema_version"], 2)
        self.assertEqual(result["exit_code"], 0)
        self.assertFalse(result["execution_authorized"])
        self.assertEqual(result["evaluation"], {
            "scope": "documentary_input_only", "stage": "input_audit",
            "reason_codes": ["formal_input_checks_passed"],
            "agent_design": "not_executed", "structural_review": "not_executed",
            "runtime_validation": "not_executed",
        })
        self.assertEqual(result, self.audit())
        self.assertEqual(set(result["fields"]), set(DOCUMENTARY_COLUMNS))
        self.assertEqual(result["source"]["sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(original, self.path.read_bytes())
        self.assertEqual(result["deployment"], "not_executed")
        output = json.dumps(result)
        for value in (ENTRY, "Synthetic record", "https://example.invalid/advisory"):
            self.assertNotIn(value, output)

    def test_ambiguous_and_duplicates(self):
        self.row["vulnerable_cpe"] = json.dumps([ENTRY, ENTRY, OTHER])
        self.write()
        result = self.audit()
        self.assertFinding(result, "ambiguous_product")
        self.assertEqual(result["fields"]["vulnerable_cpe"]["application_candidate_count"], 2)

    def test_no_application_candidate(self):
        self.row["vulnerable_cpe"] = json.dumps([OS_ENTRY])
        self.write()
        self.assertFinding(self.audit(), "no_application_candidate")

    def test_empty_and_malformed_fields(self):
        self.row.update(description=" ", vulnerable_cpe="{", platform_basis="unknown", references="[]")
        self.write()
        result = self.audit()
        for code in ("missing_description", "invalid_cpe_list", "platform_unconfirmed", "missing_reference_list"):
            self.assertFinding(result, code)

    def test_non_web_references_and_invalid_cpe_shape(self):
        self.row.update(vulnerable_cpe=json.dumps(["bad"]), references=json.dumps(["not a URL"]))
        self.write()
        result = self.audit()
        self.assertFinding(result, "invalid_reference_shape")
        self.assertFinding(result, "invalid_cpe_shape")

    def test_absent_and_repeated_case(self):
        self.write([])
        self.assertFinding(self.audit(), "case_not_found")
        self.write([self.row, self.row])
        self.assertFinding(self.audit(), "duplicate_case")

    def test_missing_and_duplicate_headers(self):
        self.write(columns=DOCUMENTARY_COLUMNS[:-1])
        self.assertFinding(self.audit(), "missing_column")
        self.write(columns=DOCUMENTARY_COLUMNS + ("description",))
        self.assertFinding(self.audit(), "duplicate_csv_header")

    def test_invalid_identifier(self):
        self.write()
        with self.assertRaises(ValueError):
            self.audit("not-a-case")

    def test_bare_cve_is_offline_and_reports_json(self):
        self.write()
        stream = io.StringIO()
        with patch.object(pipeline, "prepare_environment") as prepare, \
             patch.object(pipeline, "run_designer") as designer, \
             patch.object(pipeline.subprocess, "run") as runtime, \
             contextlib.redirect_stdout(stream):
            pipeline.main(["--cve", CASE, "--csv", str(self.path)])
        self.assertEqual(json.loads(stream.getvalue())["status"], "input_checked")
        prepare.assert_not_called()
        designer.assert_not_called()
        runtime.assert_not_called()

    def test_bare_cve_review_required_exit(self):
        self.write([])
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream), self.assertRaises(SystemExit) as exc:
            pipeline.main(["--cve", CASE, "--csv", str(self.path)])
        self.assertEqual(exc.exception.code, 2)
        self.assertFinding(json.loads(stream.getvalue()), "case_not_found")


    def test_retired_modes_do_not_dispatch(self):
        for args in (["--demo"], ["--experiment", "unused"], ["--cve", CASE, "--requirements"],
                     ["--workspace", "unused", "--supervised-setup"]):
            with self.subTest(args=args), patch.object(pipeline, "prepare_environment") as prepare, \
                    patch.object(pipeline.subprocess, "run") as run, \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                pipeline.main(args)
            self.assertEqual(exc.exception.code, 2)
            prepare.assert_not_called()
            run.assert_not_called()

    def test_adapter_rejects_demo(self):
        from environment_pipeline.prepare_environment_input import build_parser
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
            build_parser().parse_args(["--demo", "--init-workspace"])
        self.assertEqual(exc.exception.code, 2)

    def test_default_cve_report_has_no_side_effects(self):
        self.write()
        original = self.path.read_bytes()
        stream = io.StringIO()
        with patch.object(pipeline, "DEFAULT_CSV", self.path), \
                patch.object(pipeline, "prepare_environment") as prepare, \
                patch.object(pipeline, "run_designer") as designer, \
                patch.object(pipeline.subprocess, "run") as runtime, \
                contextlib.redirect_stdout(stream):
            pipeline.main(["--cve", CASE])
        report = json.loads(stream.getvalue())
        self.assertEqual(report["source"]["sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(report["evaluation"]["scope"], "documentary_input_only")
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        self.assertEqual(self.path.read_bytes(), original)
        prepare.assert_not_called()
        designer.assert_not_called()
        runtime.assert_not_called()

    def test_errors_are_json_without_raw_input_or_subprocess(self):
        for case, raw, code in (
            ("not-a-case-secret", b"", "invalid_case_identifier"),
            (CASE, None, "csv_not_found"),
            (CASE, b"\xff", "csv_decode_error"),
            (CASE, b'cve_id,description,vulnerable_cpe,platform_basis,references\n"unterminated',
             "csv_format_error"),
        ):
            with self.subTest(code=code):
                self.path.unlink(missing_ok=True)
                if raw is not None:
                    self.path.write_bytes(raw)
                stream = io.StringIO()
                with patch.object(pipeline.subprocess, "run") as run, \
                        contextlib.redirect_stdout(stream), self.assertRaises(SystemExit) as exc:
                    pipeline.main(["--cve", case, "--csv", str(self.path)])
                self.assertEqual(exc.exception.code, 1)
                report = json.loads(stream.getvalue())
                self.assertEqual(report["status"], "input_error")
                self.assertEqual(report["exit_code"], 1)
                self.assertEqual(report["evaluation"]["reason_codes"], [code])
                self.assertIsNone(report["matched_rows"])
                self.assertFalse(report["execution_authorized"])
                self.assertIsNone(report["source"]["sha256"])
                self.assertNotIn("not-a-case-secret", stream.getvalue())
                self.assertNotIn("unterminated", stream.getvalue())
                self.assertNotIn(str(self.path.parent), stream.getvalue())
                run.assert_not_called()

    def test_one_snapshot_for_audit_and_preparation(self):
        self.write()
        original = self.path.read_bytes()
        expected = hashlib.sha256(original).hexdigest()
        output = self.path.with_name("brief.txt")
        original_read = Path.read_bytes
        for stage in ("audit", "preparation"):
            with self.subTest(stage=stage):
                self.path.write_bytes(original)
                reads = []

                def replace_after_read(path):
                    value = original_read(path)
                    if path == self.path:
                        reads.append(path)
                        path.write_bytes(b"changed after reading")
                    return value

                with patch.object(Path, "read_bytes", replace_after_read):
                    if stage == "audit":
                        result = self.audit()
                        self.assertEqual(result["status"], "input_checked")
                        self.assertEqual(result["source"]["sha256"], expected)
                    else:
                        result = prepare_environment(csv_path=self.path, case_id=CASE,
                                                     output=output)
                        self.assertEqual(result.csv_sha256, expected)
                        text = output.read_text()
                        self.assertIn("widget", text)
                        self.assertNotIn("Synthetic record", text)
                        self.assertNotIn("https://example.invalid/advisory", text)
                self.assertEqual(reads, [self.path])

    def test_shared_parser_rejects_malformed_matching_row(self):
        self.write()
        lines = self.path.read_bytes().splitlines(keepends=True)
        for raw in (lines[0] + (CASE + ",too-short\n").encode(),
                    lines[0] + lines[1].rstrip(b"\r\n") + b",extra\n"):
            with self.subTest(raw=raw):
                self.path.write_bytes(raw)
                self.assertFinding(self.audit(), "malformed_row")
                with self.assertRaises(ValueError):
                    select_case(self.path, CASE)
        self.write(columns=DOCUMENTARY_COLUMNS + ("description",))
        self.assertFinding(self.audit(), "duplicate_csv_header")
        with self.assertRaises(ValueError):
            select_case(self.path, CASE)

    def test_shared_parser_preserves_minimal_explicit_contract(self):
        columns = ("cve_id", "vulnerable_cpe", "platform_basis")
        self.write(columns=columns)
        row = select_case(self.path, CASE)
        self.assertEqual(set(row), set(columns))
        self.assertFinding(self.audit(), "missing_column")

    def test_explicit_cve_preparation_keeps_existing_dispatch(self):
        self.write()
        workspace = Path(self.temp.name)
        prepared = PreparationResult("dataset", "design_workspace_ready", workspace / "input.txt", workspace)
        with patch.object(pipeline, "documentary_input_report") as audit, \
             patch.object(pipeline, "prepare_environment", return_value=prepared) as prepare, \
             patch.object(pipeline, "run_designer") as designer, \
             contextlib.redirect_stdout(io.StringIO()):
            pipeline.main(["--cve", CASE, "--csv", str(self.path), "--product", "example:widget"])
        audit.assert_not_called()
        designer.assert_not_called()
        self.assertEqual(prepare.call_args.kwargs["case_id"], CASE)


if __name__ == "__main__":
    unittest.main()
