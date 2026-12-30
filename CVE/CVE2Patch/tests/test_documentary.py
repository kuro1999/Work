import csv
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from environment_pipeline import documentary as doc

CASE = "CVE-2000-99999"
ENTRY = "cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*"
OTHER = "cpe:2.3:a:example:gadget:*:*:*:*:*:*:*:*"


class DocumentaryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.csv = self.home / "pool.csv"
        self.row = dict(cve_id=CASE, description="Synthetic data",
                        vulnerable_cpe=json.dumps([ENTRY]),
                        platform_basis="linux_context",
                        environment_source='["catalog"]',
                        environment_refs='["https://example.invalid/reference"]')
        home = patch.object(Path, "home", return_value=self.home)
        home.start()
        self.addCleanup(home.stop)

    def write(self, rows=None):
        with self.csv.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=[*doc.FIELDS, "status", "references"])
            writer.writeheader()
            writer.writerows(rows if rows is not None else [self.row])

    def echo(self, workspace):
        (workspace / doc.OUTPUT).write_bytes((workspace / doc.INPUT).read_bytes())

    def test_exact_readback(self):
        self.write()
        with patch.object(doc, "run_designer", side_effect=self.echo) as run:
            report = doc.read_case(self.csv, CASE.lower())
        run.assert_called_once()
        self.assertEqual(report["status"], "matched_input")
        self.assertEqual(set(report["data"]), set(doc.FIELDS))
        self.assertEqual(report["data"]["vulnerable_cpe"], ["example:widget"])
        self.assertEqual(report["data"]["environment_refs"], ["https://example.invalid/reference"])
        root = Path(report["workspace"])
        self.assertEqual(json.loads((root / "report.json").read_text()), report)
        self.assertEqual(root.stat().st_mode & 0o777, 0o700)

    def test_multiple_candidates_single_call(self):
        self.row["vulnerable_cpe"] = json.dumps([ENTRY, ENTRY, OTHER])
        self.write()
        with patch.object(doc, "run_designer", side_effect=self.echo) as run:
            report = doc.read_case(self.csv, CASE)
        run.assert_called_once()
        self.assertEqual(report["data"]["vulnerable_cpe"], ["example:gadget", "example:widget"])

    def test_empty_candidates_and_links(self):
        self.row.update(vulnerable_cpe="[]", environment_refs="")
        self.write()
        with patch.object(doc, "run_designer", side_effect=self.echo) as run:
            report = doc.read_case(self.csv, CASE)
        run.assert_called_once()
        self.assertEqual(report["data"]["vulnerable_cpe"], [])
        self.assertEqual(report["data"]["environment_refs"], [])

    def test_missing_readback_fails(self):
        self.write()
        with patch.object(doc, "run_designer"):
            report = doc.read_case(self.csv, CASE)
        self.assertEqual(report["status"], "readback_failed")
        self.assertNotIn("data", report)

    def test_changed_readback_fails(self):
        self.write()
        def bad(workspace):
            (workspace / doc.OUTPUT).write_text("{}")
        with patch.object(doc, "run_designer", side_effect=bad):
            self.assertEqual(doc.read_case(self.csv, CASE)["status"], "readback_failed")

    def test_input_tampering_fails(self):
        self.write()
        def bad(workspace):
            self.echo(workspace)
            (workspace / doc.INPUT).write_text("{}")
        with patch.object(doc, "run_designer", side_effect=bad):
            self.assertEqual(doc.read_case(self.csv, CASE)["status"], "readback_failed")

    def test_symlink_readback_fails(self):
        self.write()
        def bad(workspace):
            (workspace / doc.OUTPUT).symlink_to(workspace / doc.INPUT)
        with patch.object(doc, "run_designer", side_effect=bad):
            self.assertEqual(doc.read_case(self.csv, CASE)["status"], "readback_failed")

    def test_duplicate_rows_rejected(self):
        self.write([self.row, self.row])
        with self.assertRaises(ValueError):
            doc.load_sheet(self.csv, CASE)

    def test_malformed_list_rejected(self):
        self.row["environment_refs"] = "{}"
        self.write()
        with self.assertRaises(ValueError):
            doc.load_sheet(self.csv, CASE)

    def test_agent_permissions_and_command(self):
        self.write()
        sheet, _ = doc.load_sheet(self.csv, CASE)
        root = doc.prepare_workspace(sheet, self.home)
        config = json.loads((root / "opencode.jsonc").read_text())
        self.assertEqual(config["permissions"][0]["effect"], "deny")
        agent = (root / doc.AGENT).read_text()
        self.assertEqual(agent.count('action: "edit"'), 1)
        self.assertIn(doc.OUTPUT.as_posix(), agent)
        with patch.object(doc.os, "geteuid", return_value=1000), patch.object(doc.subprocess, "run") as run:
            doc.run_designer(root)
        self.assertEqual(run.call_args.args[0][:5], ["opencode", "mini", "--standalone", "--agent", "environment-designer"])
        self.assertEqual(run.call_args.kwargs["cwd"], root)
