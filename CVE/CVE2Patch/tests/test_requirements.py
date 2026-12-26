import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import pipeline
from environment_pipeline import requirements as req, requirements_link
from environment_pipeline.demo_policy import catalog
from environment_pipeline.prepare_environment_input import AGENT_PATH, GENERATED_REL, PLUGIN_REL


def service(image=None):
    return dict(purpose="Demo", image=image, depends_on=[], capabilities=[], configuration=[],
                storage=[], checks=["stato applicativo"], assumptions=[])


def document():
    return dict(schema_version=1, primary="ui", services={"ui": service("sample/widget:1.0")},
                missing_evidence=[])


class RequirementsTests(unittest.TestCase):
    def setUp(self):
        self.data = document()
        self.app = self.data["services"]["ui"]
        self.capabilities = catalog()[0]["capabilities"]

    def review(self):
        return req.assess(self.data, self.capabilities)

    def test_unknown_repository_and_no_authorization(self):
        result = self.review()
        self.assertEqual(result["state"], "unsupported")
        self.assertFalse(result["execution_authorized"])

    def test_known_repository_still_needs_review(self):
        self.app["image"] = "redis:8.12.2"
        self.assertEqual(self.review()["state"], "review")

    def test_missing_image_and_checks(self):
        self.app.update(image=None, checks=[])
        result = self.review()
        self.assertEqual(result["state"], "missing")
        self.assertEqual(len(result["findings"]), 2)

    def test_all_reasons_retained(self):
        self.app["capabilities"] = ["unsupported_feature", "docker_socket"]
        self.data["missing_evidence"] = ["Versione del componente"]
        result = self.review()
        self.assertEqual(result["state"], "forbidden")
        self.assertEqual({i["level"] for i in result["findings"]}, {"unsupported", "missing", "forbidden"})

    def test_graph(self):
        self.data["services"]["store"] = service()
        with self.assertRaises(ValueError):
            self.review()
        self.app["depends_on"] = ["store"]
        self.assertEqual(self.review()["service_count"], 2)
        self.data["services"]["store"]["depends_on"] = ["ui"]
        with self.assertRaises(ValueError):
            self.review()

    def test_reject_invalid_contract(self):
        for key, value in (("command", ["x"]), ("configuration", ["X=value"]),
                           ("depends_on", ["unknown"]), ("image", {})):
            self.data["services"]["ui"] = {**service(), key: value}
            with self.assertRaises(ValueError):
                self.review()

    def test_cli_with_unseen_products_and_unchanged_catalog(self):
        prompts = []
        before = catalog()[1]

        def designer(root, prompt, timeout):
            prompts.append(prompt)
            self.assertFalse((root / PLUGIN_REL).exists())
            self.assertNotIn("request_environment_review", (root / AGENT_PATH).read_text())
            (root / GENERATED_REL / "requirements.json").write_text(json.dumps(self.data))

        with tempfile.TemporaryDirectory() as home, patch.object(Path, "home", return_value=Path(home)), \
                patch("pipeline.run_designer", designer), patch("pipeline.os.geteuid", return_value=1000), \
                patch("environment_pipeline.experiment_workflow.revoke_sudo") as revoke:
            notes = Path(home) / "notes.txt"
            notes.write_text("Servizio di esempio")
            for name in ("demo:first", "demo:second"):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    pipeline.main(["--demo", "--requirements", "--product", name,
                                   "--release", "1.0", "--brief", str(notes)])
                result = json.loads(out.getvalue())
                folder = Path(result["workspace"]) / GENERATED_REL
                report = folder.parent / "requirements_review.json"
                self.assertEqual(json.loads(report.read_bytes()), result)
                self.assertFalse((folder / "compose.yaml").exists())
                self.assertEqual(result["catalog_sha256"], before)
                self.data["services"]["store"] = service()
                self.app["depends_on"] = ["store"]
            self.assertEqual(result["service_count"], 2)
            self.assertEqual(revoke.call_count, 2)
            self.assertEqual(prompts[0], prompts[1])
            self.assertEqual(catalog()[1], before)

    def test_optional_configuration_is_descriptive_and_mandatory_block_is_preserved(self):
        self.app.update(image=None, assumptions=["Parametro facoltativo OPTIONAL_SETTING"],
                        capabilities=["default_entrypoint"])
        self.data["missing_evidence"] = ["Confermare i default tramite documentazione"]

        def designer(root, prompt, timeout):
            self.assertIn("parametri da impostare esplicitamente", prompt)
            self.assertIn("configuration: []", prompt)
            self.assertIn("non ometterlo anche se non supportato", prompt)
            (root / GENERATED_REL / "requirements.json").write_text(json.dumps(self.data))

        with tempfile.TemporaryDirectory() as home, patch.object(Path, "home", return_value=Path(home)):
            report = req.analyze("demo:first", "1.0", None, designer, lambda: None)
            checklist = requirements_link.checklist(Path(report["workspace"]), "demo:first", "1.0")
            self.assertEqual(checklist["state"], "operator_evidence_required")
            self.assertEqual(checklist["blockers"], [])
            self.assertFalse(checklist["execution_authorized"])
            self.app.update(configuration=["DEMO_UNKNOWN"], capabilities=["application_configuration"])
            report = req.analyze("demo:first", "1.0", None, designer, lambda: None)
            checklist = requirements_link.checklist(Path(report["workspace"]), "demo:first", "1.0")
            self.assertEqual(checklist["state"], "unsupported")
            self.assertEqual(checklist["blockers"][0]["code"], "configuration_not_supported")
            self.assertFalse(checklist["execution_authorized"])

    def test_no_runtime_options(self):
        with patch("pipeline.os.geteuid", return_value=1000), contextlib.redirect_stderr(io.StringIO()):
            for option in (["--docker-sudo"], ["--design"], ["--image-evidence", "x"], ["--supervised-setup"]):
                with self.assertRaises(SystemExit):
                    pipeline.main(["--demo", "--requirements", *option])

    def test_invalid_report_is_archived_without_raw_data(self):
        def malformed(root, prompt, timeout):
            (root / GENERATED_REL / "requirements.json").write_text('{"private": 1, "private": 2}')

        with tempfile.TemporaryDirectory() as home, patch.object(Path, "home", return_value=Path(home)):
            result = req.analyze("demo:first", "1", None, malformed, lambda: None)
            self.assertEqual(result["state"], "invalid")
            self.assertEqual(result["reason"], "Invalid JSON.")
            self.assertFalse(result["execution_authorized"])

    def test_extra_output_fails(self):
        def extra(root, prompt, timeout):
            for name in ("requirements.json", "compose.yaml"):
                (root / GENERATED_REL / name).write_text(json.dumps(self.data))

        with tempfile.TemporaryDirectory() as home, patch.object(Path, "home", return_value=Path(home)):
            with self.assertRaisesRegex(ValueError, "Unexpected output"):
                req.analyze("demo:first", "1", None, extra, lambda: None)
