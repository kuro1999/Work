"""Regression contracts for the package migration. No Docker or agent calls."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

from environment_pipeline import artifacts, project_runtime, runtime_checks, supervised_setup
from environment_pipeline.compose_review import local_port
from environment_pipeline.demo_policy import HTTPD_PROFILE, L1_RESOURCE_LIMITS, assess_demo, assess_project
from environment_pipeline.design_hypothesis import catalog
from environment_pipeline.evidence_workflow import collection_digest, evidence_key
from environment_pipeline.store import source_fingerprint
from tests.fixtures import PIN, CANON_PIN, bundle, candidate

ROOT = Path(__file__).resolve().parents[1]


class PackageTests(unittest.TestCase):
    def python(self, *args, cwd=ROOT):
        run = subprocess.run([sys.executable, "-B", *args], cwd=cwd,
                             capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stderr)
        return run.stdout

    def test_isolated_imports(self):
        for module in ("supervised_setup", "operator_workflow", "project_runtime", "experiment_workflow"):
            with self.subTest(module=module):
                self.python("-c", "import sys; before=sys.path[:]; "
                            f"import environment_pipeline.{module}; assert sys.path==before")

    def test_supervised_review_in_clean_interpreter(self):
        self.python("-c", "from environment_pipeline.compose_review import review; "
                    "assert review({}, supervised=True)[0]")

    def test_legacy_script_entrypoints_outside_checkout(self):
        with tempfile.TemporaryDirectory() as work:
            for name in ("image_inspector", "operator_workflow", "compose_review", "prepare_environment_input"):
                with self.subTest(name=name):
                    path = ROOT / "environment_pipeline" / (name + ".py")
                    self.assertIn("usage:", self.python(str(path), "--help", cwd=work))

    def test_retired_scripts_refuse_direct_invocation(self):
        for name in ("experiment_workflow", "supervised_setup"):
            with self.subTest(name=name):
                path = ROOT / "environment_pipeline" / (name + ".py")
                run = subprocess.run([sys.executable, "-B", str(path), "--help"],
                                     capture_output=True, text=True, timeout=15)
                self.assertNotEqual(run.returncode, 0)
                self.assertIn("without a command-line interface", run.stderr)

    def test_frozen_modules(self):
        sources = source_fingerprint()
        for path in (ROOT / "environment_pipeline").glob("*.py"):
            self.assertIn(str(path.relative_to(ROOT)), sources)

    def test_artifacts_are_exclusive_and_strict(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp).resolve() / "data"
            artifacts.write_new(path, b'{"a":1}')
            with self.assertRaises(FileExistsError):
                artifacts.write_new(path, b"changed")
            self.assertEqual(artifacts.canonical_file(path), b'{"a":1}')
            with self.assertRaises(ValueError):
                artifacts.unique_json(b'{"a":1,"a":2}')

    def test_collection_contract(self):
        self.assertEqual(collection_digest({"app": "sample"}), "sample")
        self.assertEqual(collection_digest({"a": "x", "b": "y"}),
                         collection_digest({"b": "y", "a": "x"}))
        self.assertEqual(evidence_key("app", "x", "inspect_users", False), "inspect_users")
        self.assertNotEqual(evidence_key("app", "x", "inspect_users", True),
                            evidence_key("db", "x", "inspect_users", True))

    def test_project_catalog_isolated(self):
        project, checksum = catalog()
        self.assertNotIn("fixed_httpd_profile", project["capabilities"])
        self.assertEqual(project["capabilities"].pop("dependent_service"), "allowed")
        fresh, other = catalog()
        self.assertEqual(other, checksum)
        self.assertIn("dependent_service", fresh["capabilities"])


class CompatibilityTests(unittest.TestCase):
    def test_private_inputs_rechecked_before_compose(self):
        for name in ("compose.yaml", ".env"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temp:
                run = runtime_checks.ComposeRun(Path(temp).resolve(), candidate(), project_checks=True)
                run.call = lambda *args: self.fail("Changed input reached Docker")
                (run.directory / name).write_bytes(b"changed")
                with self.assertRaisesRegex(ValueError, "configuration changed"):
                    run.compose("ps")

    def test_project_requires_evidence_before_transport(self):
        with tempfile.TemporaryDirectory() as temp:
            run = runtime_checks.ComposeRun(Path(temp).resolve(), candidate(), project_checks=True)
            with self.assertRaises(ValueError):
                run.preflight(self.fail, {"cache": None}, {"services": {}}, legacy_tag="example")
            with self.assertRaises(ValueError):
                run.check("cache", {}, None, self.fail)
            self.assertFalse(run.attempted)

    def test_one_service_common_runtime_fields(self):
        raw = yaml.safe_dump(candidate()).encode()
        profile = {"readiness": [{"kind": "redis_ping", "port": 16379}],
                   "versions": [{"probe": "redis", "pattern": "v=([0-9.]+)", "expected": "8.12.2"}]}
        item = bundle()
        name, _, legacy = supervised_setup.prepare_config(raw, CANON_PIN, profile, image_evidence=item)
        project, _, target = project_runtime.prepare(raw, [item], [PIN], profile)
        self.assertEqual(name, target)
        legacy["services"][name].update(L1_RESOURCE_LIMITS)
        self.assertEqual(project, legacy)

    def test_legacy_httpd_command_is_not_project_compatible(self):
        image = "docker.io/library/httpd:example"
        data = {"services": {"app": {"image": image, "ports": ["127.0.0.1:8080:80"], **HTTPD_PROFILE}}}
        evidence = {"metadata": {"image": image, "volumes": []}, "approved_user": "33:33",
                    "allow_writable_rootfs": False}
        self.assertEqual(assess_demo(data, [image], local_port, image_evidence=evidence)[0], [])
        self.assertIn("unsupported_override", {i["code"] for i in assess_project(data, {image: evidence}, local_port)})

    def test_both_paths_reject_other_digest(self):
        raw = yaml.safe_dump(candidate()).encode()
        pin = "redis@sha256:" + "e"*64
        with self.assertRaisesRegex(ValueError, "digest"):
            supervised_setup.prepare_config(raw, pin, {}, image_evidence=bundle())
        with self.assertRaisesRegex(ValueError, "digest"):
            project_runtime.prepare(raw, [bundle()], [pin], {})
