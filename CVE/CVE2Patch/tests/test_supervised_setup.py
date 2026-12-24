"""Offline tests: real hash/review/publication code; no Docker or network."""

import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid

import yaml

from environment_pipeline import supervised_setup as setup
from environment_pipeline.compose_review import PIPELINE_REL, bind_request
from environment_pipeline.operator_workflow import workflow_status

DIGEST = "redis@sha256:" + "a" * 64
IMAGE_ID = "sha256:" + "b" * 64
CONTAINER = "c" * 64


class FakeDocker:
    def __init__(self):
        self.calls = []
        self.bad_identity = False
        self.bad_tag = False
        self.fail_up = False
        self.fail_down = False
        self.bad_ports = False

    def factory(self, directory):
        def call(*args, **kwargs):
            self.calls.append(args)
            if args[:2] == ("image", "inspect"):
                image_id = "sha256:" + "d" * 64 if self.bad_tag and args[2] != DIGEST else IMAGE_ID
                return json.dumps([{"Id": image_id}])
            if args[:2] == ("container", "inspect"):
                project = next(x[x.index("--project-name") + 1] for x in self.calls if "--project-name" in x)
                service = next(x[-1] for x in reversed(self.calls) if "ps" in x)
                return json.dumps([{
                    "Image": "sha256:" + "e" * 64 if self.bad_identity else IMAGE_ID,
                    "State": {"Running": True},
                    "Config": {"Labels": {"com.docker.compose.project": project,
                                         "com.docker.compose.service": service}},
                    "NetworkSettings": {"Ports": {
                        "6379/tcp": [{"HostIp": "0.0.0.0" if self.bad_ports else "127.0.0.1",
                                      "HostPort": "16379"}]
                    }},
                }])
            if "up" in args:
                if self.fail_up:
                    raise RuntimeError("fake startup failure")
                return ""
            if "down" in args:
                if self.fail_down:
                    raise RuntimeError("fake cleanup failure")
                return ""
            if "ps" in args:
                return CONTAINER + "\n"
            if "exec" in args:
                return "simulated version probe"
            raise AssertionError(args)
        return call

    def did(self, action):
        return any(action in args for args in self.calls)


def healthy(profile, compose):
    result = {"state": "ok", "attempts": 1,
              "checks": [{"kind": "redis_ping", "port": 16379, "response": "+PONG"}]}
    if profile.get("versions"):
        compose("exec", "-T", "--interactive=false", "redis", "redis-server", "--version",
                timeout=20, capture=True, noninteractive=True, merge_stderr=True)
        result["checks"].append({"kind": "version", "probe": "redis", "observed": "example"})
    return result


class SetupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.workspace = self.root / "CVE2Patch-agent-test.Abcd1234"
        self.pipeline = self.workspace / PIPELINE_REL
        generated = self.pipeline / "generated"
        generated.mkdir(parents=True)
        self.candidate = generated / "compose.yaml"
        self.approved = self.root / "approved.yaml"
        self.profile = self.root / "profile.json"
        self.receipt = self.root / "result.json"
        self.docker = FakeDocker()
        self.config = {"services": {"redis": {"image": "redis:example",
                                                "ports": ["127.0.0.1:16379:6379"]}}}
        self.create_request()
        self.profile.write_text(json.dumps({"attempts": 2, "readiness": [
            {"kind": "redis_ping", "port": 16379}], "versions": []}))
        # Full lab validator is not needed to test the setup orchestration.
        # Its existing implementation is invoked in production.
        mock = patch.object(setup, "review_health_profile", return_value="schema_and_bindings_ok")
        self.profile_review = mock.start()
        self.addCleanup(mock.stop)

    def create_request(self, structural="no_findings_in_checked_subset"):
        raw = yaml.safe_dump(self.config).encode()
        self.candidate.write_bytes(raw)
        self.approved.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        req = self.candidate.parent / "deployment_request.json"
        req.write_text(json.dumps({
            "schema_version": 1, "status": "pending_operator_review",
            "scope": "supported_application_design_review",
            "candidate": (PIPELINE_REL / "generated/compose.yaml").as_posix(),
            "validation": "not_executed", "deployment": "not_executed",
            "candidate_sha256": digest, "request_id": str(uuid.uuid4()),
            "requested_at_utc": "2026-12-22T10:00:00Z",
        }))
        _, binding = bind_request(self.candidate, req, digest)
        (self.pipeline / "review_result.json").write_text(json.dumps({
            **binding, "review_policy": setup.POLICY_ID, "structural_review": structural,
            "health_profile": "schema_and_bindings_ok", "findings": [],
        }))

    def run_setup(self, **opts):
        return setup.run_setup(
            self.workspace, self.approved, DIGEST, self.profile, self.receipt,
            call_factory=self.docker.factory, health_runner=opts.pop("health_runner", healthy),
            probe_catalog={"redis": ("exec", "redis", "redis-server", "--version")},
            **opts,
        )

    def assert_no_docker(self):
        self.assertEqual(self.docker.calls, [])
        self.assertFalse(self.receipt.exists())

    def test_success_cleanup_and_bound_publication(self):
        report = self.run_setup()
        self.assertEqual(report["state"], "application_health_ok")
        self.assertEqual(report["supervised_setup"]["cleanup"], "removed")
        self.assertEqual(report["supervised_setup"]["image_identity"], "verified")
        self.assertEqual(report["supervised_setup"]["application_version"], "not_assessed")
        self.assertTrue(self.docker.did("down"))
        up = next(args for args in self.docker.calls if "up" in args)
        self.assertIn("--no-build", up)
        self.assertEqual(up[up.index("--pull") + 1], "never")
        runtime = Path(report["operator_run_directory"]) / "compose.yaml"
        self.assertEqual(yaml.safe_load(runtime.read_text())["services"]["redis"]["image"], DIGEST)
        published = json.loads((self.pipeline / "deployment_result.json").read_text())
        self.assertEqual(published["health"]["state"], "ok")
        self.assertNotIn("operator_run_directory", published)
        self.assertNotIn("operator_cleanup_command", published)
        self.assertEqual(workflow_status(self.workspace)["setup"], "supervised_operator_reported")

    def test_missing_manual_review_policy_stops_before_transport(self):
        path = self.pipeline / "review_result.json"
        report = json.loads(path.read_bytes())
        report.pop("review_policy")
        path.write_text(json.dumps(report))
        with self.assertRaises(ValueError):
            self.run_setup()
        self.assertFalse(self.docker.calls)

    def test_keep_running(self):
        report = self.run_setup(keep_running=True)
        self.assertFalse(self.docker.did("down"))
        self.assertEqual(report["supervised_setup"]["cleanup"], "kept_by_operator")
        self.assertIn("operator_cleanup_command", report)

    def test_health_failure_still_cleans_and_publishes(self):
        report = self.run_setup(health_runner=lambda *_: {
            "state": "failed", "stage": "readiness", "attempts": 2,
            "errors": ["not public"], "checks": [],
        })
        self.assertTrue(self.docker.did("down"))
        self.assertEqual(report["health"]["state"], "failed")
        self.assertEqual(workflow_status(self.workspace)["health"], "failed")
        self.assertNotIn("not public", self.receipt.read_text())

    def test_failed_start_still_cleans(self):
        self.docker.fail_up = True
        report = self.run_setup()
        self.assertTrue(self.docker.did("down"))
        self.assertEqual(report["supervised_setup"]["stage"], "startup")
        self.assertEqual(report["health"]["state"], "failed")

    def test_cleanup_failure_keeps_recovery_command(self):
        self.docker.fail_down = True
        report = self.run_setup()
        self.assertEqual(report["supervised_setup"]["cleanup"], "failed")
        self.assertIn("operator_cleanup_command", report)

    def test_wrong_runtime_identity_cleans_even_when_keep_requested(self):
        self.docker.bad_identity = True
        report = self.run_setup(keep_running=True)
        self.assertTrue(self.docker.did("down"))
        self.assertEqual(report["supervised_setup"]["image_identity"], "failed")
        self.assertEqual(report["health"]["state"], "failed")

    def test_wrong_runtime_binding_rejected(self):
        self.docker.bad_ports = True
        report = self.run_setup()
        self.assertEqual(report["supervised_setup"]["image_identity"], "failed")
        self.assertTrue(self.docker.did("down"))

    def test_mismatching_local_tag_no_start(self):
        self.docker.bad_tag = True
        report = self.run_setup()
        self.assertFalse(self.docker.did("up"))
        self.assertEqual(report["supervised_setup"]["stage"], "preflight")

    def test_version_verified(self):
        self.profile.write_text(json.dumps({"attempts": 2, "readiness": [
            {"kind": "redis_ping", "port": 16379}], "versions": [{"probe": "redis", "expected": "example", "pattern": "(example)"}]}))
        report = self.run_setup()
        self.assertEqual(report["supervised_setup"]["application_version"], "verified")
        self.assertTrue(self.docker.did("exec"))
        self.assertEqual(report["version_checks"][0]["observed"], "example")

    def test_version_probe_rebound_to_generated_service(self):
        self.config["services"]["cache"] = self.config["services"].pop("redis")
        self.create_request()
        self.profile.write_text(json.dumps({"attempts": 2, "readiness": [
            {"kind": "redis_ping", "port": 16379}], "versions": [{"probe": "redis", "expected": "example", "pattern": "(example)"}]}))
        report = self.run_setup()
        self.assertEqual(report["supervised_setup"]["application_version"], "verified")
        exec_call = next(args for args in self.docker.calls if "exec" in args)
        self.assertEqual(exec_call[-3:], ("cache", "redis-server", "--version"))

    def test_unrelated_version_probe_blocks_before_docker(self):
        self.profile.write_text(json.dumps({"attempts": 2, "readiness": [
            {"kind": "redis_ping", "port": 16379}], "versions": [{"probe": "httpd", "expected": "example", "pattern": "(example)"}]}))
        with self.assertRaises(ValueError):
            self.run_setup()
        self.assert_no_docker()

    def test_version_failure(self):
        self.profile.write_text(json.dumps({"attempts": 2, "readiness": [
            {"kind": "redis_ping", "port": 16379}], "versions": [{"probe": "redis", "expected": "example", "pattern": "(example)"}]}))
        report = self.run_setup(health_runner=lambda *_: {
            "state": "failed", "stage": "version", "attempts": 1,
            "checks": [{"kind": "redis_ping", "port": 16379}],
        })
        self.assertEqual(report["supervised_setup"]["application_version"], "failed")
        self.assertEqual(report["supervised_setup"]["stage"], "version")

    def test_request_hash_mismatch(self):
        self.candidate.write_text("changed")
        with self.assertRaises(ValueError):
            self.run_setup()
        self.assert_no_docker()

    def test_approval_hash_mismatch(self):
        self.approved.write_text("changed")
        with self.assertRaises(ValueError):
            self.run_setup()
        self.assert_no_docker()

    def test_findings_block_start(self):
        self.create_request(structural="findings")
        with self.assertRaises(ValueError):
            self.run_setup()
        self.assert_no_docker()

    def test_reject_unsafe_fields_even_if_review_claims_pass(self):
        self.config["services"]["redis"]["volumes"] = ["/:/host"]
        self.create_request()
        with self.assertRaises(ValueError):
            self.run_setup()
        self.assert_no_docker()

    def test_reject_profile_mismatch(self):
        self.profile_review.return_value = "review_required"
        with self.assertRaises(ValueError):
            self.run_setup()
        self.assert_no_docker()

    def test_reject_workspace_operator_input(self):
        self.approved = self.candidate
        with self.assertRaises(ValueError):
            self.run_setup()
        self.assert_no_docker()

    def test_reject_duplicate_result(self):
        self.run_setup()
        self.docker.calls.clear()
        with self.assertRaises(ValueError):
            self.run_setup()
        self.assertEqual(self.docker.calls, [])


class PipelineTests(unittest.TestCase):
    def test_pipeline_setup_argument_forwarding(self):
        import pipeline
        with patch.object(pipeline.subprocess, "run") as run:
            pipeline.main([
                "--workspace", "/tmp/example", "--supervised-setup",
                "--approved-compose", "/tmp/approved.yaml", "--image-digest", DIGEST,
                "--health-profile", "/tmp/health.json", "--receipt-file", "/tmp/receipt.json",
                "--keep-running",
            ])
        command = run.call_args.args[0]
        self.assertIn("supervised_setup.py", command[1])
        self.assertIn("--keep-running", command)
        self.assertEqual(command[command.index("--image-digest") + 1], DIGEST)

    def test_pipeline_missing_approval_rejected(self):
        import pipeline
        with patch.object(pipeline.subprocess, "run") as run, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as exc:
                pipeline.main(["--workspace", "/tmp/example", "--supervised-setup"])
            self.assertEqual(exc.exception.code, 2)
            run.assert_not_called()

    def test_pipeline_cannot_run_setup_from_cve_mode(self):
        import pipeline
        with patch.object(pipeline.subprocess, "run") as run, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                pipeline.main(["--cve", "CVE-2000-0001", "--supervised-setup",
                               "--approved-compose", "/tmp/a", "--image-digest", DIGEST,
                               "--health-profile", "/tmp/h", "--receipt-file", "/tmp/r"])
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
