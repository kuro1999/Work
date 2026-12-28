"""Offline regression tests for the shared policy and bounded demo correction."""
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

from environment_pipeline import compose_review as reviewer
from environment_pipeline import runtime_checks, supervised_setup as setup
from environment_pipeline.demo_policy import HTTPD_PROFILE, POLICY_ID, assess_demo
from environment_pipeline.repair_loop import run_demo_cycle
from environment_pipeline.operator_workflow import workflow_status

IMAGE = "docker.io/library/httpd:example"
DIGEST = "httpd@sha256:" + "a" * 64


def config(port="127.0.0.1:8080:80/tcp", **extra):
    return {"services": {"httpd": {"image": IMAGE, "ports": [port], **extra}}}


class PolicyTests(unittest.TestCase):
    def test_exact_hardened_profile_supported_in_both_paths(self):
        candidate = config(**HTTPD_PROFILE)
        findings, _ = reviewer.review(candidate, [IMAGE], supervised=True)
        self.assertEqual(findings, [])
        with patch.object(setup, "review_health_profile", return_value="schema_and_bindings_ok"):
            _, _, runtime = setup.prepare_config(yaml.safe_dump(candidate).encode(), DIGEST, {})
        for key, value in HTTPD_PROFILE.items():
            self.assertEqual(runtime["services"]["httpd"][key], value)

    def test_arbitrary_command_and_user_not_authorized(self):
        candidate = config(**{**HTTPD_PROFILE, "command": ["arbitrary", "argument"]})
        findings, _, _ = assess_demo(candidate, [IMAGE], reviewer.local_port)
        self.assertTrue(any(f["code"] == "unsupported_hardening" and not f["retryable"] for f in findings))
        with self.assertRaises(ValueError):
            setup.prepare_config(yaml.safe_dump(candidate).encode(), DIGEST, {})

    def test_privileged_and_mount_forbidden(self):
        findings, _, _ = assess_demo(config(privileged=True, volumes=["/:/host"]), [IMAGE], reviewer.local_port)
        self.assertTrue(findings)
        self.assertTrue(all(f["category"] == "forbidden" and not f["retryable"] for f in findings))

    def test_image_approval_nonretryable(self):
        findings, _, _ = assess_demo(config(), [], reviewer.local_port)
        self.assertTrue(any(f["code"] == "image_not_reviewed" and not f["retryable"] for f in findings))

    def test_bad_port_retryable_without_execution(self):
        findings, _, _ = assess_demo(config("incorrect"), [IMAGE], reviewer.local_port)
        self.assertEqual([f["code"] for f in findings], ["invalid_port"])
        self.assertTrue(findings[0]["retryable"])

    def test_runtime_corroborates_exact_hardened_profile(self):
        candidate = config(**HTTPD_PROFILE)
        with patch.object(setup, "review_health_profile", return_value="schema_and_bindings_ok"):
            _, _, runtime = setup.prepare_config(yaml.safe_dump(candidate).encode(), DIGEST, {})
        image_id = "sha256:" + "b" * 64
        inspect = {
            "Image": image_id, "State": {"Running": True},
            "Config": {"Labels": {"com.docker.compose.project": "demo", "com.docker.compose.service": "httpd"},
                       "User": "33:33", "Cmd": HTTPD_PROFILE["command"]},
            "HostConfig": {"ReadonlyRootfs": True, "CapDrop": ["ALL"],
                           "SecurityOpt": ["no-new-privileges:true"],
                           "Tmpfs": {"/tmp": HTTPD_PROFILE["tmpfs"][0].split(":", 1)[1]}},
            "NetworkSettings": {"Ports": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]}}
        }
        def call(*args):
            return json.dumps([inspect])
        def compose(*args):
            return "c" * 64
        self.assertEqual(runtime_checks.verify_container(call, compose, "httpd", runtime, image_id, "demo"), "c" * 64)
        inspect["Config"]["User"] = "0:0"
        with self.assertRaises(ValueError):
            runtime_checks.verify_container(call, compose, "httpd", runtime, image_id, "demo")

    def test_fixed_profile_cannot_be_applied_to_another_repo(self):
        candidate = config(**HTTPD_PROFILE)
        candidate["services"]["httpd"]["image"] = "redis:example"
        findings, _, _ = assess_demo(candidate, ["redis:example"], reviewer.local_port)
        self.assertTrue(any(f["code"] == "unsupported_hardening" for f in findings))


class LoopTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workspace = Path(self.temp.name).resolve() / "CVE2Patch-agent-test.Abcd1234"
        self.pipeline = self.workspace / reviewer.PIPELINE_REL
        self.generated = self.pipeline / "generated"
        self.generated.mkdir(parents=True)
        self.prompts = []
        self.requests = []

    def design(self, designs):
        items = iter(designs)
        def run(root, prompt):
            self.prompts.append(prompt)
            value = next(items)
            if value is None:
                return
            raw = value if isinstance(value, bytes) else yaml.safe_dump(value).encode()
            (self.generated / "compose.yaml").write_bytes(raw)
            (self.generated / "README.md").write_text("Independent demo proposal; validation not executed.\n")
            request_id = str(uuid.uuid4())
            self.requests.append(request_id)
            with (self.generated / "deployment_request.json").open("x") as stream:
                json.dump({
                    "schema_version": 1, "status": "pending_operator_review",
                    "scope": "supported_application_design_review",
                    "candidate": (reviewer.PIPELINE_REL / "generated/compose.yaml").as_posix(),
                    "validation": "not_executed", "deployment": "not_executed",
                    "candidate_sha256": hashlib.sha256(raw).hexdigest(),
                    "request_id": request_id, "requested_at_utc": "2026-12-22T11:00:00Z",
                }, stream)
        return run

    def execute(self, designs, approved=(IMAGE,), maximum=3):
        def review(root):
            argv = [str(self.generated / "compose.yaml"), "--request",
                    str(self.generated / "deployment_request.json"), "--publish", "--supervised-policy"]
            for image in approved:
                argv += ["--operator-reviewed-image", image]
            self.assertEqual(reviewer.main(argv, emit=False), 0)
        with contextlib.redirect_stdout(io.StringIO()):
            return run_demo_cycle(self.workspace, approved, maximum, self.design(designs), review)

    def archive(self, n):
        return self.pipeline / "iterations" / f"{n:03d}"

    def test_first_success(self):
        result = self.execute([config(**HTTPD_PROFILE)])
        self.assertEqual((result["attempts"], result["state"]), (1, "compatible_awaiting_operator"))
        self.assertFalse(result["execution_authorized"])
        self.assertEqual(workflow_status(self.workspace)["review_policy"], POLICY_ID)
        setup.require_compatible_cycle(self.workspace, workflow_status(self.workspace))

    def test_existing_review_returns_one_operator_report_without_reopening_designer(self):
        # Reuse the pre-existing review fixture, not a new designer path.
        import pipeline
        from types import SimpleNamespace
        from environment_pipeline.results import DOCUMENTARY_REPORT_DIR
        self.execute([config(**HTTPD_PROFILE)])
        original = (self.pipeline / "review_result.json").read_bytes()
        home = Path(self.temp.name) / "operator-home"
        home.mkdir(mode=0o700)
        stream = io.StringIO()
        with patch.object(Path, "home", return_value=home), \
                patch.object(pipeline, "run_designer") as designer, \
                contextlib.redirect_stdout(stream):
            code = pipeline.report_explicit_design(self.workspace, SimpleNamespace(
                health_profile=None, operator_reviewed_image=[]))
        report = json.loads(stream.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], "offline_review_passed")
        self.assertFalse(report["execution_authorized"])
        self.assertIsNone(report["input_id"])
        self.assertEqual(report["evaluation"]["evidence"]["candidate_sha256"],
                         workflow_status(self.workspace)["candidate_sha256"])
        self.assertEqual((home / DOCUMENTARY_REPORT_DIR / report["logging"]["file"]).read_bytes(),
                         stream.getvalue().encode("utf-8"))
        self.assertEqual((self.pipeline / "review_result.json").read_bytes(), original)
        designer.assert_not_called()

    def test_correction_uses_real_review_and_preserves_history(self):
        result = self.execute([config("incorrect"), config(**HTTPD_PROFILE)])
        self.assertEqual((result["attempts"], result["state"]), (2, "compatible_awaiting_operator"))
        self.assertIn("invalid_port", self.prompts[1])
        self.assertIn("NUOVA revisione", self.prompts[1])
        first = json.loads((self.archive(1) / "review_result.json").read_text())
        self.assertEqual(first["findings"][0]["code"], "invalid_port")
        self.assertEqual(first["request_id"], self.requests[0])
        last = json.loads((self.archive(2) / "review_result.json").read_text())
        self.assertEqual(last["request_id"], self.requests[1])
        self.assertEqual(last["findings"], [])
        self.assertEqual((self.pipeline / "review_result.json").read_bytes(),
                         (self.archive(2) / "review_result.json").read_bytes())
        setup.require_compatible_cycle(self.workspace, workflow_status(self.workspace))

    def test_three_distinct_failures_stop(self):
        result = self.execute([config("bad"), config("also-bad"), config("still-bad")])
        self.assertEqual((result["attempts"], result["state"]), (3, "attempt_limit"))
        self.assertEqual(len(self.prompts), 3)
        with self.assertRaises(ValueError):
            setup.require_compatible_cycle(self.workspace, workflow_status(self.workspace))

    def test_repeated_candidate_even_after_yaml_format_change(self):
        raw = yaml.safe_dump(config("bad")).encode()
        result = self.execute([raw, b"# only a comment changed\n" + raw])
        self.assertEqual((result["attempts"], result["state"]), (2, "repeated_candidate"))

    def test_invalid_yaml_can_be_corrected(self):
        result = self.execute([b"services: [", config()])
        self.assertEqual((result["attempts"], result["state"]), (2, "compatible_awaiting_operator"))
        self.assertIn("invalid_yaml", self.prompts[1])

    def test_missing_image_approval_stops(self):
        result = self.execute([config("bad")], approved=())
        self.assertEqual((result["attempts"], result["state"]), (1, "operator_review_required"))

    def test_forbidden_stops(self):
        result = self.execute([config(privileged=True)])
        self.assertEqual((result["attempts"], result["state"]), (1, "operator_review_required"))

    def test_no_request_stops(self):
        result = self.execute([None])
        self.assertEqual((result["attempts"], result["state"]), (1, "request_not_created"))

    def test_no_overwrite_experiment(self):
        self.execute([config()])
        first = (self.archive(1) / "review_result.json").read_bytes()
        with self.assertRaises(ValueError):
            self.execute([config("bad")])
        self.assertEqual((self.archive(1) / "review_result.json").read_bytes(), first)

    def test_archive_tampering_blocks_operational_gate(self):
        self.execute([config()])
        (self.archive(1) / "compose.yaml").write_text("changed")
        with self.assertRaises(ValueError):
            setup.require_compatible_cycle(self.workspace, workflow_status(self.workspace))

    def test_maximum_one(self):
        result = self.execute([config("bad")], maximum=1)
        self.assertEqual((result["attempts"], result["state"]), (1, "attempt_limit"))


class PrivilegeTests(unittest.TestCase):
    def test_docker_sudo_only_fixed_binary(self):
        with patch.object(runtime_checks.subprocess, "run") as call:
            call.return_value.stdout = "simulated"
            runtime_checks.docker_call(Path("/tmp"), "image", "inspect", DIGEST, docker_sudo=True)
        cmd = call.call_args.args[0]
        self.assertEqual(cmd[:5], ["/usr/bin/sudo", "-n", "-H", "--", "/usr/bin/docker"])
        self.assertFalse(call.call_args.kwargs.get("shell", False))

    def test_removed_demo_cannot_start_design(self):
        import pipeline
        with patch.object(pipeline, "run_demo_design_flow") as run, \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            pipeline.main(["--demo", "--design", "--product", "example:app", "--release", "1"])
        run.assert_not_called()

    def test_pipeline_rejects_sudo_in_design(self):
        import pipeline
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            pipeline.main(["--demo", "--design", "--docker-sudo"])

    def test_pipeline_never_forwards_operator_sudo(self):
        import pipeline
        with patch.object(pipeline.subprocess, "run") as run, \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            pipeline.main(["--workspace", "/tmp/example", "--docker-sudo"])
        run.assert_not_called()

    def test_cve_design_cannot_use_demo_cycle_limit(self):
        import pipeline
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            pipeline.main(["--cve", "CVE-2000-0001", "--design", "--max-attempts", "3"])

    def test_noninteractive_approval_is_not_granted_by_design(self):
        import pipeline
        with patch.object(pipeline.os, "geteuid", return_value=0), patch.object(pipeline.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                pipeline.run_designer(Path("/tmp"))
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
