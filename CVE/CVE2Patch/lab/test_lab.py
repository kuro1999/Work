import copy
import unittest
from lab import cases, safe_config, LabError, project

GRAFANA = {
    "name": "cve2patch-cve-2021-43798",
    "services": {"web": {"image": "vulhub/grafana:8.2.6",
                         "ports": [{"target": 3000, "published": "3000", "protocol": "tcp", "mode": "ingress"}]}},
    "networks": {"default": {"name": "cve2patch-cve-2021-43798_default"}}
}

class LabTests(unittest.TestCase):
    def test_manifest(self):
        rows = cases()
        self.assertEqual(len(rows), 20)
        self.assertEqual(sum(r["attack_vector"] == "NETWORK" for r in rows.values()), 18)
        self.assertEqual(rows["CVE-2021-4034"]["mode"], "manual_review")
        self.assertEqual(rows["CVE-2021-43798"]["expected_version"], "8.2.6")
        self.assertEqual(project(rows["CVE-2021-43798"]), GRAFANA["name"])

    def test_loopback_and_idempotence(self):
        c = safe_config(copy.deepcopy(GRAFANA))
        self.assertEqual(c["services"]["web"]["ports"][0]["host_ip"], "127.0.0.1")
        self.assertEqual(c, safe_config(copy.deepcopy(c)))

    def test_unsafe_options(self):
        for option in ({"privileged": True}, {"network_mode": "host"}, {"pid": "host"},
                       {"build": {"context": "."}}, {"cap_add": ["SYS_ADMIN"]},
                       {"volumes": [{"type": "bind", "source": "/", "target": "/host"}]},
                       {"use_api_socket": True}):
            with self.subTest(option=option), self.assertRaises(LabError):
                c = copy.deepcopy(GRAFANA)
                c["services"]["web"].update(option)
                safe_config(c)

    def test_external_volume(self):
        c = copy.deepcopy(GRAFANA)
        c["volumes"] = {"x": {"external": True, "name": "x"}}
        with self.assertRaises(LabError):
            safe_config(c)

    def test_custom_resource(self):
        c = copy.deepcopy(GRAFANA)
        c["networks"]["default"]["name"] = "unrelated"
        with self.assertRaises(LabError):
            safe_config(c)


# Offline tests: no Docker socket or network access required.
import hashlib
import json
import tempfile
from pathlib import Path
from unittest.mock import patch, Mock, MagicMock
import lab
import launcher_support as support

class LauncherV2Tests(unittest.TestCase):
    def test_platform(self):
        c = safe_config(copy.deepcopy(GRAFANA))
        self.assertEqual(lab.native_platform(c), "linux/amd64")
        self.assertEqual(c["services"]["web"]["pull_policy"], "never")
        c["services"]["web"]["platform"] = "linux/arm64"
        with self.assertRaises(LabError) as raised:
            lab.native_platform(c)
        self.assertEqual(raised.exception.state, "blocked_architecture")

    def test_native_image_uses_cache(self):
        info = {"id": "test", "platform": "linux/amd64", "repo_digests": []}
        with patch.object(support, "native_image", return_value=info), patch.object(support, "probe") as probe:
            self.assertEqual(support.ensure_image("test:1", "linux/amd64"), info)
            probe.assert_not_called()

    def test_no_architecture_variant(self):
        with patch.object(support, "native_image", return_value=None), patch.object(
            support, "probe", return_value=Mock(returncode=1, stdout="", stderr="no matching manifest for linux/amd64")
        ):
            with self.assertRaises(LabError) as raised:
                support.ensure_image("test:1", "linux/amd64")
            self.assertEqual(raised.exception.state, "blocked_architecture")

    def test_registry_failure_not_mislabeled(self):
        with patch.object(support, "native_image", return_value=None), patch.object(
            support, "probe", return_value=Mock(returncode=1, stdout="", stderr="connection timeout")
        ):
            with self.assertRaises(LabError) as raised:
                support.ensure_image("test:1", "linux/amd64")
            self.assertEqual(raised.exception.state, "image_pull_failed")

    def test_successful_pull_is_verified(self):
        info = {"id": "native", "platform": "linux/amd64", "repo_digests": []}
        with patch.object(support, "native_image", side_effect=[None, info]) as inspect, patch.object(
            support, "probe", return_value=Mock(returncode=0, stdout="", stderr="")
        ) as probe:
            self.assertEqual(support.ensure_image("test:1", "linux/amd64"), info)
            probe.assert_called_once_with("sudo", "docker", "pull", "--platform", "linux/amd64", "test:1")
            self.assertEqual(inspect.call_count, 2)

    def test_foreign_image_even_after_pull(self):
        with patch.object(support, "native_image", return_value=None), patch.object(
            support, "probe", side_effect=[Mock(returncode=0, stdout="", stderr=""),
                                          Mock(returncode=0, stdout="linux/arm64\n", stderr="")]
        ):
            with self.assertRaises(LabError) as raised:
                support.ensure_image("test:1", "linux/amd64")
            self.assertEqual(raised.exception.state, "blocked_architecture")

    def test_build_approval_and_tamper(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            file = path / "Dockerfile"
            file.write_text("FROM example/base:1\nRUN true\n")
            approval = {"test": {"service": "web", "dockerfile": "Dockerfile",
                                 "dockerfile_sha256": hashlib.sha256(file.read_bytes()).hexdigest(),
                                 "base_tag": "example/base:1", "base_digest": "sha256:" + "1"*64,
                                 "local_image": "local/test:1"}}
            original = {"services": {"web": {"build": {"context": temp, "dockerfile": "Dockerfile"}}}}
            c = copy.deepcopy(original)
            plans = support.reviewed_builds({"cve_id": "test"}, c, path, approval)
            self.assertNotIn("build", c["services"]["web"])
            self.assertEqual(c["services"]["web"]["image"], "local/test:1")
            self.assertTrue(plans[0]["dockerfile"].startswith("FROM example/base:1@sha256:"))
            self.assertEqual(file.read_text(), "FROM example/base:1\nRUN true\n")
            with self.assertRaises(LabError):
                support.reviewed_builds({"cve_id": "other"}, copy.deepcopy(original), path, approval)
            file.write_text("FROM example/base:2\n")
            with self.assertRaises(LabError):
                support.reviewed_builds({"cve_id": "test"}, copy.deepcopy(original), path, approval)

    def test_http_and_version_checks(self):
        for cve, body, stdout in (
            ("CVE-2021-43798", '{"version":"8.2.6","database":"ok"}', ""),
            ("CVE-2025-30208", "", "web-1 | VITE v6.2.2  ready in 124 ms"),
            ("CVE-2021-41773", "", "Server version: Apache/2.4.49 (Unix)"),
            ("CVE-2022-44268", "", "Version: ImageMagick 7.1.0-49 beta Q16-HDRI x86_64"),
        ):
            with self.subTest(cve=cve), patch.object(support, "http_probe", return_value=(200, body)):
                command = Mock(return_value=stdout)
                result = support.check_health(cases()[cve], command, attempts=1)
                self.assertEqual(result["state"], "ok")
                if cve != "CVE-2021-43798":
                    self.assertTrue(command.call_args.kwargs["merge_stderr"])
                    self.assertTrue(command.call_args.kwargs["noninteractive"])
                    self.assertEqual(command.call_args.kwargs["timeout"], 12)
                    if cve == "CVE-2021-41773":
                        self.assertEqual(command.call_args.args, ("exec", "-T", "--interactive=false", "apache", "httpd", "-v"))

    def test_wrong_version_and_unknown_health(self):
        with patch.object(support, "http_probe", return_value=(200, "")):
            self.assertEqual(support.check_health(cases()["CVE-2025-30208"],
                Mock(return_value="VITE v6.2.3 ready"), attempts=1)["state"], "failed")
        self.assertEqual(support.check_health(cases()["CVE-2019-15107"], None)["state"], "not_configured")
        row = dict(cases()["CVE-2025-30208"], health_url="http://example.org")
        with self.assertRaises(LabError):
            support.check_health(row, None, attempts=1)

    def test_curl_output_formats_and_timeout(self):
        with patch.object(support.subprocess, "run", return_value=Mock(returncode=0, stdout="200", stderr="")) as run:
            self.assertEqual(support.http_probe("http://127.0.0.1:8080/"), (200, ""))
            self.assertIn("--max-time", run.call_args.args[0])
            self.assertEqual(run.call_args.kwargs["timeout"], 7)
        with patch.object(support.subprocess, "run", return_value=Mock(returncode=0, stdout='{"version":"8.2.6"}\n200', stderr="")):
            self.assertEqual(support.http_probe("http://127.0.0.1:3000/api/health", True), (200, '{"version":"8.2.6"}'))
        with patch.object(support.subprocess, "run", side_effect=support.subprocess.TimeoutExpired("curl", 7)):
            with self.assertRaisesRegex(ValueError, "timed out"):
                support.http_probe("http://127.0.0.1:8080/")

    def test_version_timeout_is_visible_and_bounded(self):
        with patch.object(support, "http_probe", return_value=(200, "")):
            command = Mock(side_effect=LabError("Command timeout (12s)", "command_timeout"))
            result = support.check_health(cases()["CVE-2021-41773"], command)
            self.assertEqual(result["state"], "failed")
            self.assertEqual(result["http_status"], 200)
            self.assertIn("timeout", result["error"])
            self.assertEqual(command.call_count, 1)

    def test_capture_stderr_and_subprocess_timeout(self):
        import sys
        output = lab.run(sys.executable, "-c", "import sys; print('Apache test', file=sys.stderr)",
                         capture=True, merge_stderr=True, timeout=5)
        self.assertIn("Apache test", output)
        with self.assertRaises(LabError) as raised:
            lab.run(sys.executable, "-c", "import time; time.sleep(2)", capture=True, timeout=0.1)
        self.assertEqual(raised.exception.state, "command_timeout")

    def test_noninteractive_process_receives_eof(self):
        import sys
        output = lab.run(sys.executable, "-c", "import sys; print(repr(sys.stdin.read()))",
                         capture=True, timeout=3, close_stdin=True)
        self.assertEqual(output.strip(), "''")

    def test_preserve_v1_config_and_history(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(lab, "HOME", Path(temp)):
            row = cases()["CVE-2021-43798"]
            old = safe_config(copy.deepcopy(GRAFANA))
            modern = copy.deepcopy(old)
            lab.native_platform(modern)
            directory = lab.results(row)
            lab.write_json(directory / "compose.generated.json", old)
            lab.write_json(directory / "run.json", {"state": "old"})
            lab.store_config(row, modern, old)
            self.assertEqual(json.loads((directory / "compose.v1.json").read_text()), old)
            lab.record(row, {"state": "application_health_ok"})
            lab.record(row, {"state": "blocked_architecture"})
            self.assertEqual(len(list((directory / "history").glob("*.json"))), 3)
            self.assertEqual(json.loads((directory / "history" / "legacy-v1.json").read_text())["state"], "old")
            with self.assertRaises(LabError):
                lab.store_config(row, {"different": 1}, old)

    def test_failed_preflight_creates_audit(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(lab,"HOME",Path(temp)), patch.object(
            lab, "source", side_effect=LabError("manual", "review_required")
        ):
            row = cases()["CVE-2021-4034"]
            with self.assertRaises(LabError):
                lab.start(row)
            event = json.loads((lab.results(row) / "run.json").read_text())
            self.assertEqual(event["state"], "review_required")
            self.assertEqual(event["stage"], "preflight")

class ReviewedMountTests(unittest.TestCase):
    def fixture(self, path):
        file = path / "index.php"
        file.write_text("test file")
        approval = {"test": [{"service": "web", "source": "index.php",
            "target": "/var/www/html/index.php", "sha256": hashlib.sha256(file.read_bytes()).hexdigest()}]}
        config = copy.deepcopy(GRAFANA)
        config["services"]["web"]["volumes"] = [{"type": "bind", "source": str(file),
            "target": "/var/www/html/index.php", "bind": {"create_host_path": True}}]
        return file, approval, config

    def test_exact_mount_is_read_only(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            file, approval, config = self.fixture(path)
            evidence = []
            normalized = lab.safe_config(config, {"cve_id": "test"}, path, approval, evidence)
            mount = normalized["services"]["web"]["volumes"][0]
            self.assertTrue(mount["read_only"])
            self.assertFalse(mount["bind"]["create_host_path"])
            self.assertEqual(evidence[0]["sha256"], approval["test"][0]["sha256"])
            self.assertEqual(file.read_text(), "test file")

    def test_wrong_service_target_source_and_options_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            file, approval, original = self.fixture(path)
            for updates in ({"source": str(path)}, {"source": "/etc/passwd"}, {"target": "/tmp/index.php"},
                            {"bind": {"propagation": "rshared"}}, {"consistency": "cached"}):
                with self.subTest(updates=updates), self.assertRaises(LabError):
                    c = copy.deepcopy(original)
                    c["services"]["web"]["volumes"][0].update(updates)
                    lab.safe_config(c, {"cve_id": "test"}, path, approval)
            with self.assertRaises(LabError):
                lab.safe_config(copy.deepcopy(original), {"cve_id": "other"}, path, approval)
            with self.assertRaises(LabError):
                lab.safe_config(copy.deepcopy(original), {"cve_id": "test"}, path, {})

    def test_tampered_and_symlink_files_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            file, approval, original = self.fixture(path)
            file.write_text("modified")
            with self.assertRaises(LabError):
                lab.safe_config(copy.deepcopy(original), {"cve_id": "test"}, path, approval)
            file.unlink()
            substitute = path / "substitute.php"
            substitute.write_text("test file")
            file.symlink_to(substitute)
            with self.assertRaises(LabError):
                lab.safe_config(copy.deepcopy(original), {"cve_id": "test"}, path, approval)

class ActiveMQTests(unittest.TestCase):
    def fixture(self):
        row = cases()["CVE-2023-46604"]
        config = {"name": project(row), "services": {"activemq": {
            "image": "vulhub/activemq:5.17.3",
            "environment": {"OTHER_SETTING": "unchanged"},
            "ports": [{"published": "8161", "target": 8161}, {"published": "61616", "target": 61616}]
        }}}
        config = lab.safe_config(config)
        lab.native_platform(config)
        return row, config

    def test_scoped_runtime_option_preserves_other_settings(self):
        row, c = self.fixture()
        approval = lab.CONFIG["reviewed_runtime_options"]
        evidence = support.reviewed_runtime_options(row, c, approval)
        self.assertEqual(len(evidence), 1)
        self.assertEqual(c["services"]["activemq"]["environment"], {
            "OTHER_SETTING": "unchanged", "JAVA_TOOL_OPTIONS": "-XX:-UseContainerSupport"})
        self.assertEqual(c["services"]["activemq"]["ports"][0]["host_ip"], "127.0.0.1")
        self.assertEqual(c["services"]["activemq"]["pull_policy"], "never")
        self.assertEqual(support.reviewed_runtime_options(row, c, approval), evidence)
        other = copy.deepcopy(GRAFANA)
        self.assertEqual(support.reviewed_runtime_options(cases()["CVE-2021-43798"], other, approval), [])
        self.assertEqual(other, GRAFANA)

    def test_mismatched_runtime_option_refused(self):
        row, c = self.fixture()
        approval = lab.CONFIG["reviewed_runtime_options"]
        c["services"]["activemq"]["image"] = "vulhub/activemq:other"
        with self.assertRaises(LabError):
            support.reviewed_runtime_options(row, c, approval)
        row, c = self.fixture()
        c["services"]["activemq"]["environment"]["JAVA_TOOL_OPTIONS"] = "-XX:+UseContainerSupport"
        with self.assertRaises(LabError):
            support.reviewed_runtime_options(row, c, approval)
        bad = copy.deepcopy(approval)
        bad[row["cve_id"]]["environment"]["JAVA_TOOL_OPTIONS"] = "unreviewed"
        row, c = self.fixture()
        with self.assertRaises(LabError):
            support.reviewed_runtime_options(row, c, bad)

    def test_migrate_only_exact_prior_config(self):
        row, old = self.fixture()
        new = copy.deepcopy(old)
        support.reviewed_runtime_options(row, new, lab.CONFIG["reviewed_runtime_options"])
        with tempfile.TemporaryDirectory() as temp, patch.object(lab, "HOME", Path(temp)):
            directory = lab.results(row)
            path = directory / "compose.generated.json"
            lab.write_json(path, old)
            lab.store_config(row, new, None, old)
            self.assertEqual(json.loads(path.read_text()), new)
            self.assertEqual(json.loads((directory / "compose.v1.2.json").read_text()), old)
            lab.store_config(row, new, None, old)
            changed = copy.deepcopy(old)
            changed["services"]["activemq"]["ports"][0]["published"] = "9999"
            lab.write_json(path, changed)
            with self.assertRaises(LabError):
                lab.store_config(row, new, None, old)
            self.assertEqual(json.loads(path.read_text()), changed)

    def test_http_tcp_and_version(self):
        row, _ = self.fixture()
        command = Mock(return_value="INFO | Apache ActiveMQ 5.17.3 (localhost, ID:test) started")
        with patch.object(support, "http_probe", return_value=(401, "")), patch.object(
            support.socket, "create_connection", return_value=MagicMock()
        ) as tcp:
            result = support.check_health(row, command, attempts=1)
        self.assertEqual(result["state"], "ok")
        self.assertEqual(result["observed_version"], "5.17.3")
        self.assertEqual(result["tcp"]["state"], "reachable")
        tcp.assert_called_once_with(("127.0.0.1", 61616), timeout=3)
        self.assertEqual(command.call_args.args, ("logs", "--no-color", "--tail", "200", "activemq"))

    def test_reject_bad_http_tcp_and_version(self):
        row, _ = self.fixture()
        for status, exception, logs in [
            (500, None, "Apache ActiveMQ 5.17.3 (localhost, ID:test) started"),
            (401, ConnectionRefusedError("broker unavailable"), ""),
            (401, None, "Apache ActiveMQ 5.17.4 (localhost, ID:test) started"),
            (401, None, "Apache ActiveMQ 5.17.3 (localhost, ID:test) is starting"),
        ]:
            with self.subTest(status=status, exception=exception, logs=logs), patch.object(
                support, "http_probe", return_value=(status, "")
            ), patch.object(support.socket, "create_connection",
                return_value=MagicMock(), side_effect=exception):
                result = support.check_health(row, Mock(return_value=logs), attempts=1)
                self.assertEqual(result["state"], "failed")


if __name__ == "__main__":
    unittest.main()
