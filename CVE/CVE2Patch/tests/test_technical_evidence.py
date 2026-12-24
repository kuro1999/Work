"""Static collection, offline evidence broker and reviewed non-root profile regression."""
import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import uuid

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "environment_pipeline"))

import compose_review as review
import image_inspector as inspector
import supervised_setup as setup
from demo_policy import assess_demo
from environment_pipeline.evidence_workflow import EvidenceWorkflow
from environment_pipeline.repair_loop import run_demo_cycle
from operator_workflow import workflow_status

IMAGE = "docker.io/library/redis:example"
ID = "sha256:" + "b" * 64
PIN = "redis@sha256:" + "a" * 64
CANON_PIN = "docker.io/library/" + PIN
CID = "c" * 64
ENTRY = "#!/bin/sh\nexec redis-server\n"


def image_record(volumes=None):
    return {"Id": ID, "RepoDigests": [PIN], "Os": "linux", "Architecture": "amd64",
            "Config": {"User": "", "Volumes": volumes, "ExposedPorts": {"6379/tcp": {}},
                       "WorkingDir": "/data", "Entrypoint": ["docker-entrypoint.sh"],
                       "Cmd": ["redis-server"], "Env": ["DO_NOT_PUBLISH=secret"]}}


def archive(name, data, kind=tarfile.REGTYPE):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        info = tarfile.TarInfo(name)
        info.type = kind
        if kind == tarfile.REGTYPE:
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        else:
            info.linkname = "/etc/shadow"
            tar.addfile(info)
    return out.getvalue()


class FakeInspector:
    def __init__(self):
        self.calls = []
        self.record = image_record()
        self.fail_users = False

    def __call__(self, *args):
        self.calls.append(args)
        if args[:2] == ("image", "inspect"):
            return inspector.json_bytes([self.record])
        if args[0] == "create":
            return CID.encode()
        if args[0] == "rm":
            return CID.encode()
        if args[0] == "cp":
            path = args[1].split(":", 1)[1]
            if path == "/etc/passwd":
                if self.fail_users:
                    raise ValueError("failed")
                return archive("passwd", b"root:x:0:0:root:/root:/bin/sh\nredis:x:999:999::/data:/bin/false\n")
            if path == "/etc/group":
                return archive("group", b"root:x:0:\nredis:x:999:\n")
            if path == "/usr/local/bin/docker-entrypoint.sh":
                return archive("docker-entrypoint.sh", ENTRY.encode())
        raise AssertionError(args)


def bundle():
    return inspector.collect(IMAGE, inspector.KINDS, "redis", False, FakeInspector())


def candidate(**changes):
    return {"services": {"cache": {"image": IMAGE, "ports": ["127.0.0.1:16379:6379"],
                                    "user": "999:999", "read_only": True, "cap_drop": ["ALL"],
                                    "security_opt": ["no-new-privileges:true"], **changes}}}


class InspectorTests(unittest.TestCase):
    def test_metadata_only_never_creates_container_and_excludes_env(self):
        docker = FakeInspector()
        data = inspector.collect(IMAGE, [], None, False, docker)
        self.assertEqual(docker.calls, [("image", "inspect", IMAGE)])
        self.assertEqual(data["metadata"]["volumes"], [])
        self.assertNotIn("secret", json.dumps(data))

    def test_optional_empty_config_maps_can_be_omitted(self):
        record = image_record()
        del record["Config"]["Volumes"]
        del record["Config"]["ExposedPorts"]
        inspected = inspector.metadata_from_inspect(inspector.json_bytes([record]), IMAGE)
        self.assertEqual(inspected["volumes"], [])
        self.assertEqual(inspected["exposed_ports"], [])

    def test_preapproved_static_reads_never_start_and_cleanup(self):
        docker = FakeInspector()
        data = inspector.collect(IMAGE, inspector.KINDS, "redis", False, docker)
        self.assertEqual(data["approved_user"], "999:999")
        self.assertEqual(data["metadata"]["repo_digests"], [CANON_PIN])
        self.assertEqual(data["evidence"]["inspect_entrypoint"]["text"], ENTRY)
        self.assertEqual(docker.calls[-1], ("rm", "--volumes", CID))
        self.assertIn("--pull", docker.calls[1])
        self.assertEqual(docker.calls[1][-1], ID)
        self.assertFalse(any(c[0] in ("start", "run", "exec", "pull") for c in docker.calls))

    def test_implicit_volumes_block_container_creation(self):
        docker = FakeInspector()
        docker.record = image_record({"/data": {}})
        with self.assertRaises(ValueError):
            inspector.collect(IMAGE, inspector.KINDS, "redis", False, docker)
        self.assertEqual(len(docker.calls), 1)

    def test_failed_static_read_still_removes_container(self):
        docker = FakeInspector()
        docker.fail_users = True
        with self.assertRaises(ValueError):
            inspector.collect(IMAGE, inspector.KINDS, "redis", False, docker)
        self.assertEqual(docker.calls[-1], ("rm", "--volumes", CID))

    def test_tar_symlink_traversal_and_oversize_rejected(self):
        for raw in (archive("passwd", b"", tarfile.SYMTYPE),
                    archive("../passwd", b"x"),
                    archive("passwd", b"x" * (inspector.MAX_FILE + 1))):
            with self.subTest(raw_len=len(raw)), self.assertRaises(ValueError):
                inspector.regular_tar_file(raw, "passwd")

    def test_user_approval_not_invented_or_root(self):
        for user in ("root", "missing"):
            with self.subTest(user=user), self.assertRaises(ValueError):
                inspector.collect(IMAGE, inspector.KINDS, user, False, FakeInspector())
        with self.assertRaises(ValueError):
            inspector.collect(IMAGE, [], "redis", False, FakeInspector())

    def test_tampered_entrypoint_hash_rejected(self):
        b = bundle()
        b["evidence"]["inspect_entrypoint"]["text"] += "changed"
        with self.assertRaises(ValueError):
            inspector.validate_bundle(b)

    def test_bundle_in_workspace_or_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            work = root / "work"
            work.mkdir()
            inside = work / "b.json"
            inside.write_bytes(inspector.json_bytes(bundle()))
            with self.assertRaises(ValueError):
                inspector.load_bundle(inside, work)
            link = root / "link.json"
            link.symlink_to(inside)
            with self.assertRaises(ValueError):
                inspector.load_bundle(link, work)

    def test_bounded_call_rejects_oversize(self):
        self.assertEqual(inspector.bounded_call([sys.executable], "-c", "print('x')", limit=10), b"x\n")
        with self.assertRaises(ValueError):
            inspector.bounded_call([sys.executable], "-c", "print('x'*200)", limit=10)


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.bundle = bundle()

    def findings(self, config, b=None):
        return assess_demo(config, [IMAGE], review.local_port, image_evidence=b or self.bundle)[0]

    def test_nonroot_generic_policy_and_runtime(self):
        self.assertEqual(self.findings(candidate()), [])
        with patch.object(setup, "review_health_profile", return_value="schema_and_bindings_ok"):
            _, _, runtime = setup.prepare_config(yaml.safe_dump(candidate()).encode(), PIN, {},
                                                  image_evidence=self.bundle)
        s = runtime["services"]["cache"]
        self.assertEqual(s["user"], "999:999")
        self.assertNotIn("command", s)
        self.assertNotIn("tmpfs", s)
        self.assertEqual(s["cap_drop"], ["ALL"])

    def test_without_bundle_legacy_policy_does_not_authorize_generic_user(self):
        self.assertTrue(assess_demo(candidate(), [IMAGE], review.local_port)[0])

    def test_root_unapproved_writable_custom_command_and_mount_rejected(self):
        for change in ({"user": "0:0"}, {"user": "1000:1000"}, {"read_only": False},
                       {"cap_drop": []}, {"security_opt": []}, {"command": ["arbitrary"]},
                       {"tmpfs": ["/tmp"]}, {"volumes": ["/:/host"]}):
            with self.subTest(change=change):
                self.assertTrue(self.findings(candidate(**change)))

    def test_explicit_writable_approval_does_not_allow_arbitrary_mount(self):
        self.bundle["allow_writable_rootfs"] = True
        self.assertEqual(self.findings(candidate(read_only=False)), [])
        self.assertTrue(self.findings(candidate(read_only=False, volumes=["/:/host"])))

    def test_digest_must_match_evidence(self):
        with self.assertRaises(ValueError):
            setup.prepare_config(yaml.safe_dump(candidate()).encode(), "redis@sha256:" + "d"*64, {},
                                 image_evidence=self.bundle)

    def test_implicit_volumes_block_policy_even_without_mount_in_compose(self):
        self.bundle["metadata"]["volumes"] = ["/data"]
        self.assertTrue(self.findings(candidate()))

    def test_runtime_corroborates_user_defaults_mounts_and_capabilities(self):
        with patch.object(setup, "review_health_profile", return_value="schema_and_bindings_ok"):
            _, _, runtime = setup.prepare_config(yaml.safe_dump(candidate()).encode(), PIN, {},
                                                  image_evidence=self.bundle)
        value = {"Image": ID, "State": {"Running": True}, "Mounts": [],
                 "Config": {"Labels": {"com.docker.compose.project": "demo",
                                       "com.docker.compose.service": "cache"},
                            "User": "999:999", "Cmd": ["redis-server"],
                            "Entrypoint": ["docker-entrypoint.sh"]},
                 "HostConfig": {"ReadonlyRootfs": True, "Privileged": False, "CapDrop": ["ALL"],
                                "SecurityOpt": ["no-new-privileges:true"]},
                 "NetworkSettings": {"Ports": {"6379/tcp": [{"HostIp": "127.0.0.1", "HostPort": "16379"}]}}}
        def verify(v):
            return setup.verify_container(lambda *a: json.dumps([v]), lambda *a: CID,
                                          "cache", runtime, ID, "demo",
                                          image_metadata=self.bundle["metadata"])
        self.assertEqual(verify(value), CID)
        for key, update in (("Mounts", [{"Type": "volume", "Destination": "/data"}]),
                            ("Config", {**value["Config"], "User": "0:0"}),
                            ("Config", {**value["Config"], "Cmd": ["other"]}),
                            ("HostConfig", {**value["HostConfig"], "Privileged": True}),
                            ("HostConfig", {**value["HostConfig"], "CapAdd": ["SETUID"]})):
            with self.subTest(key=key), self.assertRaises(ValueError):
                verify({**value, key: update})


class BrokerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.workspace = self.root / "CVE2Patch-agent-test.Abcd1234"
        self.pipeline = self.workspace / review.PIPELINE_REL
        self.generated = self.pipeline / "generated"
        self.generated.mkdir(parents=True)
        self.bundle = bundle()
        self.bundle_path = self.root / "bundle.json"
        self.bundle_path.write_bytes(inspector.json_bytes(self.bundle))
        self.hash = inspector.digest(self.bundle_path.read_bytes())
        self.prompts = []

    def req(self, **changes):
        request = {"request_type": "inspect_entrypoint", "image": IMAGE, "reason": "check startup"}
        request.update(changes)
        (self.generated / "evidence_request.json").write_text(json.dumps(request))

    def propose(self, config=None):
        raw = yaml.safe_dump(config or candidate()).encode()
        (self.generated / "compose.yaml").write_bytes(raw)
        (self.generated / "README.md").write_text("Validation not executed.")
        (self.generated / "deployment_request.json").write_text(json.dumps({
            "schema_version": 1, "status": "pending_operator_review",
            "scope": "supported_application_design_review",
            "candidate": (review.PIPELINE_REL / "generated/compose.yaml").as_posix(),
            "validation": "not_executed", "deployment": "not_executed",
            "candidate_sha256": hashlib.sha256(raw).hexdigest(),
            "request_id": str(uuid.uuid4()), "requested_at_utc": "2026-12-22T11:00:00Z"}))

    def run_broker(self, actions, maximum=3):
        actions = iter(actions)
        def designer(root, prompt):
            self.prompts.append(prompt)
            next(actions)()
        broker = EvidenceWorkflow(self.workspace, self.bundle, self.hash, designer, maximum=maximum)
        def offline(root):
            self.assertEqual(review.main([str(self.generated / "compose.yaml"),
                "--request", str(self.generated / "deployment_request.json"),
                "--publish", "--supervised-policy", "--operator-reviewed-image", IMAGE,
                "--image-evidence", str(self.bundle_path)], emit=False), 0)
        with contextlib.redirect_stdout(io.StringIO()):
            result = run_demo_cycle(self.workspace, [IMAGE], 3, broker, offline,
                                    image_evidence=self.bundle)
        broker.finish()
        return result

    def test_evidence_disclosed_only_on_request_and_real_review(self):
        result = self.run_broker([self.req, self.propose])
        self.assertEqual((result["state"], result["attempts"]), ("compatible_awaiting_operator", 1))
        self.assertEqual(len(self.prompts), 2)
        self.assertNotIn("exec redis-server", self.prompts[0])
        self.assertIn("exec redis-server", self.prompts[1])
        archive = self.pipeline / "technical_evidence" / "001"
        self.assertTrue((archive / "evidence_request.json").is_file())
        self.assertTrue((archive / "evidence_result.json").is_file())
        self.assertEqual(workflow_status(self.workspace)["image_evidence_sha256"], self.hash)
        self.assertFalse((self.generated / "evidence_request.json").exists())

    def test_gathering_and_structural_attempts_separate(self):
        result = self.run_broker([self.req, lambda: self.propose(candidate(ports=["bad"])), self.propose])
        self.assertEqual((result["state"], result["attempts"]), ("compatible_awaiting_operator", 2))
        self.assertEqual(len(self.prompts), 3)
        self.assertIn("invalid_port", self.prompts[2])

    def test_invalid_request_never_reviewed(self):
        result = self.run_broker([lambda: self.req(command="arbitrary")])
        self.assertEqual(result["state"], "evidence_request_invalid")
        self.assertFalse((self.pipeline / "review_result.json").exists())

    def test_repeated_request_stops(self):
        result = self.run_broker([self.req, self.req])
        self.assertEqual(result["state"], "evidence_request_repeated")

    def test_configured_evidence_budget_stops(self):
        result = self.run_broker([self.req, lambda: self.req(request_type="inspect_users")], maximum=1)
        self.assertEqual(result["state"], "evidence_limit")

    def test_wrong_image_stops(self):
        result = self.run_broker([lambda: self.req(image="httpd:example")])
        self.assertEqual(result["state"], "evidence_request_invalid")

    def test_unavailable_evidence_stops(self):
        del self.bundle["evidence"]["inspect_entrypoint"]
        result = self.run_broker([self.req])
        self.assertEqual(result["state"], "operator_evidence_required")

    def test_concurrent_deployment_and_evidence_request_stops(self):
        def both():
            self.propose()
            self.req()
        result = self.run_broker([both])
        self.assertEqual(result["state"], "evidence_request_invalid")
        self.assertFalse((self.pipeline / "review_result.json").exists())

    def test_project_approval_mismatch(self):
        import argparse
        import pipeline
        self.second()
        args = argparse.Namespace(operator_reviewed_image=[IMAGE], health_profile=None,
                                  image_evidence=self.bundle_path, additional_image_evidence=[self.path],
                                  max_attempts=3, max_evidence_requests=2)
        with patch.object(pipeline, "run_designer") as design, self.assertRaises(ValueError):
            pipeline.run_demo_design_flow(self.workspace, args)
        design.assert_not_called()

    def test_offline_one_image_two_services(self):
        import argparse
        import pipeline
        app = candidate()["services"]["cache"]
        dep = dict(app)
        dep.pop("ports")
        config = {"services": {"app": dict(app, depends_on=["dep"]), "dep": dep}}
        args = argparse.Namespace(operator_reviewed_image=[IMAGE], health_profile=None,
                                  image_evidence=self.bundle_path, additional_image_evidence=None,
                                  offline_project=True, max_attempts=3, max_evidence_requests=2)
        with patch.object(pipeline, "run_designer", side_effect=lambda *a: self.propose(config)):
            result = pipeline.run_demo_design_flow(self.workspace, args)
        self.assertEqual(result["state"], "offline_review_passed")
        self.assertFalse(result["execution_authorized"])

    def test_account_filter(self):
        rows = "root:x:0:1::/:/bin/sh\napp:x:241:0::/:/bin/sh\nother:x:33:4::/:/bin/sh"
        self.assertEqual(inspector.account_records(rows, "root:x:0:\ng:x:1:"),
                         [{"name": "app", "user": "241:0"}])
        self.assertEqual(inspector.account_records(rows, "g:x:1:"), [])

    def test_group_requires_matching_explicit_approval(self):
        class GroupImage(FakeInspector):
            def __call__(self, *args):
                if args[0] == "cp" and args[1].endswith(":/etc/passwd"):
                    return archive("passwd", b"app:x:241:0::/:/bin/sh\n")
                return super().__call__(*args)

        args = (IMAGE, ["inspect_users"], "app", False, GroupImage())
        with self.assertRaises(ValueError):
            inspector.collect(*args)
        data = inspector.collect(*args, allow_root_group=True)
        self.assertEqual(data["approved_user"], "241:0")
        for value in (False, 1, None):
            with self.assertRaises(ValueError):
                inspector.validate_bundle(dict(data, allow_root_group=value))
        del data["allow_root_group"]
        with self.assertRaises(ValueError):
            inspector.validate_bundle(data)
        data["schema"] = inspector.SCHEMA
        with self.assertRaises(ValueError):
            inspector.validate_bundle(data)
        with self.assertRaises(ValueError):
            inspector.collect(IMAGE, inspector.KINDS, "redis", False, FakeInspector(), allow_root_group=True)

    def test_root_script_read(self):
        class RootImage(FakeInspector):
            def __call__(self, *args):
                if args[0] == "cp" and args[1].endswith(":/start.sh"):
                    return archive("start.sh", ENTRY.encode())
                return super().__call__(*args)
        docker = RootImage()
        docker.record["Config"]["Entrypoint"] = ["/start.sh"]
        data = inspector.collect(IMAGE, ["inspect_entrypoint"], None, False, docker)
        self.assertEqual(data["evidence"]["inspect_entrypoint"]["path"], "/start.sh")
        for path in ("/../secrets", "//start", "/etc/passwd", "/a/b", "/.", "/"):
            self.assertEqual(inspector.entrypoint_paths({"entrypoint": [path]}), [])

    def second(self):
        b = bundle()
        b["metadata"].update(image="docker.io/library/httpd:example",
                             image_id="sha256:" + "1" * 64,
                             repo_digests=["docker.io/library/httpd@sha256:" + "2" * 64])
        b["evidence"]["inspect_users"]["users"][0]["user"] = "33:33"
        b["approved_user"] = "33:33"
        self.other = b["metadata"]["image"]
        self.path = self.root / "other.json"
        self.path.write_bytes(inspector.json_bytes(b))
        return b

    def test_duplicate_image(self):
        with self.assertRaises(ValueError):
            EvidenceWorkflow.from_paths(self.workspace, [self.bundle_path] * 2, None)

    def test_platform_mismatch(self):
        b = self.second()
        b["metadata"]["architecture"] = "arm64"
        self.path.write_bytes(inspector.json_bytes(b))
        with self.assertRaises(ValueError):
            EvidenceWorkflow.from_paths(self.workspace, [self.bundle_path, self.path], None)

    def test_budget_global(self):
        self.second()
        actions = iter([self.req, lambda: self.req(image=self.other)])
        broker = EvidenceWorkflow.from_paths(self.workspace, [self.path, self.bundle_path],
                                             lambda *args: next(actions)(), maximum=1)
        self.assertEqual(broker(self.workspace, ""), "evidence_limit")
        self.assertEqual(len(broker.records), 1)

    def test_review_topology(self):
        from environment_pipeline.demo_policy import assess_project
        evidence = {IMAGE: self.bundle}
        web = candidate()["services"]["cache"]
        dep = dict(web)
        dep.pop("ports")
        def codes(a, b):
            return {f["code"] for f in assess_project({"services": {"app": a, "db": b}},
                                                       evidence, review.local_port)}
        app = dict(web, depends_on=["db"])
        self.assertFalse(codes(app, dep))
        self.assertIn("dependency_invalid", codes(dict(web, depends_on=["missing"]), dep))
        self.assertIn("dependency_cycle", codes(app, dict(dep, depends_on=["app"])))
        self.assertIn("unrelated_service", codes(web, dep))
        self.assertIn("public_service", codes(app, web))
        self.assertIn("image_not_reviewed", codes(app, dict(dep, image="other:example")))
        self.assertIn("reviewed_nonroot_profile", codes(app, dict(dep, user="0:0")))
        self.assertIn("privileged", codes(app, dict(dep, privileged=True)))

    def test_project_real_review_with_simulated_designer(self):
        import argparse
        import pipeline
        self.second()
        web = candidate(image=self.other, user="33:33")["services"]["cache"]
        dep = candidate()["services"]["cache"]
        dep.pop("ports")
        config = {"services": {"web": dict(web, depends_on=["cache"]), "cache": dep}}
        actions = iter([lambda: self.req(request_type="inspect_users"),
                        lambda: self.req(request_type="inspect_users", image=self.other),
                        lambda: self.propose({"services": {"web": web, "cache": dep}}),
                        lambda: self.propose(config)])
        def designer(root, prompt):
            self.prompts.append(prompt)
            next(actions)()
        args = argparse.Namespace(operator_reviewed_image=[IMAGE, self.other], health_profile=None,
                                  image_evidence=self.bundle_path, additional_image_evidence=[self.path],
                                  max_attempts=3, max_evidence_requests=2)
        with patch.object(pipeline, "run_designer", side_effect=designer), contextlib.redirect_stdout(io.StringIO()):
            result = pipeline.run_demo_design_flow(self.workspace, args)
        self.assertEqual(result["state"], "offline_review_passed")
        self.assertEqual(result["attempts"], 2)
        self.assertFalse(result["execution_authorized"])
        self.assertIn("unrelated_service", self.prompts[-1])
        history = self.pipeline / "technical_evidence"
        for index, expected in (("001", "999:999"), ("002", "33:33")):
            item = json.loads((history / index / "evidence_result.json").read_bytes())
            self.assertEqual(item["data"]["users"][0]["user"], expected)
        self.assertEqual(len(json.loads((history / "summary.json").read_bytes())["published"]), 2)

    def test_pipeline_wires_real_offline_review_and_broker(self):
        import argparse
        import pipeline
        actions = iter([self.req, self.propose])
        def designer(root, prompt):
            self.prompts.append(prompt)
            next(actions)()
        args = argparse.Namespace(operator_reviewed_image=[IMAGE], health_profile=None,
                                  image_evidence=self.bundle_path, max_attempts=3,
                                  max_evidence_requests=2)
        with patch.object(pipeline, "run_designer", side_effect=designer), contextlib.redirect_stdout(io.StringIO()):
            result = pipeline.run_demo_design_flow(self.workspace, args)
        self.assertEqual(result["state"], "compatible_awaiting_operator")
        self.assertEqual(len(self.prompts), 2)
        self.assertEqual(workflow_status(self.workspace)["image_evidence_sha256"], self.hash)

    def test_setup_publishes_technical_hash_and_rechecks_inspected_identity(self):
        self.run_broker([self.propose])
        approved = self.root / "approved.yaml"
        approved.write_bytes((self.generated / "compose.yaml").read_bytes())
        profile = self.root / "profile.json"
        profile.write_text(json.dumps({"attempts": 2, "readiness": [{"kind": "redis_ping", "port": 16379}],
            "versions": [{"probe": "redis", "pattern": "v=([0-9.]+)", "expected": "8.12.2"}]}))
        receipt = self.root / "receipt.json"
        calls = []
        def factory(directory):
            def call(*args, **kwargs):
                calls.append(args)
                if args[:2] == ("image", "inspect"):
                    return json.dumps([image_record()])
                if args[:2] == ("container", "inspect"):
                    project = next(x[x.index("--project-name") + 1] for x in calls if "--project-name" in x)
                    return json.dumps([{"Image": ID, "State": {"Running": True}, "Mounts": [],
                         "Config": {"Labels": {"com.docker.compose.project": project,
                                               "com.docker.compose.service": "cache"},
                                    "User": "999:999", "Cmd": ["redis-server"],
                                    "Entrypoint": ["docker-entrypoint.sh"]},
                         "HostConfig": {"ReadonlyRootfs": True, "Privileged": False, "CapDrop": ["ALL"],
                                        "SecurityOpt": ["no-new-privileges:true"]},
                         "NetworkSettings": {"Ports": {"6379/tcp": [{"HostIp": "127.0.0.1", "HostPort": "16379"}]}}}])
                if "ps" in args:
                    return CID
                if "up" in args or "down" in args or "exec" in args:
                    return ""
                raise AssertionError(args)
            return call
        def health(p, compose):
            compose("exec", "-T", "--interactive=false", "redis", "redis-server", "--version")
            return {"state": "ok", "attempts": 1, "checks": [{"kind": "redis_ping", "port": 16379},
                    {"kind": "version", "probe": "redis", "observed": "8.12.2"}]}
        result = setup.run_setup(self.workspace, approved, PIN, profile, receipt,
                                 call_factory=factory, health_runner=health,
                                 image_evidence_path=self.bundle_path)
        self.assertEqual(result["state"], "application_health_ok")
        self.assertEqual(result["supervised_setup"]["image_evidence_sha256"], self.hash)
        published = json.loads((self.pipeline / "deployment_result.json").read_text())
        self.assertEqual(published["supervised_setup"]["image_evidence_sha256"], self.hash)
        self.assertTrue(any("down" in x for x in calls))
        self.assertTrue(any(x[-3:] == ("cache", "redis-server", "--version") for x in calls))

    def test_setup_requires_same_external_bundle_before_docker(self):
        self.run_broker([self.propose])
        approved = self.root / "approved.yaml"
        approved.write_bytes((self.generated / "compose.yaml").read_bytes())
        profile = self.root / "profile.json"
        profile.write_text("{}")
        receipt = self.root / "receipt.json"
        def no_docker(*args):
            self.fail("Docker must not be accessed")
        for path in (None, self.bundle_path):
            if path is not None:
                self.bundle["allow_writable_rootfs"] = True
                self.bundle_path.write_bytes(inspector.json_bytes(self.bundle))
            with self.subTest(path=path), self.assertRaises(ValueError):
                setup.run_setup(self.workspace, approved, PIN, profile, receipt,
                                call_factory=no_docker, health_runner=lambda *a: None,
                                image_evidence_path=path)
            self.assertFalse(receipt.exists())


if __name__ == "__main__":
    unittest.main()
