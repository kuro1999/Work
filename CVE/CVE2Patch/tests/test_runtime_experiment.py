"""Offline regression and state-machine tests; never touch Docker or OpenCode."""
import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

import yaml

import pipeline
from environment_pipeline import experiment_workflow as exp
from environment_pipeline.design_hypothesis import validate_hypothesis
from environment_pipeline.image_inspector import json_bytes, digest
from environment_pipeline.compose_review import PIPELINE_REL
from tests.fixtures import bundle, candidate, image_record, IMAGE, PIN, ID, CID
from environment_pipeline import runtime_checks, supervised_setup as setup


def hypothesis(refs=None, resources=None):
    return {"schema_version": 1, "state": "candidate_ready",
            "evidence_refs": ["image_metadata"] if refs is None else refs,
            "assumptions": ["The default service may start under the profile."],
            "runtime_uncertainties": ["Readiness has not been tested."],
            "expected_readiness": ["Local service response"],
            "required_resources": ["nonroot_user", "readonly_rootfs"] if resources is None else resources,
            "runtime_validation": "not_executed"}


class FakeBackend:
    backend_id = exp.BACKEND

    def __init__(self, mode="readiness_failed"):
        self.mode = mode
        self.calls = []
        self.revokes = 0

    def revoke(self):
        self.revokes += 1

    def execute(self, plan, target):
        self.calls.append(plan)
        ok = self.mode == "ok"
        return {"category": "runtime_validated" if ok else self.mode,
                "stage": "complete" if ok else "readiness",
                "cleanup": "failed" if self.mode == "cleanup_failed" else "removed",
                "service": None if ok else plan[2],
                "runtime_sha256": digest(yaml.safe_dump(plan[0], sort_keys=True).encode())}


class ExperimentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.exp = self.root / "experiment"
        self.bundle = self.root / "bundle.json"
        self.bundle.write_bytes(json_bytes(bundle()))
        self.profile = self.root / "health.json"
        self.profile.write_text(json.dumps({"attempts": 2, "readiness": [{"kind": "redis_ping", "port": 16379}],
            "versions": [{"probe": "redis", "pattern": "v=([0-9.]+)", "expected": "8.12.2"}]}))
        self.prompts = []
        self.workspaces = []
        self.actions = []
        self.backend = FakeBackend()
        self.api = SimpleNamespace(prepare_environment=self.prepare, run_designer=self.designer,
                                   run_demo_design_flow=pipeline.run_demo_design_flow)

    def prepare(self, **kw):
        self.assertTrue(kw["demo"])
        self.assertIsNone(kw["case_id"])
        w = self.root / ("CVE2Patch-agent-test." + uuid.uuid4().hex)
        (w / PIPELINE_REL / "generated").mkdir(parents=True)
        self.workspaces.append(w)
        return SimpleNamespace(workspace=w)

    def designer(self, w, prompt, **kw):
        self.prompts.append(prompt)
        self.assertEqual(kw["timeout"], 600)
        action = self.actions.pop(0)
        if action == "entrypoint":
            (w / PIPELINE_REL / "generated/evidence_request.json").write_text(json.dumps({
                "request_type": "inspect_entrypoint", "image": IMAGE, "reason": "runtime uncertainty"}))
            return
        config, declaration = action
        g = w / PIPELINE_REL / "generated"
        raw = yaml.safe_dump(config).encode()
        (g / "compose.yaml").write_bytes(raw)
        (g / "README.md").write_text("Candidate only. Runtime not executed.")
        if declaration is not None:
            (g / "design_hypothesis.json").write_bytes(json_bytes(declaration))
        (g / "deployment_request.json").write_text(json.dumps({
            "schema_version": 1, "status": "pending_operator_review",
            "scope": "supported_application_design_review",
            "candidate": (PIPELINE_REL / "generated/compose.yaml").as_posix(),
            "validation": "not_executed", "deployment": "not_executed",
            "candidate_sha256": hashlib.sha256(raw).hexdigest(),
            "request_id": str(uuid.uuid4()), "requested_at_utc": "2026-12-22T11:00:00Z"}))

    def initial(self, actions=None, **options):
        self.actions = list(actions if actions is not None else [(candidate(), hypothesis())])
        args = SimpleNamespace(image_evidence=self.bundle, operator_reviewed_image=[IMAGE],
                               product="redis:redis", release="8.12.2", max_attempts=3,
                               max_evidence_requests=3, max_runtime_attempts=3, max_agent_sessions=10)
        for k, v in options.items():
            setattr(args, k, v)
        exp.create(self.exp, args)
        with exp.Store(self.exp) as store, contextlib.redirect_stdout(io.StringIO()):
            exp.design(store, self.api, revoke=lambda: None)
            state = copy.deepcopy(store.state)
        return state

    def approve(self, **changes):
        with exp.Store(self.exp) as store, contextlib.redirect_stdout(io.StringIO()):
            src = Path(store.state["workspace"]) / PIPELINE_REL / "generated/compose.yaml"
            approved = self.root / ("approved-" + uuid.uuid4().hex + ".yaml")
            approved.write_bytes(src.read_bytes())
            args = SimpleNamespace(approved_compose=approved, image_digest=PIN,
                                   health_profile=self.profile, docker_sudo=True)
            for k, v in changes.items():
                setattr(args, k, v)
            exp.execute(store, self.api, args, backend=self.backend)
            return copy.deepcopy(store.state)

    def state(self):
        with exp.Store(self.exp) as s:
            return copy.deepcopy(s.state)

    def linked_inputs(self, multi=False, **changes):
        from environment_pipeline.prepare_environment_input import INPUT_REL, GENERATED_REL
        from environment_pipeline.requirements import analyze
        from tests.test_requirements import service
        source = self.root / ("CVE2Patch-agent-test." + uuid.uuid4().hex)
        (source / GENERATED_REL).mkdir(parents=True)
        (source / INPUT_REL).write_text("Maintained demo")
        app = dict(service(), **changes)
        services = {"cache": app}
        if multi:
            app["depends_on"] = ["db"]
            services["db"] = service()
        doc = dict(schema_version=1, primary="cache", services=services, missing_evidence=["image"])
        def designer(root, prompt, timeout):
            (root / GENERATED_REL / "requirements.json").write_bytes(json_bytes(doc))
        prepared = SimpleNamespace(workspace=source, input_path=source / INPUT_REL)
        with patch("environment_pipeline.requirements.prepare_environment", return_value=prepared):
            result = analyze("redis:redis", "8.12.2", None, designer, lambda: None)
        return dict(requirements_workspace=source, service=list(services),
                    confirm_requirements=result["requirements_sha256"])

    def test_requirements_bound_through_approval(self):
        opts = self.linked_inputs()
        self.assertEqual(self.initial(**opts)["phase"], "awaiting_operator_approval")
        self.assertIn("Vincoli verificati", self.prompts[0])
        self.assertEqual(digest((self.exp / "requirements.json").read_bytes()), opts["confirm_requirements"])
        self.backend.mode = "ok"
        self.assertEqual(self.approve()["phase"], "runtime_validated")
        approval = json.loads((self.exp / "rounds/001/operator_approval.json").read_bytes())
        self.assertEqual(approval["requirements_files"]["requirements.json"], opts["confirm_requirements"])

    def test_requirements_external_pin_scope(self):
        from environment_pipeline.demo_policy import parse_image, catalog
        checksum = catalog()[1]
        pin = "docker.io/example/maintained-demo@sha256:" + "a" * 64
        item = bundle()
        item["metadata"].update(image=pin, repo_digests=[pin])
        self.bundle.write_bytes(json_bytes(item))
        with self.assertRaises(ValueError):
            parse_image(pin)
        state = self.initial([(candidate(image=pin), hypothesis())],
                             operator_reviewed_image=[pin], **self.linked_inputs())
        self.assertEqual(state["phase"], "awaiting_operator_approval")
        with exp.Store(self.exp) as store:
            store.check_inputs()
            self.assertTrue(parse_image(pin)[2])
            for bad in (pin[:-1] + "b", "docker.io/example/maintained-demo:1"):
                with self.assertRaises(ValueError):
                    parse_image(bad)
        with self.assertRaises(ValueError):
            parse_image(pin)
        self.assertEqual(catalog()[1], checksum)
        self.profile.write_bytes(json_bytes({"readiness": [{"kind": "http", "port": 16379,
                "path": "/health", "status": 200, "json_fields": {"version": "8.12.2"}}]}))
        self.backend.mode = "ok"
        self.assertEqual(self.approve(image_digest=pin)["phase"], "runtime_validated")

    def test_requirements_external_tag_rejected(self):
        tag = "docker.io/example/maintained-demo:1"
        with self.assertRaises(ValueError):
            self.initial(operator_reviewed_image=[tag], **self.linked_inputs())
        self.assertFalse(self.workspaces)

    def test_requirements_tamper_before_approval(self):
        self.initial(**self.linked_inputs())
        (self.exp / "requirements.json").write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "Frozen requirements"):
            self.approve()
        self.assertFalse(self.backend.calls)
        self.assertEqual(self.state()["used"]["runtime_attempts"], 0)

    def test_requirements_missing_service(self):
        with self.assertRaisesRegex(ValueError, "Bind each"):
            self.initial(**self.linked_inputs(multi=True))
        self.assertFalse(self.exp.exists())

    def test_requirements_multiservice(self):
        opts = self.linked_inputs(multi=True)
        other = self.root / "other.json"
        value = bundle()
        value["metadata"]["image"] = IMAGE + "2"
        other.write_bytes(json_bytes(value))
        spec, h = self.project_case()
        spec["services"]["cache"] = spec["services"].pop("app")
        spec["services"]["db"]["image"] = IMAGE + "2"
        state = self.initial([(spec, h)], additional_image_evidence=[other],
                             operator_reviewed_image=[IMAGE, IMAGE + "2"], **opts)
        self.assertEqual(state["phase"], "awaiting_operator_approval")
        self.profile.write_bytes(json_bytes(self.dependency_profile()))
        self.backend.mode = "ok"
        self.assertEqual(self.approve(additional_image_digest=[PIN])["phase"], "runtime_validated")

    def test_requirements_mismatch_design(self):
        wrong = candidate()
        wrong["services"]["other"] = wrong["services"].pop("cache")
        state = self.initial([(wrong, hypothesis())], max_attempts=1, **self.linked_inputs())
        self.assertEqual(state["phase"], "stopped")
        self.assertIn("requirements_mismatch", (self.workspaces[0] / PIPELINE_REL / "review_result.json").read_text())

    def test_requirements_unsupported_configuration(self):
        with self.assertRaisesRegex(ValueError, "configuration_not_supported"):
            self.initial(**self.linked_inputs(configuration=["DEMO_UNKNOWN"]))
        self.assertFalse(self.workspaces)

    def test_requirements_read_only_checklist(self):
        opts = self.linked_inputs(multi=True, configuration=["PUBLIC_HOST", "OTHER_PARAM"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out), patch("pipeline.run_designer") as designer:
            pipeline.main(["--demo", "--check-requirements", str(opts["requirements_workspace"]),
                           "--product", "redis:redis", "--release", "8.12.2"])
        result = json.loads(out.getvalue())
        self.assertEqual(result["state"], "unsupported")
        self.assertEqual([b["resource"] for b in result["blockers"]], ["OTHER_PARAM"])
        self.assertFalse(result["execution_authorized"])
        designer.assert_not_called()

    def test_requirements_missing_coordinates(self):
        with self.assertRaisesRegex(ValueError, "configuration outside"):
            self.initial(**self.linked_inputs(configuration=["CACHE_HOST"]))
        self.assertFalse(self.workspaces)

    def test_requirements_review_tampering(self):
        opts = self.linked_inputs()
        path = opts["requirements_workspace"] / PIPELINE_REL / "requirements_review.json"
        path.write_text("{}")
        with self.assertRaisesRegex(ValueError, "mismatch"):
            self.initial(**opts)
        self.assertFalse(self.exp.exists())

    def test_requirements_forbidden(self):
        with self.assertRaisesRegex(ValueError, "outside demo policy"):
            self.initial(**self.linked_inputs(capabilities=["host_mount"]))
        self.assertFalse(self.exp.exists())

    def test_requirements_wrong_release_or_digest(self):
        opts = self.linked_inputs()
        with self.assertRaisesRegex(ValueError, "mismatch"):
            self.initial(release="8.12.3", **opts)
        opts["confirm_requirements"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "mismatch"):
            self.initial(**opts)
        self.assertFalse(self.exp.exists())

    def test_initial_hypothesis_awaits_approval(self):
        state = self.initial()
        self.assertEqual(state["phase"], "awaiting_operator_approval")
        self.assertEqual(state["used"]["structural_attempts"], 1)
        self.assertEqual(len(self.backend.calls), 0)
        self.assertIn("GENERA", self.prompts[0])
        self.assertIn("compatibilità a runtime è ignota", self.prompts[0])
        p = self.exp / "rounds/001"
        self.assertTrue((p / "design_hypothesis.json").is_file())
        self.assertEqual(json.loads((p / "review_result.json").read_text())["hypothesis_sha256"],
                         digest((p / "design_hypothesis.json").read_bytes()))

    def test_automatic_repair_needs_new_operator_approval_and_reuses_evidence(self):
        first = candidate(ports=["127.0.0.1:16379:6379", "127.0.0.1:16380:6379"])
        state = self.initial(["entrypoint", (first, hypothesis(["image_metadata", "inspect_entrypoint"]))])
        self.assertEqual(state["used"]["agent_sessions"], 2)
        self.assertEqual(state["used"]["evidence_requests"], 1)
        self.actions = [(candidate(), hypothesis(["image_metadata", "inspect_entrypoint", "prior_runtime"]))]
        second = self.approve()
        self.assertEqual(second["phase"], "awaiting_operator_approval")
        self.assertEqual(second["round"], 2)
        self.assertEqual(second["used"]["runtime_attempts"], 1)
        self.assertEqual(second["used"]["structural_attempts"], 2)
        self.assertEqual(second["used"]["evidence_requests"], 1)
        self.assertEqual(second["used"]["agent_sessions"], 3)
        self.assertEqual(len(self.backend.calls), 1)
        self.assertNotEqual(second["binding"]["request_id"], state["binding"]["request_id"])
        self.assertIn("readiness_failed", self.prompts[-1])
        self.assertIn("published_in_previous_round", self.prompts[-1])
        self.assertTrue((self.exp / "rounds/001/receipt.json").is_file())
        self.assertFalse((self.exp / "rounds/002/operator_approval.json").exists())
        self.assertNotEqual(self.workspaces[0], self.workspaces[1])
        self.backend.mode = "ok"
        final = self.approve()
        self.assertEqual(final["phase"], "runtime_validated")
        self.assertEqual(final["interventions"], 2)
        self.assertEqual(final["used"]["runtime_attempts"], 2)
        self.assertEqual(len(self.backend.calls), 2)
        for runtime, _, target, _ in self.backend.calls:
            for k, v in runtime_checks.BOUNDED_RESOURCES.items():
                self.assertEqual(runtime["services"][target][k], v)

    def test_hypothesis_only_correction_may_keep_compose(self):
        s = self.initial([(candidate(), None), (candidate(), hypothesis())])
        self.assertEqual(s["phase"], "awaiting_operator_approval")
        self.assertEqual(s["used"]["structural_attempts"], 2)
        self.assertIn("hypothesis_missing", self.prompts[-1])

    def test_duplicate_effective_config_stops_without_another_execution(self):
        self.initial()
        same = {"services": {"different_name": next(iter(candidate()["services"].values()))}}
        self.actions = [(same, hypothesis(["image_metadata", "prior_runtime"]))]
        s = self.approve()
        self.assertEqual(s["reason"], "repeated_runtime_configuration")
        self.assertEqual(s["phase"], "stopped")
        self.assertEqual(len(self.backend.calls), 1)

    def test_runtime_budget_is_global(self):
        self.initial(max_runtime_attempts=1)
        s = self.approve()
        self.assertEqual(s["phase"], "stopped")
        self.assertEqual(s["reason"], "runtime_budget_exhausted")
        self.assertEqual(len(self.workspaces), 1)

    def test_agent_budget_stops_after_clean_failure(self):
        self.initial(max_agent_sessions=1)
        s = self.approve()
        self.assertEqual(s["phase"], "stopped")
        self.assertEqual(s["reason"], "design_budget_exhausted")
        self.assertEqual(s["used"]["agent_sessions"], 1)

    def test_cleanup_failure_no_automatic_correction(self):
        self.initial()
        self.backend.mode = "cleanup_failed"
        s = self.approve()
        self.assertEqual(s["reason"], "cleanup_failed")
        self.assertEqual(len(self.workspaces), 1)

    def test_incomplete_or_tampered_receipt_never_retries(self):
        self.initial()
        def tamper():
            receipt = self.exp / "rounds/001/receipt.json"
            receipt.write_text("{}")

        with patch.object(self.backend, "revoke", side_effect=tamper), self.assertRaises(ValueError):
            self.approve()
        self.assertEqual(self.state()["reason"], "runtime_interrupted_or_unverified")
        self.assertEqual(len(self.workspaces), 1)

    def test_exact_approval_and_candidate_archive_required(self):
        self.initial()
        wrong = self.root / "wrong.yaml"
        wrong.write_text("services: {}\n")
        with self.assertRaises(ValueError):
            self.approve(approved_compose=wrong)
        self.assertEqual(self.state()["phase"], "awaiting_operator_approval")
        self.assertEqual(self.backend.calls, [])
        p = self.exp / "rounds/001/design_hypothesis.json"
        p.write_text("{}")
        with self.assertRaises(ValueError):
            self.approve()
        self.assertEqual(self.backend.calls, [])

    def test_no_sudo_without_explicit_approval(self):
        self.initial()
        with self.assertRaises(ValueError):
            self.approve(docker_sudo=False)
        self.assertEqual(self.backend.calls, [])

    def test_manual_setup_cannot_run_experiment(self):
        state = self.initial()
        workspace = Path(state["workspace"])
        call_factory = unittest.mock.Mock(side_effect=AssertionError("Unexpected Docker access"))
        with self.assertRaises(ValueError):
            setup.run_setup(workspace, self.root / "approved.yaml", PIN, self.profile,
                            self.root / "receipt.json", image_evidence_path=self.bundle,
                            call_factory=call_factory, health_runner=lambda *a: None)
        call_factory.assert_not_called()
        self.assertFalse((self.root / "receipt.json").exists())

    def project_case(self, **fields):
        app = candidate()["services"]["cache"]
        dep = dict(app, **fields)
        dep.pop("ports")
        spec = {"services": {"app": dict(app, depends_on=["db"]), "db": dep}}
        from environment_pipeline.demo_policy import project_resources
        return spec, hypothesis(resources=sorted(project_resources(spec)))

    def test_project_undeclared_resource(self):
        spec, _ = self.project_case()
        state = self.initial([(spec, hypothesis())], max_attempts=1)
        self.assertEqual(state["phase"], "stopped")
        self.assertIn("hypothesis_resources", (self.workspaces[0] / PIPELINE_REL / "review_result.json").read_text())

    def test_project_rejected_fields(self):
        from environment_pipeline.project_runtime import prepare
        for fields in ({"environment": {"X": "${HOST}"}}, {"volumes": ["/home:/data"]},
                       {"tmpfs": ["/tmp"]}, {"command": ["custom"]}, {"privileged": True}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                prepare(yaml.safe_dump(self.project_case(**fields)[0]), [bundle()], [PIN],
                        json.loads(self.profile.read_text()))

    def dependency_profile(self):
        profile = json.loads(self.profile.read_text())
        profile["readiness"] = [{"kind": "http", "port": 16379, "path": "/health",
                                 "status": 200, "json_fields": {"database": "ok"},
                                 "dependencies": {"db": "database"}}]
        return profile

    def test_project_explicit_resource_plan(self):
        from environment_pipeline.project_runtime import prepare
        from environment_pipeline.demo_policy import PROJECT_TMPFS
        spec, _ = self.project_case(tmpfs=PROJECT_TMPFS, volumes=["/data"], environment={"TZ": "UTC"})
        runtime, _, target = prepare(yaml.safe_dump(spec), [bundle()], [PIN], self.dependency_profile())
        self.assertEqual(target, "app")
        db = runtime["services"]["db"]
        self.assertEqual(db["ports"], [])
        self.assertEqual(db["environment"], {"TZ": "UTC"})
        self.assertTrue(db["volumes"][0].endswith(":/data"))
        self.assertEqual(db["tmpfs"], PROJECT_TMPFS)
        self.assertEqual(db["pids_limit"], 128)

    def start_project(self):
        self.profile.write_bytes(json_bytes(self.dependency_profile()))
        spec, h = self.project_case()
        spec["services"]["db"]["image"] = IMAGE + "2"
        other = self.root / "other.json"
        value = bundle()
        value["metadata"]["image"] = IMAGE + "2"
        other.write_bytes(json_bytes(value))
        state = self.initial(["entrypoint", (spec, h)], additional_image_evidence=[other],
                             operator_reviewed_image=[IMAGE, IMAGE + "2"])
        self.assertEqual(state["phase"], "awaiting_operator_approval")
        return other

    def test_application_version_bound_before_runtime(self):
        self.initial(release="8.12.3")
        with self.assertRaisesRegex(ValueError, "exact application release"):
            self.approve()
        self.assertEqual(self.state()["used"]["runtime_attempts"], 0)
        self.assertFalse(self.backend.calls)

    def test_project_modified_dependency(self):
        other = self.start_project()
        (self.exp / "additional-0.json").write_bytes(other.read_bytes() + b" ")
        with self.assertRaises(ValueError):
            self.approve(additional_image_digest=[PIN])
        self.assertEqual(self.state()["used"]["runtime_attempts"], 0)

    def test_project_wrong_digest(self):
        self.start_project()
        with self.assertRaises(ValueError):
            self.approve(additional_image_digest=["redis@sha256:" + "f" * 64])
        self.assertEqual(self.state()["used"]["runtime_attempts"], 0)

    def simulated_transport(self, target, mode="ok"):
        calls = []
        context = {}
        def call(*args, **kwargs):
            calls.append(args)
            if args[:2] == ("image", "inspect"):
                return json.dumps([image_record()])
            if args[1] == "ls":
                return "leftover" if context.get("down") and mode == "leftover" else ""
            if args[0] == "compose":
                context["project"] = args[2]
                if "ps" in args:
                    if mode == "replacement" and context.get("checked") and args[-1] == "db":
                        return "e" * 64
                    return CID if args[-1] == target else "d"*64
                if "down" in args:
                    context["down"] = True
                    return ""
                if "up" in args:
                    if mode == "startup_error":
                        raise RuntimeError("simulated startup error")
                    self.assertIn("--no-build", args)
                    self.assertEqual(args[-1], "never")
                    return ""
            if args[:2] == ("container", "inspect"):
                app = args[-1] == CID
                name = target if app else "db"
                ports = {"6379/tcp": [{"HostIp": "127.0.0.1", "HostPort": "16379"}]}
                state = {"Running": True}
                if not app and mode != "missing":
                    state["Health"] = {"Status": "unhealthy" if mode == "unhealthy" else "healthy"}
                return json.dumps([{
                    "Image": ID if app or mode != "drift" else "bad", "State": state,
                    "Config": {"Labels": {"com.docker.compose.project": context["project"],
                                          "com.docker.compose.service": name},
                               "User": "999:999", "Entrypoint": ["docker-entrypoint.sh"],
                               "Cmd": ["redis-server"]},
                    "HostConfig": {"Memory": 512 * 1024**2, "NanoCpus": 10**9, "PidsLimit": 128,
                                   "ReadonlyRootfs": True, "Privileged": False, "CapDrop": ["ALL"],
                                   "SecurityOpt": ["no-new-privileges:true"]},
                    "Mounts": [], "NetworkSettings": {"Ports": ports if app else {}}
                }])
            raise AssertionError(args)
        return call, calls, context

    @staticmethod
    def healthy(profile, compose):
        return {"state": "ok", "attempts": 1, "checks": [
            {"kind": "redis_ping", "port": 16379},
            {"kind": "version", "probe": "redis", "observed": "8.12.2"}]}

    def approve_project(self, call, health, *, expected_revokes=1, **kwargs):
        from environment_pipeline import project_runtime
        self.backend = exp.DockerDemoBackend()
        runner = project_runtime.run
        with patch.object(self.backend, "revoke") as revoke, patch.object(
                project_runtime, "run", side_effect=lambda plan, root: runner(
                    plan, root, transport=call, health=health)):
            state = self.approve(**kwargs)
        self.assertEqual(revoke.call_count, expected_revokes)
        return state

    def test_project_single_service_uses_shared_runner(self):
        self.initial()
        call, calls, _ = self.simulated_transport("cache")
        state = self.approve_project(call, self.healthy)
        self.assertEqual(state["phase"], "runtime_validated")
        self.assertEqual(state["last_runtime"]["cleanup"], "removed")
        for action in ("up", "down"):
            self.assertEqual(sum(action in args for args in calls), 1)
        self.assertEqual(sum(args[:2] == ("container", "inspect") for args in calls), 2)

    def test_single_service_rejects_additional_digest_before_reservation(self):
        self.initial()
        with self.assertRaises(ValueError):
            self.approve(additional_image_digest=[PIN])
        self.assertEqual(self.state()["used"]["runtime_attempts"], 0)
        self.assertFalse(self.backend.calls)

    def test_historical_experiment_is_not_silently_migrated(self):
        self.initial()
        path = self.exp / "experiment.json"
        config = json.loads(path.read_bytes())
        config["backend"] = "docker_maintained_single_service_v1"
        path.write_bytes(json_bytes(config))
        with self.assertRaisesRegex(ValueError, "original checkout"):
            with exp.Store(self.exp):
                self.fail("Historical experiment opened with the new controller")
        self.assertEqual(path.read_bytes(), json_bytes(config))

    def test_backend_mismatch_before_reservation(self):
        self.initial()
        self.backend.backend_id = "docker_maintained_single_service_v1"
        with self.assertRaisesRegex(ValueError, "Backend differs"):
            self.approve()
        self.assertEqual(self.state()["used"]["runtime_attempts"], 0)
        self.assertFalse(self.backend.calls)

    def project_execution(self, mode="ok"):
        self.start_project()
        call, calls, context = self.simulated_transport("app", mode)
        def health(profile, compose):
            context["checked"] = True
            if mode == "retry":
                return {"state": "failed", "attempts": 1}
            result = self.healthy(profile, compose)
            result["checks"][0] = {"kind": "http", "port": 16379, "path": "/health",
                                   "status": 200, "fields": {"database": "ok"}}
            if mode == "incomplete":
                result["checks"][0].pop("fields")
            return result
        if mode in ("retry", "unhealthy"):
            spec, h = self.project_case(environment={"TZ": "UTC"})
            spec["services"]["db"]["image"] = IMAGE + "2"
            self.actions = [(spec, h)]
        state = self.approve_project(call, health, expected_revokes=2 if mode in ("retry", "unhealthy") else 1,
                                     additional_image_digest=[PIN])
        self.assertTrue(context["down"])
        self.assertEqual(sum("up" in c for c in calls), 1)
        return state

    def test_project_replaced_dependency_stops(self):
        state = self.project_execution("replacement")
        self.assertEqual(state["reason"], "verification_failed")
        self.assertEqual(state["last_runtime"]["service"], "db")

    def test_project_failed_start_cleans(self):
        state = self.project_execution("startup_error")
        self.assertEqual(state["last_runtime"]["stage"], "startup")
        self.assertEqual(state["last_runtime"]["cleanup"], "removed")

    def test_project_runtime(self):
        state = self.project_execution()
        self.assertEqual(state["phase"], "runtime_validated")
        self.assertEqual(state["last_runtime"]["cleanup"], "removed")

    def test_project_requires_functional_evidence_before_reservation(self):
        original = self.profile.read_bytes()
        self.start_project()
        self.profile.write_bytes(original)
        with self.assertRaisesRegex(ValueError, "Bind each dependency"):
            self.approve(additional_image_digest=[PIN])
        self.assertEqual(self.state()["used"]["runtime_attempts"], 0)

    def test_project_missing_application_observation(self):
        self.assertEqual(self.project_execution("incomplete")["reason"], "verification_failed")

    def test_project_without_native_health_requires_application_evidence(self):
        self.assertEqual(self.project_execution("missing")["phase"], "runtime_validated")

    def test_project_unhealthy_dependency(self):
        state = self.project_execution("unhealthy")
        self.assertEqual(state["last_runtime"]["category"], "readiness_failed")
        self.assertEqual(state["last_runtime"]["service"], "db")

    def test_project_cleanup_failure_stops(self):
        self.assertEqual(self.project_execution("leftover")["reason"], "cleanup_failed")

    def test_project_identity_failure_stops(self):
        self.assertEqual(self.project_execution("drift")["reason"], "verification_failed")

    def test_project_retry_needs_new_approval(self):
        state = self.project_execution("retry")
        self.assertEqual(state["phase"], "awaiting_operator_approval")
        self.assertEqual(state["used"]["runtime_attempts"], 1)
        self.assertEqual(state["used"]["evidence_requests"], 1)
        self.assertIn("readiness_failed", self.prompts[-1])

    def test_incomplete_success_report_fails_closed(self):
        self.initial()
        call, _, _ = self.simulated_transport("cache")
        state = self.approve_project(call, lambda *_: {"state": "ok", "attempts": 1})
        self.assertEqual(state["reason"], "verification_failed")
        self.assertEqual(state["last_runtime"]["cleanup"], "removed")

    def test_receipt_binds_single_service_approval(self):
        self.initial()
        call, _, _ = self.simulated_transport("cache")
        self.approve_project(call, self.healthy)
        receipt = json.loads((self.exp / "rounds/001/receipt.json").read_text())
        self.assertEqual(receipt["approval_sha256"],
                         digest((self.exp / "rounds/001/operator_approval.json").read_bytes()))
        self.assertEqual(receipt["checks"][1]["observed"], "8.12.2")

    def test_profile_frozen_across_runtime_repairs(self):
        self.initial([(candidate(ports=["127.0.0.1:16379:6379", "127.0.0.1:16380:6379"]), hypothesis())])
        self.actions = [(candidate(), hypothesis(["image_metadata", "prior_runtime"]))]
        self.approve()
        self.profile.write_bytes(self.profile.read_bytes() + b"\n")
        with self.assertRaises(ValueError):
            self.approve()
        self.assertEqual(len(self.backend.calls), 1)

    def test_private_bundle_tampering_blocks_setup(self):
        self.initial()
        p = self.exp / "image-evidence.json"
        p.write_bytes(p.read_bytes() + b"\n")
        with self.assertRaises(ValueError):
            self.approve()
        self.assertEqual(self.backend.calls, [])

    def test_journal_chain_tampering_detected(self):
        self.initial()
        p = self.exp / "events/0001.json"
        p.write_bytes(p.read_bytes() + b"\n")
        with self.assertRaises(ValueError):
            with exp.Store(self.exp):
                pass

    def test_no_resume_from_in_progress_runtime(self):
        self.initial()
        with exp.Store(self.exp) as store:
            store.record("simulated_interruption", phase="runtime_validation")
            with self.assertRaises(ValueError):
                exp.design(store, self.api, revoke=lambda: None)

    def test_unsupported_resource_no_retry_or_deployment(self):
        s = self.initial([(candidate(), hypothesis(resources=["unavailable_resource"]))])
        self.assertEqual(s["phase"], "stopped")
        self.assertEqual(s["reason"], "operator_review_required")
        self.assertEqual(self.backend.calls, [])

    def test_unpublished_ref_finding(self):
        p = self.root / "hypothesis.json"
        p.write_bytes(json_bytes(hypothesis(["image_metadata", "inspect_entrypoint"])))
        findings, _, _ = validate_hypothesis(p, ["image_metadata"], bundle(), resources=set())
        self.assertEqual(findings[0]["code"], "hypothesis_evidence")


class RuntimeObservationTests(unittest.TestCase):
    def test_not_running_only_after_identity_binding(self):
        item = {"Image": ID, "Config": {"Labels": {"com.docker.compose.project": "demo",
                                                  "com.docker.compose.service": "cache"}},
                "State": {"Running": False, "ExitCode": 1, "OOMKilled": False}}
        def check(value):
            return runtime_checks.verify_container(lambda *a: json.dumps([value]), lambda *a: CID,
                                          "cache", {"services": {"cache": {}}}, ID, "demo")
        with self.assertRaises(runtime_checks.RuntimeNotRunning) as error:
            check(item)
        self.assertEqual(error.exception.observation["exit_code"], 1)
        with self.assertRaises(ValueError) as error:
            check({**item, "Image": "sha256:" + "f"*64})
        self.assertNotIsInstance(error.exception, runtime_checks.RuntimeNotRunning)

    def test_failure_categories_do_not_guess_filesystem_error(self):
        keys = dict(request_id="r", request_sha256="q", candidate_sha256="c", runtime_sha256="p")
        r = dict(keys, category="verification_failed", stage="identity", service="app", cleanup="removed")
        self.assertFalse(exp.classify(r, r, keys)["repairable"])
        r.update(category="runtime_not_running", runtime_observation={"running": False, "status": "exited", "oom_killed": True})
        self.assertEqual(exp.classify(r, r, keys)["category"], "resource_constraint")
        self.assertFalse(exp.classify(r, r, keys)["repairable"])
        r["runtime_observation"]["oom_killed"] = False
        self.assertEqual(exp.classify(r, r, keys)["category"], "startup_failure")

    def test_resources_corroborated_by_runtime(self):
        runtime = {"services": {"cache": {"ports": [{"target": 6379, "published": "16379"}],
                                          **runtime_checks.BOUNDED_RESOURCES}}}
        item = {"Image": ID, "State": {"Running": True},
                "Config": {"Labels": {"com.docker.compose.project": "demo", "com.docker.compose.service": "cache"}},
                "NetworkSettings": {"Ports": {"6379/tcp": [{"HostIp": "127.0.0.1", "HostPort": "16379"}]}},
                "HostConfig": {"Memory": 512 * 1024**2, "NanoCpus": 10**9, "PidsLimit": 128}}
        def verify():
            return runtime_checks.verify_container(lambda *a: json.dumps([item]), lambda *a: CID,
                                          "cache", runtime, ID, "demo")
        self.assertEqual(verify(), CID)
        item["HostConfig"]["Memory"] = 0
        with self.assertRaises(ValueError):
            verify()


if __name__ == "__main__":
    unittest.main()
