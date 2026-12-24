"""Maintained project contracts and loopback integration without Docker or external traffic."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from threading import Thread
import unittest
from unittest.mock import patch

import yaml

from environment_pipeline import demo_policy, image_inspector, project_runtime, runtime_checks
from environment_pipeline.compose_review import local_port
from lab.health_checks import check_health, local_http
from tests.fixtures import IMAGE, PIN, FakeInspector, bundle, candidate


def http_profile(port):
    return {"attempts": 1, "readiness": [
        {"kind": "http", "port": port, "path": "/health", "status": 200,
         "json_fields": {"version": "1.0", "database": "ok"}, "dependencies": {"db": "database"}}
    ]}


class ProjectContractTests(unittest.TestCase):
    def setUp(self):
        self.inspector = FakeInspector()
        self.inspector.record["Config"]["Volumes"] = {"/var/lib/cache": {}}
        self.settings = {"environment": {}, "volumes": ["/data", "/var/lib/cache"]}

    def collect(self):
        return image_inspector.collect(IMAGE, ["inspect_users"], "redis", False,
                                       self.inspector, settings=self.settings)

    def test_catalog_driven_repository(self):
        with patch.object(demo_policy, "catalog", return_value=({"repositories": ["docker.io/demo/widget"]}, "")):
            self.assertEqual(demo_policy.parse_image("demo/widget:1-ubuntu"),
                             ("docker.io/demo/widget", "1-ubuntu", False))
            for bad in ("demo/widget:latest", "else/widget:1", "demo/widget"):
                with self.assertRaises(ValueError):
                    demo_policy.parse_image(bad)

    def test_storage_and_runtime_mount_identity(self):
        item = self.collect()
        spec = candidate(volumes=self.settings["volumes"])
        profile = http_profile(16379)
        del profile["readiness"][0]["dependencies"]
        runtime, _, _ = project_runtime.prepare(yaml.safe_dump(spec), [item], [PIN], profile, release="1.0")
        expected = runtime["services"]["cache"]
        mounts = [{"Type": "volume", "Name": "demo_" + v.split(":")[0],
                   "Destination": v.split(":")[1], "RW": True} for v in expected["volumes"]]
        self.assertTrue(runtime_checks.matching_storage({}, mounts[::-1], expected, "demo"))
        mounts[0]["Destination"] = "/other"
        self.assertFalse(runtime_checks.matching_storage({}, mounts, expected, "demo"))
        self.assertTrue(demo_policy.assess_project(candidate(), {IMAGE: item}, local_port))

    def test_bad_settings_rejected_before_create(self):
        for paths in ([], ["/etc"], ["/data:/data"], ["/var/lib/../etc"], ["/var/lib/cache"] * 2):
            self.settings["volumes"] = paths
            with self.assertRaises(ValueError):
                self.collect()
        self.assertTrue(all(call[0] == "image" for call in self.inspector.calls))

    def test_public_coordinates_only(self):
        for env in ({"DB_PASSWORD": "no"}, {"DB_HOST": "${HOST}"}, {"DB_PORT": "1"},
                    {"DB_HOST": "db", "DB_PORT": "65536"}):
            self.settings["environment"] = env
            with self.assertRaises(ValueError):
                self.collect()

    def test_required_dependency_and_exact_configuration(self):
        app = bundle()
        image = IMAGE + "2"
        app["metadata"]["image"] = image
        env = {"CACHE_HOST": "cache", "CACHE_PORT": "6379"}
        app.update(schema="technical_image_evidence_v3", allow_root_group=False,
                   project_settings={"environment": env, "volumes": []})
        evidence = {image: image_inspector.validate_bundle(app), IMAGE: bundle()}
        service = candidate(image=image, environment=dict(env), depends_on=["cache"])["services"]["cache"]
        dep = candidate()["services"]["cache"]
        del dep["ports"]
        spec = {"services": {"app": service, "cache": dep}}
        self.assertFalse(demo_policy.assess_project(spec, evidence, local_port))
        service["environment"]["CACHE_HOST"] = "elsewhere"
        self.assertTrue(demo_policy.assess_project(spec, evidence, local_port))
        self.assertIn("unused_image", {f["code"] for f in demo_policy.assess_project(candidate(), evidence, local_port)})

    def test_profile_requires_positive_distinct_application_fields(self):
        for key in ("version", "absent", "database"):
            profile = http_profile(1234)
            profile["readiness"][0]["dependencies"]["cache"] = key
            with self.assertRaises(ValueError):
                project_runtime.check_profile(profile, {"app", "db", "cache"}, "app", "1.0")
        with self.assertRaises(ValueError):
            project_runtime.check_profile(http_profile(1234), {"app", "db"}, "app", "1.1")


@contextmanager
def endpoint(response):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(response()).encode())

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


class FunctionalTests(unittest.TestCase):
    def test_application_reports_dependency_loss(self):
        def application():
            try:
                status = local_http(db, "/health", True)[2]["status"]
            except OSError:
                status = "down"
            return {"version": "1.0", "database": status}

        with endpoint(application) as port:
            profile = http_profile(port)
            project_runtime.check_profile(profile, {"app", "db"}, "app", "1.0")
            with endpoint(lambda: {"status": "ok"}) as db:
                observed = check_health(profile, None)
                self.assertEqual(observed["state"], "ok")
                self.assertEqual(project_runtime.verify_observations(profile, observed), {"db": "database"})
            self.assertEqual(check_health(profile, None)["state"], "failed")
