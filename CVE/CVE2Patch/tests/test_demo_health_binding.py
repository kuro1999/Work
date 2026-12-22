"""Offline tests of the explicit demo-to-reference probe binding."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "environment_pipeline"))

from compose_review import review_health_profile
from demo_policy import bind_demo_probe

IMAGE = "docker.io/library/httpd:2.4.72"
HTTP_PROFILE = {
    "attempts": 12,
    "readiness": [{"kind": "http", "port": 8080, "path": "/", "status": 200}],
    "versions": [{"probe": "httpd", "pattern": r"(?m)^Server version: Apache/([0-9]+\.[0-9]+\.[0-9]+)", "expected": "2.4.72"}],
}
NORMALIZED = {"services": {"httpd": {"ports": [
    {"host_ip": "127.0.0.1", "published": "8080", "target": 80, "protocol": "tcp"}
]}}}


class DemoBindingTests(unittest.TestCase):
    def test_httpd_alias_resolves_to_generated_service(self):
        bound = bind_demo_probe(IMAGE, HTTP_PROFILE, "httpd", {"httpd": ("exec", "apache", "httpd", "-v")})
        self.assertEqual(bound[0], "apache")
        self.assertEqual(bound[1], ("exec", "-T", "--interactive=false", "apache", "httpd", "-v"))
        self.assertEqual(bound[2], ("exec", "-T", "--interactive=false", "httpd", "httpd", "-v"))

    def test_changed_catalog_command_rejected(self):
        with self.assertRaises(ValueError):
            bind_demo_probe(IMAGE, HTTP_PROFILE, "httpd", {"httpd": ("exec", "apache", "unapproved", "-v")})

    def test_cross_application_probe_rejected(self):
        with self.assertRaises(ValueError):
            bind_demo_probe("redis:example", HTTP_PROFILE, "redis", {"httpd": ("exec", "apache", "httpd", "-v")})

    def test_lab_validator_accepts_verified_demo_alias_not_legacy(self):
        # Runs against actual lab module on the VM. Local verification uses
        # only the validator bodies and relevant catalog entries supplied.
        self.assertEqual(review_health_profile(HTTP_PROFILE, NORMALIZED), "review_required")
        self.assertEqual(review_health_profile(HTTP_PROFILE, NORMALIZED, demo_image=IMAGE), "schema_and_bindings_ok")

    def test_lab_validator_still_rejects_wrong_port_and_missing_version(self):
        bad_port = {**HTTP_PROFILE, "readiness": [{**HTTP_PROFILE["readiness"][0], "port": 12345}]}
        self.assertEqual(review_health_profile(bad_port, NORMALIZED, demo_image=IMAGE), "review_required")
        self.assertEqual(review_health_profile({"readiness": HTTP_PROFILE["readiness"]}, NORMALIZED, demo_image=IMAGE), "review_required")


if __name__ == "__main__":
    unittest.main()
