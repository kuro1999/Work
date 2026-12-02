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

if __name__ == "__main__":
    unittest.main()
