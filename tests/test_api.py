import json
import unittest

from app.config import AppConfig
from app.server import handle_get_route, handle_post_gate


class TestReleaseGateAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = AppConfig(
            app_name="devsecops-test-api",
            app_env="ci",
            app_version="1.0.0",
            port=8080,
            max_critical_vulns=0,
            max_high_vulns=1,
        )

    def test_health_endpoint(self) -> None:
        code, body = handle_get_route("/health", self.cfg)
        self.assertEqual(code, 200)
        self.assertEqual(body["status"], "healthy")

    def test_status_endpoint(self) -> None:
        code, body = handle_get_route("/api/v1/status", self.cfg)
        self.assertEqual(code, 200)
        self.assertEqual(body["policy_thresholds"]["max_high_vulns"], 1)

    def test_post_gate_passes_clean_payload(self) -> None:
        payload = json.dumps({"ArtifactName": "demo:1", "Results": []}).encode("utf-8")
        code, body = handle_post_gate(payload, self.cfg)
        self.assertEqual(code, 200)
        self.assertEqual(body["gate_status"], "PASS")

    def test_post_gate_blocks_critical_payload(self) -> None:
        report = {
            "ArtifactName": "demo:2",
            "Results": [{"Target": "os", "Vulnerabilities": [{"VulnerabilityID": "CVE-1", "Severity": "CRITICAL"}]}],
        }
        code, body = handle_post_gate(json.dumps(report).encode("utf-8"), self.cfg)
        self.assertEqual(code, 422)
        self.assertEqual(body["gate_status"], "FAIL")

    def test_post_gate_rejects_invalid_json(self) -> None:
        code, body = handle_post_gate(b"{not-valid-json", self.cfg)
        self.assertEqual(code, 400)
        self.assertEqual(body["error"], "invalid_json")


if __name__ == "__main__":
    unittest.main()
