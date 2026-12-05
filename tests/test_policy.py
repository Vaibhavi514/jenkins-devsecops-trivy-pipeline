import unittest

from app.policy import summarize_trivy_report, evaluate_policy_gate


SAMPLE_CLEAN_REPORT = {
    "ArtifactName": "devsecops-release-gate-api:v1",
    "Results": [
        {
            "Target": "python:3.11-slim (debian 12)",
            "Vulnerabilities": [
                {"VulnerabilityID": "CVE-2024-0001", "PkgName": "zlib", "Severity": "LOW"},
                {"VulnerabilityID": "CVE-2024-0002", "PkgName": "openssl", "Severity": "MEDIUM"},
            ],
        }
    ],
}

SAMPLE_FAILING_REPORT = {
    "ArtifactName": "devsecops-release-gate-api:bad",
    "Results": [
        {
            "Target": "python:3.11-slim (debian 12)",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2025-9999",
                    "PkgName": "libssl3",
                    "InstalledVersion": "3.0.11",
                    "FixedVersion": "3.0.15",
                    "Severity": "CRITICAL",
                },
                {
                    "VulnerabilityID": "CVE-2025-8888",
                    "PkgName": "curl",
                    "InstalledVersion": "7.88.1",
                    "FixedVersion": "7.88.2",
                    "Severity": "HIGH",
                },
            ],
        }
    ],
}


class TestTrivyPolicyGate(unittest.TestCase):
    def test_clean_report_passes_gate(self) -> None:
        verdict = evaluate_policy_gate(SAMPLE_CLEAN_REPORT, max_critical=0, max_high=2)
        self.assertTrue(verdict["passed"])
        self.assertEqual(verdict["gate_status"], "PASS")
        self.assertEqual(verdict["summary"]["total_vulnerabilities"], 2)
        self.assertEqual(verdict["summary"]["counts"]["CRITICAL"], 0)

    def test_critical_vulnerability_fails_gate(self) -> None:
        verdict = evaluate_policy_gate(SAMPLE_FAILING_REPORT, max_critical=0, max_high=5)
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["gate_status"], "FAIL")
        self.assertEqual(len(verdict["reasons"]), 1)
        self.assertEqual(len(verdict["summary"]["high_risk_findings"]), 2)

    def test_summarize_handles_empty_results(self) -> None:
        summary = summarize_trivy_report({"ArtifactName": "empty:latest", "Results": []})
        self.assertEqual(summary["total_vulnerabilities"], 0)
        self.assertEqual(summary["high_risk_findings"], [])


if __name__ == "__main__":
    unittest.main()
