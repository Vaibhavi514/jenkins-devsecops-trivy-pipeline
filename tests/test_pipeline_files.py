import unittest
from pathlib import Path


class TestPipelineAssets(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(__file__).resolve().parent.parent

    def test_jenkinsfile_contains_devsecops_stages(self) -> None:
        content = (self.root / "Jenkinsfile").read_text(encoding="utf-8")
        for expected in [
            "stage('2. Lint & Static Analysis')",
            "stage('3. Automated Unit & Policy Tests')",
            "stage('4. Docker Image Build')",
            "stage('5. Trivy Security Scans & Policy Gate')",
            "trivy image",
            "scripts/smoke_test.sh",
        ]:
            self.assertIn(expected, content)

    def test_dockerfile_uses_non_root_and_healthcheck(self) -> None:
        content = (self.root / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("USER appuser", content)
        self.assertIn("HEALTHCHECK", content)


if __name__ == "__main__":
    unittest.main()
