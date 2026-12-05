import argparse
import json
import sys
from pathlib import Path
from typing import Dict, Any, List


SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def summarize_trivy_report(report_data: Dict[str, Any]) -> Dict[str, Any]:
    counts: Dict[str, int] = {sev: 0 for sev in SEVERITIES}
    flagged_packages: List[Dict[str, str]] = []

    for result in report_data.get("Results", []) or []:
        target = result.get("Target", "unknown")
        for vuln in result.get("Vulnerabilities", []) or []:
            sev = str(vuln.get("Severity", "UNKNOWN")).upper()
            if sev not in counts:
                sev = "UNKNOWN"
            counts[sev] += 1
            if sev in ("CRITICAL", "HIGH"):
                flagged_packages.append(
                    {
                        "target": target,
                        "id": str(vuln.get("VulnerabilityID", "N/A")),
                        "package": str(vuln.get("PkgName", "unknown")),
                        "installed_version": str(vuln.get("InstalledVersion", "")),
                        "fixed_version": str(vuln.get("FixedVersion", "unfixed")),
                        "severity": sev,
                    }
                )

    return {
        "artifact": report_data.get("ArtifactName", "unknown"),
        "counts": counts,
        "total_vulnerabilities": sum(counts.values()),
        "high_risk_findings": flagged_packages,
    }


def evaluate_policy_gate(
    report_data: Dict[str, Any],
    max_critical: int = 0,
    max_high: int = 5,
) -> Dict[str, Any]:
    summary = summarize_trivy_report(report_data)
    counts = summary["counts"]

    reasons: List[str] = []
    if counts["CRITICAL"] > max_critical:
        reasons.append(
            f"CRITICAL vulnerabilities ({counts['CRITICAL']}) exceed allowed threshold ({max_critical})"
        )
    if counts["HIGH"] > max_high:
        reasons.append(
            f"HIGH vulnerabilities ({counts['HIGH']}) exceed allowed threshold ({max_high})"
        )

    passed = len(reasons) == 0
    return {
        "gate_status": "PASS" if passed else "FAIL",
        "passed": passed,
        "thresholds": {"max_critical": max_critical, "max_high": max_high},
        "reasons": reasons,
        "summary": summary,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate Trivy JSON report against DevSecOps policy gate")
    parser.add_argument("--report", required=True, help="Path to Trivy JSON output file")
    parser.add_argument("--max-critical", type=int, default=0, help="Maximum allowed CRITICAL vulnerabilities")
    parser.add_argument("--max-high", type=int, default=5, help="Maximum allowed HIGH vulnerabilities")
    args = parser.parse_args()

    report_path = Path(args.report)
    if not report_path.exists():
        print(f"Error: Trivy report not found: {report_path}", file=sys.stderr)
        return 2

    data = json.loads(report_path.read_text(encoding="utf-8"))
    verdict = evaluate_policy_gate(data, max_critical=args.max_critical, max_high=args.max_high)
    print(json.dumps(verdict, indent=2))
    return 0 if verdict["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
