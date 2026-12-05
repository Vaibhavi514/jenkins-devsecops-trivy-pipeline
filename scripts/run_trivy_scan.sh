#!/usr/bin/env bash
# ==============================================================================
# Local Trivy Security Scan & Policy Gate Runner
# Usage: bash scripts/run_trivy_scan.sh <docker-image-tag>
# ==============================================================================
set -euo pipefail

IMAGE_TAG="${1:-devsecops-release-gate-api:local}"
MAX_CRIT="${MAX_CRITICAL_VULNS:-0}"
MAX_HIGH="${MAX_HIGH_VULNS:-5}"

if ! command -v trivy >/dev/null 2>&1; then
  echo "Error: 'trivy' CLI is not installed. See https://aquasecurity.github.io/trivy/" >&2
  exit 1
fi

echo "[1/3] Running Trivy filesystem & misconfiguration scan..."
trivy fs --config trivy.yaml --format table .

echo "[2/3] Running Trivy container image scan on ${IMAGE_TAG}..."
trivy image --config trivy.yaml --format json --output trivy-image-report.json "${IMAGE_TAG}"

echo "[3/3] Evaluating DevSecOps policy gate (max_critical=${MAX_CRIT}, max_high=${MAX_HIGH})..."
PYTHONPATH=. python3 -m app.policy \
  --report trivy-image-report.json \
  --max-critical "${MAX_CRIT}" \
  --max-high "${MAX_HIGH}"
