#!/usr/bin/env bash
# ==============================================================================
# Container Smoke Test — verifies /health and /api/v1/status inside Docker
# Usage: bash scripts/smoke_test.sh <docker-image-tag>
# ==============================================================================
set -euo pipefail

IMAGE_TAG="${1:-devsecops-release-gate-api:local}"
CONTAINER_NAME="smoke-test-release-gate-$$"
HOST_PORT="${SMOKE_PORT:-18080}"

cleanup() {
  docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[1/3] Starting container ${CONTAINER_NAME} from ${IMAGE_TAG}..."
docker run -d --name "${CONTAINER_NAME}" -p "${HOST_PORT}:8080" "${IMAGE_TAG}" >/dev/null

echo "[2/3] Waiting for /health endpoint..."
for i in $(seq 1 15); do
  if curl -fsS "http://127.0.0.1:${HOST_PORT}/health" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

echo "[3/3] Verifying /health and /api/v1/status responses..."
curl -fsS "http://127.0.0.1:${HOST_PORT}/health" | grep -q '"status": "healthy"'
curl -fsS "http://127.0.0.1:${HOST_PORT}/api/v1/status" | grep -q '"service":'

echo "Smoke test PASSED for ${IMAGE_TAG}."
