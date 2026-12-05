# Jenkins DevSecOps CI/CD Pipeline with Automated Tests & Trivy Security Scans

A production-ready **DevSecOps CI/CD** repository showcasing a multi-stage **Jenkins Declarative Pipeline (`Jenkinsfile`)** with automated Python unit tests, container image builds, **Aqua Trivy** vulnerability scanning, a custom **Security Policy Gate**, container smoke testing, and a local **Jenkins Configuration-as-Code (JCasC)** stack.

## Architecture Overview

```
jenkins-devsecops-trivy-pipeline/
├── app/
│   ├── __init__.py
│   ├── config.py                # Environment-driven service & policy gate thresholds
│   ├── policy.py                # Trivy JSON report parser & severity gate evaluator CLI
│   └── server.py                # Zero-dependency Python REST API (/health, /api/v1/status, /api/v1/gate)
├── tests/
│   ├── __init__.py
│   ├── test_api.py              # Unit tests for HTTP API routes and JSON responses
│   ├── test_policy.py           # Unit tests for Trivy report parsing & severity threshold gates
│   └── test_pipeline_files.py   # Static validation of Jenkinsfile, Dockerfile & Trivy config
├── jenkins/
│   ├── Dockerfile               # Custom Jenkins LTS controller with Docker CLI & Trivy pre-installed
│   ├── plugins.txt              # Pinned Jenkins plugins (pipeline, JCasC, JUnit, HTML publisher)
│   └── casc.yaml                # Jenkins Configuration-as-Code (JCasC) bootstrap config
├── scripts/
│   ├── run_trivy_scan.sh        # Local Trivy filesystem & image scan runner + policy gate check
│   └── smoke_test.sh            # Post-build container smoke test against /health and /api/v1/status
├── .github/workflows/
│   └── ci.yml                   # Companion GitHub Actions CI workflow with Trivy scan
├── Jenkinsfile                  # 7-stage Declarative DevSecOps Pipeline
├── Dockerfile                   # Hardened non-root Python 3.11 application container
├── docker-compose.yml           # Local App + Jenkins controller stack
├── trivy.yaml                   # Trivy scanner configuration (severity, exit code, timeout)
├── .trivyignore                 # Documented CVE exception file template
├── Makefile                     # Local test, build, scan & smoke-test commands
├── requirements.txt
├── .env.example
└── .gitignore
```

## Pipeline Stages (`Jenkinsfile`)

1. **Checkout & Build Metadata** — Extracts short Git SHA, branch name, and generates immutable image tags (`<repo>:<sha>-<build>`).
2. **Code Quality & Static Analysis** — Runs `flake8` linting across `app/` and `tests/`.
3. **Automated Unit & Policy Tests** — Executes the Python test suite and publishes test results.
4. **Docker Image Build** — Builds a hardened, non-root Python 3.11 image with an embedded `HEALTHCHECK`.
5. **Trivy Security Scans & Policy Gate** — Runs both `trivy fs` (IaC/secrets/dependencies) and `trivy image` (OS packages & libraries), exports JSON/table reports, and evaluates `app/policy.py` against `MAX_CRITICAL` and `MAX_HIGH` thresholds.
6. **Container Smoke Test** — Launches the built image on an ephemeral port, verifies `/health` (`200 OK`) and `/api/v1/status`, and cleans up the container.
7. **Push to Container Registry** — Pushes verified, scan-passing images to Docker Hub / ECR / GCR on the `main` branch.

## Prerequisites

- Docker >= 24.0 & Docker Compose
- Python 3.10+
- Optional for local CLI scans: [Trivy CLI](https://aquasecurity.github.io/trivy/)

## Quick Start (Local Development)

```bash
# 1. Run all unit, policy gate, and pipeline-structure tests
make test

# 2. Run the DevSecOps API locally on port 8080
make run-local

# 3. Query endpoints
curl -s http://localhost:8080/health | python3 -m json.tool
curl -s http://localhost:8080/api/v1/status | python3 -m json.tool

# 4. Build Docker image & run automated smoke test
make docker-build
make smoke-test

# 5. Boot the local Jenkins controller + app stack
docker compose up -d --build
# Jenkins UI: http://localhost:8081  |  App API: http://localhost:8080
```

## Evaluating a Trivy JSON Report with the Policy Gate

```bash
python3 -m app.policy --report trivy-image-report.json --max-critical 0 --max-high 5
```
