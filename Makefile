.PHONY: test run-local docker-build smoke-test trivy-scan jenkins-up

PYTHON ?= python3
IMAGE_TAG ?= devsecops-release-gate-api:local

test:
	PYTHONPATH=. $(PYTHON) -m unittest discover -s tests -p "test_*.py" -v

run-local:
	PYTHONPATH=. $(PYTHON) -m app.server

docker-build:
	docker build -t $(IMAGE_TAG) .

smoke-test:
	bash scripts/smoke_test.sh $(IMAGE_TAG)

trivy-scan:
	bash scripts/run_trivy_scan.sh $(IMAGE_TAG)

jenkins-up:
	docker compose up -d --build
