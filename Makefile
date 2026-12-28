# SupplyRadar - L3 quality & DevSecOps gates.
#
# Every gate recipe line below is executed verbatim by .github/workflows/ci.yml
# (1:1 local-to-CI parity, enforced by tests/test_ci_parity.py).
# Aggregates:  make check-l3     -> quality, packaging, fuzz, mutation, red-team
#              make security-l3  -> SAST, secrets, SCA, supply chain, container, DAST
#              make l3           -> both
#
# No make variables or recursive variable expansion: recipes stay literal so
# every invocation runs the exact same gated commands.

.PHONY: install dev test check build wheel-smoke dogfood docker \
	security secrets sca supply-chain sbom \
	api-fuzz mutation redteam \
	docker-ci container-policy trivy-image dast k8s-policy trivy-config \
	check-l3 security-l3 l3 l3-tools clean-l3

install:
	uv sync --frozen

dev:
	uv run uvicorn supply_radar.main:app --reload --host 127.0.0.1 --port 8082

test:
	uv run pytest -v --cov=supply_radar --cov-report=term-missing --cov-fail-under=90

check:
	uv lock --check
	uv run ruff check .
	uv run ruff format --check .
	uv run mypy --strict supply_radar tests scripts
	uv run bandit -c pyproject.toml -r supply_radar/
	uv run xenon --max-absolute B --max-modules A --max-average A supply_radar/
	uv run pytest -q --cov=supply_radar --cov-fail-under=90
	uv run supply-radar check . --fail-on-slopsquat --deny-licenses AGPL-3.0,SSPL-1.0 --max-risk-score 60 --source-dir supply_radar
	uv run python scripts/wheel_smoke.py

# Build the distributable wheel into dist/ (git-ignored).
build:
	uv build --wheel

# Build the wheel in a temp dir, audit its manifest, install it offline into a
# clean venv, and run the packaged CLI standalone (outside the source tree).
wheel-smoke:
	uv run python scripts/wheel_smoke.py

# Self-audit: supply-radar check . against its own uv.lock, Dockerfile, and CI
# workflow (.supply-radar-ignore.yaml is auto-loaded from the repo root).
# Gate flags must stay identical to GATE_FLAGS in scripts/wheel_smoke.py.
dogfood:
	uv run supply-radar check . --fail-on-slopsquat --deny-licenses AGPL-3.0,SSPL-1.0 --max-risk-score 60 --source-dir supply_radar

docker:
	docker build -t supply-radar:local .

# --- SAST, secrets, SCA & supply chain ----------------------------------------

security:
	uvx zizmor .github/workflows/
	uvx semgrep scan --config p/python --config p/owasp-top-ten --error supply_radar/
	uv run pip-audit

secrets:
	gitleaks detect --no-banner --source .

sca:
	osv-scanner scan source --lockfile=uv.lock

# guarddog verifies the locked runtime closure exported from uv.lock; threat
# risks must be reviewed in security/guarddog-allowlist.yaml. syft emits the
# CycloneDX SBOM to build/l3/sbom.cdx.json.
supply-chain:
	uv run python -m scripts.run_guarddog
	uv run python -m scripts.run_sbom

sbom:
	uv run python -m scripts.run_sbom

# --- Dynamic verification (offline, zero paid LLM) ----------------------------

api-fuzz:
	uv run python -m scripts.run_api_fuzz

mutation:
	uv run python -m scripts.run_mutation

redteam:
	uv run python -m scripts.run_redteam

# --- Container policy, image scan & live DAST ---------------------------------

docker-ci:
	docker build -t supply-radar:ci .

# OPA/Rego Dockerfile policy plus runtime invariants of the built image:
# non-root UID 10001, no test tree shipped, and a /healthz HEALTHCHECK.
container-policy:
	conftest test Dockerfile --policy policy/docker.rego
	docker build -t supply-radar:ci .
	docker run --rm --entrypoint id supply-radar:ci -u | grep -qx "10001"
	docker run --rm --entrypoint sh supply-radar:ci -c "test ! -d /app/tests"
	docker inspect --format "{{json .Config.Healthcheck}}" supply-radar:ci | grep -q "/healthz"

trivy-image:
	docker build -t supply-radar:ci .
	trivy image --severity CRITICAL,HIGH --ignore-unfixed --exit-code 1 supply-radar:ci

dast:
	docker build -t supply-radar:ci .
	uv run python -m scripts.run_dast --image supply-radar:ci

# --- Kubernetes manifest policy & misconfiguration scan -----------------------

# OPA/Rego workload hardening (non-root, read-only rootfs, ALL caps dropped,
# limits, probes, pinned image) over every manifest in k8s/.
k8s-policy:
	conftest test k8s/ --policy policy/k8s.rego

trivy-config:
	trivy config --severity CRITICAL,HIGH --exit-code 1 k8s/

# --- Aggregates ---------------------------------------------------------------

# Aggregates call `make <target>` explicitly (no prerequisites) so they behave
# identically under GNU make and minimal POSIX target runners.

check-l3:
	make check
	make api-fuzz
	make mutation
	make redteam

security-l3:
	make security
	make secrets
	make sca
	make supply-chain
	make k8s-policy
	make trivy-config
	make container-policy
	make trivy-image
	make dast

l3:
	make check-l3
	make security-l3

# Report the locally available L3 toolchain (CI installs pinned versions via
# scripts/install_l3_tool.py).
l3-tools:
	-conftest --version
	-gitleaks version
	-osv-scanner --version
	-trivy --version
	-nuclei -version
	-syft version
	-node --version
	-docker --version

clean-l3:
	uv run python -c "import shutil, pathlib; [shutil.rmtree(p, ignore_errors=True) for p in ('build/l3', 'mutants', '.schemathesis', 'schemathesis-report')]; pathlib.Path('.mutmut-cache').unlink(missing_ok=True)"
