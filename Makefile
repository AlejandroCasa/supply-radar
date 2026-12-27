.PHONY: install dev test check build wheel-smoke dogfood docker

# No make variables or recursive make: recipes stay literal so every make runs
# the exact same gated commands (a non-expanded variable would drop the gates).

install:
	uv sync --frozen

dev:
	uv run uvicorn supply_radar.main:app --reload --host 127.0.0.1 --port 8082

test:
	uv run pytest -v --cov=supply_radar --cov-report=term-missing --cov-fail-under=85

check:
	uv lock --check
	uv run ruff check .
	uv run ruff format --check .
	uv run mypy --strict supply_radar tests scripts
	uv run bandit -c pyproject.toml -r supply_radar/
	uv run xenon --max-absolute B --max-modules A --max-average A supply_radar/
	uv run pytest -q --cov=supply_radar --cov-fail-under=85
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
