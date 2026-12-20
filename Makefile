.PHONY: install dev test check docker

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

docker:
	docker build -t supply-radar:local .
