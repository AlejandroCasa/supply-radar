# SupplyRadar — Local Engineering Charter (`L2` Dual-Harness)

This repository follows `c:/Workspace/AGENTS.md` (v3.1) and is governed declaratively by `c:/Workspace/docs/Proyectos/SupplyRadar.md` (`ciclo_sprint: activo`, `motor_ejecucion: dual-harness`, `claude_slot: slot_1`, `nivel_calidad: L2`).

## Core Invariants
1. **Language**: Code, docstrings, comments, tests, commits, branches, and `README.md` in **English (`en-US`)**.
2. **Zero-Cost Determinism (`$0/mes`)**: Every lockfile/SBOM parser, dependency graph traversal, slopsquatting detector, license check, and SARIF/brief exporter MUST execute deterministically offline with zero paid API or LLM dependencies.
3. **Golden Stack (`python-service`)**: Python `3.12+` via `uv`, FastAPI, Pydantic v2, `pydantic-settings`, SQLite (`WAL`), and native ES Modules in `supply_radar/static/js/` (no heavy JS bundlers, no monolithic HTML embedded in `.py`).
4. **Editorial Zero-Emoji UI**: Zero Unicode emojis in `supply_radar/templates/**` and `supply_radar/static/**`. Use clean SVG iconography and editorial hairline typography suited for executive screenshots.
5. **Quality & SecOps Parity (`L2`)**: `uv lock --check`, `ruff check`, `ruff format --check`, `mypy --strict supply_radar tests scripts`, `bandit`, `xenon` (`max-absolute B`, `avg A`), and `pytest` (`0` warnings, `>= 85%` branch coverage).
6. **Git Governance**: Author commits as `AlejandroCasa <a.casarodriguez@gmail.com>` with Google Conventional Commits on feature/sprint branches. Never commit or force-push to `main`.
