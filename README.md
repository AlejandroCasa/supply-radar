# SupplyRadar

![Quality Tier](https://img.shields.io/badge/Quality_Tier-L2-1E40AF)
![Archetype](https://img.shields.io/badge/Archetype-python--service-0F172A)

Deterministic, zero-cost (`$0/mes`) offline software supply-chain analyzer that ingests lockfiles (`uv.lock`, `package-lock.json`, `Dockerfile`) and CycloneDX SBOMs to map transitive dependency blast radius, CVE reachability, license risk, and AI slopsquatting anomalies.

## Architecture

```mermaid
flowchart LR
  Inputs["Lockfiles / CycloneDX SBOM / Dockerfile"] --> Parser["Deterministic Graph Engine"]
  Parser --> Heuristics["Slopsquatting, OSV & License Analyzer"]
  Heuristics --> Store[("SQLite WAL Snapshots")]
  Heuristics --> API["FastAPI API + Read-Only MCP"]
  API --> Cockpit["Editorial Radial Graph Cockpit (ES Modules)"]
  Heuristics --> CLI["CLI Check (SARIF 2.1.0 + PR Brief)"]
```

- **100% Offline & Deterministic**: Zero paid cloud APIs or external LLM inference in the CI or analysis path.
- **Pre-Merge Supply-Chain Guardrail**: Pairs with `BlastRadius-IaC` (infrastructure blast radius) and `Aegis-MCP` (runtime AI firewall) to form a complete AppSec + Cloud + AI security triad.
- **Hardened Boundaries**: Strict Pydantic v2 contracts, non-root multi-stage container (`UID 10001`), OPA/Rego Dockerfile gates, and zero-emoji editorial UI.

## Tech Stack

| Layer | Technology | Role |
| :--- | :--- | :--- |
| Runtime & API | Python 3.12 · `uv` · FastAPI · Pydantic v2 | Typed HTTP API, CLI, and embedded read-only MCP |
| Persistence | SQLite (`WAL`) | Deterministic SHA-256 snapshot and PR diff storage |
| Frontend | Semantic HTML · CSS Tokens · Native ES Modules | Zero-bundler editorial radial dependency cockpit |
| Quality & SecOps | Ruff · Mypy (`--strict`) · Bandit · Xenon · Semgrep · Trivy · Gitleaks | Full `L2` 1:1 local-to-CI verification parity |

## Quick Start

### Prerequisites
- WSL 2 / Linux with `uv` (`>= 0.5`), `make`, and Docker (optional for container builds).

### Local Development
```bash
cp .env.example .env
make install
make dev
```
- **Application UI / Cockpit**: `http://127.0.0.1:8082`
- **OpenAPI Interactive Docs**: `http://127.0.0.1:8082/docs`
- **Health Probe**: `http://127.0.0.1:8082/healthz`

### Hardened Container Execution
```bash
make docker
```

## Configuration

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SUPPLY_APP_NAME` | `SupplyRadar` | Service display identifier |
| `SUPPLY_ENV` | `development` | Runtime environment (`development` / `production`) |
| `SUPPLY_PORT` | `8082` | HTTP bind port |
| `SUPPLY_DB_PATH` | `supply_radar.db` | Local SQLite WAL snapshot file path |

## Verification & Security Gates

Governed at **Level `L2`** under the workspace `L0–L4` Quality & DevSecOps standard:

```bash
make test   # Fast unit and integration test suite (>= 85% branch coverage)
make check  # Full 1:1 local parity gate matching GitHub Actions CI
```

### Repository Layout
```text
├── supply_radar/   # FastAPI service, deterministic graph engine, templates, and ES modules
├── tests/          # Deterministic unit, contract, and guardrail tests
├── scripts/        # Dual-Harness Claude Code guardrails (claude_supply_guard.py)
├── policy/         # OPA/Rego container hardening policies
├── .claude/        # Dual-Harness rules and deterministic lifecycle hooks
├── Dockerfile      # Multi-stage non-root container image (UID 10001)
└── Makefile        # Universal developer entrypoint (install, dev, test, check, docker)
```
