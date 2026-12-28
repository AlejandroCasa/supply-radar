# SupplyRadar

![Quality Tier](https://img.shields.io/badge/Quality_Tier-L3-1E40AF)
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
- **Hardened Boundaries**: Strict Pydantic v2 contracts, digest-pinned non-root multi-stage container (`UID 10001`), hardened Kubernetes manifests with default-deny networking, OPA/Rego Dockerfile and workload gates, and zero-emoji editorial UI.

## Tech Stack

| Layer | Technology | Role |
| :--- | :--- | :--- |
| Runtime & API | Python 3.12 · `uv` · FastAPI · Pydantic v2 | Typed HTTP API, CLI, and embedded read-only MCP |
| Persistence | SQLite (`WAL`) | Deterministic SHA-256 snapshot and PR diff storage |
| Frontend | Semantic HTML · CSS Tokens · Native ES Modules | Zero-bundler editorial radial dependency cockpit |
| Quality & SecOps | Ruff · Mypy (`--strict`) · Bandit · Xenon · Semgrep · Zizmor · pip-audit | Full `L3` 1:1 local-to-CI static verification parity |
| Supply Chain & Dynamic | Gitleaks · osv-scanner · GuardDog · Syft (CycloneDX) · Schemathesis · mutmut · promptfoo | `L3` secrets, SCA, SBOM, API fuzzing, mutation, and offline MCP red-team gates |
| Deployment & Policy | Docker (`@sha256:`-pinned) · Kubernetes · OPA/Rego (`conftest`) · Trivy · Nuclei | `L3` container, manifest, image-scan, and live DAST gates |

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

### Kubernetes Deployment
```bash
make k8s-policy                  # OPA/Rego workload hardening gate
kubectl apply -f k8s/            # Deployment, ClusterIP Service, default-deny NetworkPolicy
kubectl port-forward svc/supply-radar 8082:8082
```

## Configuration

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SUPPLY_APP_NAME` | `SupplyRadar` | Service display identifier |
| `SUPPLY_ENV` | `development` | Runtime environment (`development` / `production`) |
| `SUPPLY_PORT` | `8082` | HTTP bind port |
| `SUPPLY_DB_PATH` | `supply_radar.db` | Local SQLite WAL snapshot file path |

## Verification & Security Gates

Governed at **Level `L3`** under the workspace `L0–L4` Quality & DevSecOps standard. Every gate below runs verbatim in GitHub Actions (`quality-l3`, `security-l3`, `dynamic-l3`, `policy-l3`, `container-l3`), enforced by `tests/test_ci_parity.py`:

```bash
make test          # Unit, contract, and guardrail suite (>= 90% branch coverage, zero warnings)
make check         # Lint, strict types, SAST, complexity, coverage, dogfood self-audit, wheel smoke
make check-l3      # check + API fuzzing (schemathesis), mutation (mutmut), MCP red-team (promptfoo)
make security-l3   # zizmor/semgrep/pip-audit, gitleaks, osv-scanner, guarddog + SBOM,
                   # k8s-policy, trivy-config, container-policy, trivy-image, nuclei DAST
make l3            # check-l3 + security-l3
```

See [`SECURITY.md`](SECURITY.md) for private vulnerability reporting and [`CHANGELOG.md`](CHANGELOG.md) for release notes.

### Repository Layout
```text
├── supply_radar/   # FastAPI service, deterministic graph engine, templates, and ES modules
├── tests/          # Deterministic unit, contract, policy, and guardrail tests
├── scripts/        # L3 gate runners, pinned tool installer, and Dual-Harness guardrails
├── policy/         # OPA/Rego Dockerfile (docker.rego) and Kubernetes (k8s.rego) policies
├── k8s/            # Hardened Deployment, ClusterIP Service, and default-deny NetworkPolicy
├── dast/           # Offline nuclei DAST templates for the live container
├── redteam/        # Offline promptfoo MCP red-team suite (no LLM keys)
├── security/       # Reviewed supply-chain allowlists (guarddog)
├── plugins/        # Read-only MCP companion plugin bundle
├── .claude/        # Dual-Harness rules and deterministic lifecycle hooks
├── Dockerfile      # Multi-stage, digest-pinned, non-root container image (UID 10001)
├── CHANGELOG.md    # Keep a Changelog release history
├── SECURITY.md     # Supported versions and private vulnerability disclosure
└── Makefile        # Universal developer entrypoint (install, dev, test, check, l3)
```
