# SupplyRadar

![Quality Tier](https://img.shields.io/badge/Quality_Tier-L3-1E40AF)
![Archetype](https://img.shields.io/badge/Archetype-python--service-0F172A)

Deterministic, zero-cost (`$0/mes`) offline software supply-chain analyzer (`v1.0.0`) that ingests 12 lockfile, SBOM, container, and CI workflow formats to map transitive dependency blast radius, CVE reachability, license risk, and AI slopsquatting anomalies.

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

Editorial cockpit captures (high-DPI 2x, metadata-stripped with `exiftool`). Each PNG links to its standalone sanitized SVG export in [`docs/assets/`](docs/assets/):

| Risk-First Radial Cockpit & What-If | Pull Request Supply-Chain Diff |
| :---: | :---: |
| [![Risk-First radial cockpit](docs/assets/cockpit-risk-first.png)](docs/assets/cockpit-risk-first.svg) | [![PR diff cockpit](docs/assets/cockpit-pr-diff.png)](docs/assets/cockpit-pr-diff.svg) |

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

## Supported Scope & Known Limitations

### Input Formats

`supply-radar check <path>` auto-detects the format (`--format auto`). Pointing it at a repository directory (`supply-radar check .`) merges every supported artifact into one graph.

| `InputFormat` | Ecosystem | Dependency scope source | Integrity / hard-signal data |
| :--- | :--- | :--- | :--- |
| `uv.lock` | PyPI | `dev-dependencies` groups (dev-only reachability) | wheel/sdist hashes, sdist-only, direct URLs |
| `poetry.lock` | PyPI | `category` / `groups` | file hashes, direct URLs |
| `requirements.txt` | PyPI | none (`unknown`) | `--hash` pins, direct URLs, unpinned specifiers |
| `package-lock.json` | npm | `dev` / `devOptional` flags | `integrity`, `hasInstallScript`, non-registry sources |
| `pnpm-lock.yaml` | npm | `dev` flags / importer sections | `integrity`, `requiresBuild` |
| `yarn.lock` | npm | none (`unknown`) | `integrity`, non-registry sources |
| `Cargo.lock` | crates.io | none (`unknown`) | `checksum`, git sources |
| `go.mod` | Go modules | none (`unknown`); `// indirect` kept as a marker | no hashes (no `go.sum`); pseudo-versions, `replace` directives |
| `cyclonedx-json` | multi (from `purl`) | component `scope` / dev properties | component hashes |
| `spdx-json` | multi (from `purl`) | `DEV_` / `TEST_DEPENDENCY_OF` relationships | package checksums |
| `Dockerfile` | container images | none (`unknown`) | mutable tags vs `@sha256:` digests |
| `github-actions` | GitHub Actions | none (`unknown`) | mutable refs vs full commit SHAs |

### Analysis Capabilities

| Capability | Behavior |
| :--- | :--- |
| `prod` vs `dev` scope | Every node is tagged `prod`, `dev`, or `unknown`. Formats without scope metadata report `unknown` rather than guessing. |
| Import reachability (`--source-dir`) | Python is parsed with the stdlib `ast`. JS/TS (`.js .mjs .cjs .jsx .ts .tsx .mts .cts`) is scanned at the token level for ES `import`/`export ... from`, side-effect imports, CommonJS `require()`, and dynamic `import()`. Findings are tagged `IMPORTED_IN_PROD`, `LOCKFILE_ONLY`, or `DEV_ONLY`, and imports under test paths never count as production usage. |
| Lockfile hard signals | `missing_integrity_hash`, `direct_url_dependency`, `sdist_only_package`, and `npm_lifecycle_script`, read straight from the lockfile. Nothing is executed. |
| Slopsquatting / typosquatting | Damerau-Levenshtein and SymSpell matching against a bundled trusted-package catalog (`--trusted-catalog` to replace it). |
| OSV advisories | Offline matching against the bundled advisory snapshot or a local `--osv-bundle` (`.json`, `.zip`, or a directory), with PEP 440, SemVer, and Go pseudo-version range evaluation, reachability paths, and remediation pins. |
| Suppressions | `.supply-radar-ignore.yaml`, resolved next to the scan target, and OpenVEX v0.2.0 (`--vex`). Every entry needs a `justification` and an `expires` TTL, and expired entries become findings. `--fail-on-new-only` with `--base` gates only regressions. |
| Outputs | Text, JSON, SARIF 2.1.0 (`--sarif-out`), and a Markdown + SVG PR Brief (`--brief-out`). |
| MCP (read-only) | `analyze_supply_chain`, `diff_lockfiles`, `check_slopsquatting`, and `export_policy` over `stdio` or Streamable HTTP. |
| Cockpit | Radial dependency graph with a risk-first subgraph (140-node default cap, `Render all` to lift), PR diff view, and what-if remediation toggles. |

### Known Limitations

- **Offline by design**: advisories and the trusted catalog are bundled snapshots, so new CVEs and newly published packages appear only after you refresh them (`supply-radar catalog sync` or a local `--osv-bundle`). `--verify-registry` is the only network path and is opt-in.
- **License data depends on the input**: `uv.lock`, `poetry.lock`, `requirements.txt`, and most lockfiles carry no license metadata, so their packages are reported as `missing_license` (`unknown`). Use a CycloneDX/SPDX SBOM for authoritative license gating.
- **Reachability is import-level, not call-graph**: a package imported in production is `IMPORTED_IN_PROD` even if the vulnerable function is never called. Go, Cargo, container, and Actions nodes get no import status.
- **Name-similarity heuristics can misfire** on legitimate forks and companion packages (for example `*-binary` or `*2` variants). Review each alert and add vetted names through a local `--trusted-catalog`, or suppress them with a TTL-bound entry.
- **Input bounds**: each artifact is capped at 2 MiB and 10,000 nodes.
- **Formats without scope metadata** (`requirements.txt`, `yarn.lock`, `Cargo.lock`, `go.mod`, `Dockerfile`, `github-actions`) report dependencies as `unknown` scope, so `prod`/`dev` filtering cannot separate them. Combine them with `--source-dir` or a scope-aware SBOM.

### Recommended Practices

- Run `supply-radar check . --sarif-out supply-radar.sarif --brief-out brief.md` in CI and gate with `--max-risk-score`, `--fail-on-slopsquat`, and `--deny-licenses`.
- On pull requests, pass `--base <main lockfile or check JSON> --fail-on-new-only` so pre-existing risk does not block unrelated changes.
- Add `--source-dir .` to separate production-reachable findings from lockfile-only noise.
- Pin container images and GitHub Actions to digests or full commit SHAs, and keep suppressions narrow (exact versions) with short TTLs.
