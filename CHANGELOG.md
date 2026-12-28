# Changelog

All notable changes to SupplyRadar are documented in this file.

The format is based on [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Hardened Kubernetes manifests in `k8s/`: a non-root (`UID/GID 10001`) `Deployment` with a read-only root filesystem, all capabilities dropped, `RuntimeDefault` seccomp, no service-account token, bounded CPU/memory, `/healthz` liveness and readiness probes, and an `emptyDir` at `/tmp`; a `ClusterIP` `Service` on port `8082`; and a `default-deny-all` `NetworkPolicy` with a single TCP `8082` ingress allowance and zero egress.
- OPA/Rego workload policy `policy/k8s.rego` covering `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, `Job`, and `CronJob` (non-root, read-only root filesystem, no privilege escalation, not privileged, `ALL` capabilities dropped, CPU/memory limits, probes, and pinned non-`latest` images).
- `make k8s-policy` (`conftest`) and `make trivy-config` gates, aggregated in `make security-l3` and mirrored 1:1 by the new `policy-l3` CI job.
- L3 verification gates with 1:1 local-to-CI parity: OpenAPI contract fuzzing (`schemathesis`), scoped mutation testing (`mutmut`), offline MCP red-team suite (`promptfoo`, no LLM keys), secrets scanning (`gitleaks`), lockfile SCA (`osv-scanner`), supply-chain verification (`guarddog`) with a CycloneDX SBOM (`syft`), container image scanning (`trivy image`), and live container DAST (`nuclei`).
- `SECURITY.md` disclosure policy and this changelog.

### Changed

- Quality tier raised from `L2` to `L3`; the branch-coverage floor is now `>= 90%` everywhere it is declared.
- `Dockerfile` base images are pinned to immutable `@sha256:` manifest digests, and `policy/docker.rego` now denies any external `FROM` image lacking a digest (`scratch` and build-stage references are exempt).
- CI tools are installed from pinned GitHub release assets verified against their published SHA-256 manifests.

### Security

- Self-audit suppressions in `.supply-radar-ignore.yaml` remain narrowed to exact package versions with a bounded TTL (`2027-06-30`), and are now asserted to be unexpired by the test suite.

## [0.1.0] - 2026-12-27

### Added

- **W52 P2 - Architectural hardening**: streaming ASGI request-body limit covering chunked transfers, strict security response headers (`CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`), and fail-closed `defusedxml` SVG sanitization; canonical Package URL (`purl`) node identity with hardened PEP 440, SemVer, and Go pseudo-version comparison; a declarative `LockfileParser` registry with unified multi-file repository scans (`supply-radar check .`) and SymSpell-indexed slopsquatting checks; isolated wheel smoke testing and self-audit dogfooding in CI.
- **W52 P1 - Ecosystem depth and UX**: offline parsers for `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `requirements.txt`, `go.mod`, `Cargo.lock`, SPDX JSON SBOMs, and GitHub Actions workflows; a visual PR diff view and live what-if remediation toggles (`POST /api/v1/whatif`); opt-in custom OSV bundles and trusted catalogs with an SSRF-guarded `supply-radar catalog sync`; production vs. development dependency scopes with offline AST import reachability; lockfile hard signals (missing hashes, direct URLs, sdist-only packages, npm lifecycle scripts) and opt-in `--verify-registry`; OpenVEX and `.supply-radar-ignore.yaml` TTL-bound suppressions with a differential `--fail-on-new-only` gate; and a risk-first subgraph cockpit view with a node-cap guard.
- **W52 P0 - Persistence, CLI, and MCP**: Apache-2.0 packaging under the `supply_radar` namespace; SQLite WAL snapshot store with structural PR dependency diffing; the `supply-radar check` CLI with configurable CI gates, SARIF 2.1.0 output, and a Markdown + SVG PR brief; and a read-only MCP server (`stdio` / Streamable HTTP) with a companion plugin bundle.
- **W51 - Foundation and core engine**: Dual-Harness `python-service` skeleton with a hardened non-root multi-stage container and `policy/docker.rego`; deterministic offline parsers for `uv.lock`, `package-lock.json`, `Dockerfile`, and CycloneDX 1.5/1.6 SBOMs building a transitive dependency graph with blast-radius scoring; offline AI slopsquatting, typosquatting, mutable-tag, and risky-license heuristics; an offline OSV advisory matcher with reachability paths and remediation pins; and a zero-emoji editorial radial SVG supply cockpit.

[Unreleased]: https://github.com/AlejandroCasa/supply-radar/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/AlejandroCasa/supply-radar/releases/tag/v0.1.0
