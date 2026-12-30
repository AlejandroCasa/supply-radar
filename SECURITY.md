# Security Policy

SupplyRadar is a deterministic, offline software supply-chain analyzer. Because it is designed to sit in pre-merge CI pipelines and to be queried by AI agents over MCP, we treat vulnerabilities in it as supply-chain risks in their own right.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `main` (`Unreleased`) | Yes |
| `1.0.x` | Yes |
| `< 1.0.0` | No |

Security fixes land on `main` first and are released as a new patch version of the latest supported minor line.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue, discussion, or pull request for a suspected vulnerability.

Report it privately through one of these channels:

1. **GitHub Security Advisories** (preferred): open a draft advisory from the repository's **Security** tab via **Report a vulnerability**.
2. **Email**: `a.casarodriguez@gmail.com`, with the subject prefix `[SupplyRadar Security]`.

Please include:

- The affected version or commit SHA and the component (for example `supply_radar/engine/parsers/`, the MCP server, `k8s/`, or the `Dockerfile`).
- A description of the issue and its impact.
- Minimal reproduction steps or a proof-of-concept input (for example, a crafted lockfile or SBOM).
- Any suggested remediation.

## Response Targets

| Stage | Target |
| :--- | :--- |
| Acknowledgement of report | Within 3 business days |
| Initial triage and severity assessment (CVSS v3.1) | Within 7 calendar days |
| Fix or mitigation for Critical / High severity | Within 30 calendar days |
| Fix or mitigation for Medium / Low severity | Next scheduled release, or within 90 calendar days |
| Coordinated public disclosure | After a fix is released, or 90 days after the report, whichever comes first |

Reporters are credited in the advisory and `CHANGELOG.md` unless they ask to remain anonymous.

## Scope

In scope:

- **`supply_radar/`**: the FastAPI service, CLI, lockfile/SBOM parsers, graph engine, slopsquatting/OSV/license heuristics, SQLite snapshot store, PR diff engine, SARIF and PR-brief renderers, and the editorial UI (templates and ES modules).
- **MCP server**: the read-only MCP tools (`analyze_supply_chain`, `diff_lockfiles`, `check_slopsquatting`, `export_policy`) over `stdio` and Streamable HTTP, including Origin validation and tool-input handling.
- **`Dockerfile`**: the multi-stage, digest-pinned, non-root (`UID 10001`) container image and `policy/docker.rego`.
- **`k8s/`**: the hardened `Deployment`, `Service`, and `NetworkPolicy` manifests and `policy/k8s.rego`.
- **CI supply chain**: `.github/workflows/ci.yml`, `scripts/install_l3_tool.py`, and the pinned toolchain.

Out of scope:

- Vulnerabilities in third-party dependencies that are already publicly disclosed (please report those upstream; we track them via `pip-audit`, `osv-scanner`, and `trivy`).
- Findings that require a compromised host, a malicious local administrator, or deliberately disabled guardrails.
- Inaccurate results caused by stale offline catalogs, unless they let an attacker evade a gate by design.
- Volumetric denial of service against a self-hosted deployment.

## Security Invariants

Reports showing a violation of any of these guarantees are treated as at least High severity:

1. **Offline by default**: analysis, CI gates, and MCP tools make no network calls. Outbound access happens only through explicit opt-in commands (`supply-radar catalog sync`, `--verify-registry`), which carry SSRF and DNS-pinning guards. The Kubernetes `NetworkPolicy` grants zero egress.
2. **Read-only analysis**: SupplyRadar never mutates package registries, repositories, or the lockfiles it inspects. The MCP surface exposes read-only tools only.
3. **Deterministic results**: identical inputs and catalogs produce identical graphs, findings, and verdicts.
4. **Hostile-input safety**: untrusted lockfiles, SBOMs, and request bodies are size-bounded, parsed without code execution, and rendered with XML/SVG sanitization.
5. **Least privilege at runtime**: the container and pod run as non-root `UID 10001` with a read-only root filesystem, all Linux capabilities dropped, no privilege escalation, and no service-account token.
6. **Traceable suppressions**: risk suppressions must name an exact package version, a justification, and an expiry date, and they fail closed once expired.
