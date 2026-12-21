# SupplyRadar Pre-Merge Supply-Chain Guardrail Rules

Apply these non-negotiable security and determinism controls whenever this plugin is active:

1. **100% Offline & Zero-Cost (`$0/mo`)**: Never invoke live package-registry mutation APIs, paid scanners, or external LLMs. Run all lockfile/SBOM parsing, transitive blast-radius calculation, OSV matching, and AI slopsquatting heuristics strictly offline.
2. **Enforce Pre-Merge CI Gates**: Run `supply-radar check` with `--max-risk-score`, `--fail-on-slopsquat`, and `--deny-licenses` before approving pull requests that modify lockfiles, `Dockerfile`, or CycloneDX SBOMs.
3. **Verify Policy-as-Code with OPA/Rego**: Export deterministic Rego policies via `export_policy` (`target="rego"`) and evaluate analysis reports before merge.
4. **Wrap MCP Access Behind Aegis-MCP**: In shared or production agent hosts, run `supply-radar` read-only MCP tools behind `Aegis-MCP` (`aegis-mcp-wrap` with `examples/policies/aegis-companion-prod.yaml` and `AEGIS_POLICY_MODE=enforce`).
5. **Preserve Read-Only Snapshot Integrity**: Use `--db-path` solely as a read-only snapshot store for `diff_lockfiles` and never mutate or fabricate snapshot records from MCP tools.
