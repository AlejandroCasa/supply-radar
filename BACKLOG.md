# Technical Backlog & Architecture Roadmap — SupplyRadar

This file tracks prioritized engineering milestones, supply-chain security features, and technical debt for **SupplyRadar (`supply-radar`)**, replacing `Aegis-MCP` in Dual-Harness `slot_1` (`00:30 CET`).

## Sprint `2026-W51` (Kickoff · Dual-Harness `slot_1` · `L2`)

### P0 — Foundation & Dual-Harness Bootstrap
- [x] **[repo/init-and-dual-harness]** Initialize `L2` `python-service` skeleton (`uv`, FastAPI, Pydantic v2, `Makefile`, canonical 6-section `README.md`, SHA-pinned `.github/workflows/ci.yml`, hardened non-root `Dockerfile`, `policy/docker.rego`, `.claude/` Dual-Harness guardrails, and initial passing tests) (`2026-12-14`, `[[ADR-0058-supply-radar-sbom-slopsquatting-and-dependency-blast-radius]]`).

### P1 — Core Supply-Chain Graph Engine, Slopsquatting & Editorial Cockpit (`slot_1`)
- [x] **[engine/lockfile-and-cyclonedx-graph]** Deterministic offline parsers for `uv.lock`, `package-lock.json`, `Dockerfile` base images, and CycloneDX 1.5/1.6 JSON SBOMs constructing a directed transitive dependency graph (`nodes`, `edges`, `depth`, `direct_vs_transitive`, `blast_radius_score`) with 3 built-in realistic demo scenarios (`feat/w51-p1-sprint`, `c28d7bf`, `2026-12-16`) (Impact: High | Effort: M)
- [x] **[secops/ai-slopsquatting-and-typosquat-detector]** Deterministic offline AI slopsquatting, typosquatting (Damerau-Levenshtein <= 2, homoglyph/separator confusion against curated top-ecosystem registry snapshots), unpinned mutable tags (`:latest`, `@master`), and risky license (`GPL/AGPL/SSPL/Unknown`) heuristics loaded from versioned YAML catalogs (`feat/w51-p1-sprint`, `caa4778`, `2026-12-16`) (Impact: High | Effort: M)
- [x] **[secops/offline-osv-and-reachability-engine]** Offline advisory matcher (`OSV` JSON schema catalog) computing transitive CVE reachability paths (`root -> direct -> transitive -> vulnerable_pkg`) and deterministic remediation pins with zero external network calls (`feat/w51-p1-sprint`, `7482710`, `2026-12-16`) (Impact: High | Effort: M)
- [x] **[ui/editorial-radial-supply-cockpit]** Taste-driven zero-emoji interactive radial/layered SVG dependency cockpit (`app/templates/index.html` + native ES modules in `app/static/js/`) highlighting vulnerable/slopsquatted nodes, transitive reachability chains, license breakdown, and 1-click SVG/PNG export (`feat/w51-p1-sprint`, `e0da3c5`, `2026-12-16`, `[[ADR-0063-supply-radar-w51-p1-parsers-slopsquatting-osv-cockpit]]`) (Impact: High | Effort: M)

## Sprint `2026-W52` (CI/SARIF, PR Diff, MCP Companion & `v1.0.0` Path)

### P0 — Persistence, Diffing, CLI & MCP Suite Integration
- [ ] **[persistence/sqlite-wal-sbom-diff]** SQLite WAL snapshot store (`SHA-256` payload indexing) and structural PR dependency diffing (`base` vs `head`: newly added transitive packages, newly introduced CVEs, new slopsquatting flags, license drift) (Impact: High | Effort: M)
- [ ] **[cli/check-sarif-and-pr-brief]** Zero-server `supply-radar check` CLI with configurable CI gates (`--max-risk-score`, `--fail-on-slopsquat`, `--deny-licenses`), SARIF 2.1.0 output for GitHub Code Scanning, and collapsible Markdown+SVG PR Supply-Chain Brief (Impact: High | Effort: M)
- [ ] **[mcp/embedded-readonly-server-and-plugin]** Read-only MCP server (`analyze_supply_chain`, `diff_lockfiles`, `check_slopsquatting`, `export_policy`) over `stdio`/Streamable HTTP + publishable `plugins/supply-radar/` companion bundle paired with `BlastRadius-IaC` and `Aegis-MCP` (Impact: High | Effort: M)
