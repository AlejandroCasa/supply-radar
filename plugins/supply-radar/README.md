# SupplyRadar MCP plugin

Read-only, offline supply-chain tools for MCP hosts. Third member of the
`BlastRadius-IaC` (infrastructure blast radius) / `Aegis-MCP` (policy gateway)
triad: SupplyRadar covers the dependency graph.

| Tool | Purpose |
| --- | --- |
| `analyze_supply_chain` | Blast radius, graph, findings, OSV CVEs, and licenses for a `uv.lock`, `package-lock.json`, CycloneDX JSON SBOM, or Dockerfile |
| `diff_lockfiles` | Base-vs-head PR diff from inline content and/or stored snapshot ids (read-only SQLite) |
| `check_slopsquatting` | AI slopsquatting, typosquatting, and confusable-name checks against the offline registry snapshot |
| `export_policy` | Deterministic `rego`, `ci-gates`, or `aegis-companion` policy bundles |

Every tool is annotated `readOnlyHint: true`, `destructiveHint: false`,
`idempotentHint: true`, and `openWorldHint: false`. Nothing calls the network,
and snapshot lookups open the database with `mode=ro`. A missing database is
reported as a tool error and is never created.

## Install

```bash
git clone https://github.com/AlejandroCasa/supply-radar.git
cd supply-radar && uv sync --frozen
export SUPPLY_RADAR_HOME="$PWD"
export SUPPLY_RADAR_DB_PATH="$PWD/supply_radar.db"   # optional, for snapshot diffs
```

Then register `mcp_config.json` with your MCP host. It defines two servers;
enable exactly one of them.

## Direct stdio (`supply-radar`)

```bash
uv run --directory "$SUPPLY_RADAR_HOME" supply-radar mcp --db-path "$SUPPLY_RADAR_DB_PATH"
# equivalent module entrypoint
uv run python -m supply_radar.mcp_stdio --db-path "$SUPPLY_RADAR_DB_PATH"
```

The server reads newline-delimited JSON-RPC 2.0 on stdin and writes responses to
stdout. Diagnostics go to stderr. It supports protocol versions `2024-11-05` and
`2025-03-26`.

## Streamable HTTP (`/mcp`)

```bash
uv run uvicorn supply_radar.main:app --host 127.0.0.1 --port 8082
curl -s http://127.0.0.1:8082/mcp \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

- Requests return `200` with a JSON-RPC response. Notifications return `202`.
- `initialize` issues an `Mcp-Session-Id` header. The server is stateless, so
  the header is only echoed back.
- `GET /mcp` returns `405` with a capability summary because the server offers
  no SSE stream.
- Bodies above the message cap are rejected with `413`, and non-loopback
  `Origin` headers with `403`. Bind to `127.0.0.1` only.

## Aegis-MCP wrapping (`supply-radar-aegis`)

The `supply-radar-aegis` entry runs the same stdio server behind
`aegis-mcp-wrap` (`aegis-mcp-gateway==1.0.0`) with a default-deny policy:

| Policy | Use |
| --- | --- |
| `examples/policies/aegis-companion-prod.yaml` | Production default: 4 allowed tools, byte caps, taint rules, 60 req/min |
| `examples/policies/aegis-companion-dev.yaml` | Local development: same allow-list with relaxed rate limits |
| `examples/policies/ci-gate-thresholds.yaml` | `supply-radar check` thresholds for CI |

To regenerate any of them deterministically, call `export_policy` with
`target: "aegis-companion"`, `"ci-gates"`, or `"rego"`.
