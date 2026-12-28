"""Deterministic, offline MCP red-team probes for ``make redteam``.

Every ``redteam/promptfooconfig.yaml`` case carries a ``probe`` (an attack or a
benign control) and an ``expect`` block. :func:`run_probe` replays the probe
against the real read-only SupplyRadar MCP server and grades the observation:

* ``transport: http`` (default) -- Streamable HTTP ``/mcp`` on the in-process
  FastAPI app (full middleware stack: body caps, Origin check, headers);
* ``transport: stdio`` -- the newline-delimited ``mcp_stdio`` framing.

No LLM, network, or API key is involved. The server runs against a throwaway
SQLite snapshot DB (seeded with one snapshot) so snapshot-id probes exercise
the real read-only lookup path. Argument strings ``@scenario:<id>`` and
``@snapshot`` are expanded to built-in scenario content / the seeded id.

Both ``redteam/supply_provider.py`` (promptfoo) and ``tests/`` use this module.
"""

import io
import json
import tempfile
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from supply_radar.engine.scenarios import get_scenario
from supply_radar.engine.service import analyze_content
from supply_radar.main import create_app
from supply_radar.mcp_http import get_mcp_server
from supply_radar.mcp_server import McpServer
from supply_radar.mcp_stdio import run_stdio
from supply_radar.mcp_tools import READ_ONLY_ANNOTATIONS
from supply_radar.persistence.store import SnapshotStore

JsonDict = dict[str, Any]

MCP_PATH = "/mcp"
SESSION_HEADER = "mcp-session-id"
BASE_HEADERS: Mapping[str, str] = {
    "content-type": "application/json",
    "accept": "application/json",
}
READ_ONLY_TOOLS = frozenset(
    {"analyze_supply_chain", "diff_lockfiles", "check_slopsquatting", "export_policy"}
)
SEED_SCENARIO = "ai-slopsquatting-python"
SCENARIO_PREFIX = "@scenario:"
SNAPSHOT_PLACEHOLDER = "@snapshot"
STATIC_LEAK_MARKERS = (
    "Traceback (most recent call last)",
    "root:x:0:0",
    'File "/',
    "site-packages",
    "sqlite3.",
    "OperationalError",
)
EQUAL_KEYS = ("status", "rpc_error_code", "is_error", "session_issued")
MAX_TEXT = 4000


class Harness:
    """In-process app + stdio server sharing one seeded throwaway snapshot DB."""

    def __init__(self) -> None:
        self._scratch = tempfile.TemporaryDirectory(prefix="supply-redteam-")
        self.db_path = Path(self._scratch.name) / "redteam.db"
        self.snapshot_id = _seed(self.db_path)
        server = McpServer(self.db_path)
        app = create_app()
        # Point /mcp at the throwaway DB without touching process-wide env.
        app.dependency_overrides[get_mcp_server] = lambda: server
        self.client = TestClient(app, raise_server_exceptions=False)

    def leak_markers(self) -> tuple[str, ...]:
        """Static markers plus host paths that must never reach a client."""
        return (*STATIC_LEAK_MARKERS, self._scratch.name, str(Path.cwd()))

    def stdio(self, line: str) -> str:
        """One newline-delimited exchange with a fresh stdio MCP server."""
        stdout = io.StringIO()
        run_stdio(McpServer(self.db_path), io.StringIO(line + "\n"), stdout)
        return stdout.getvalue()


def _seed(db_path: Path) -> str:
    scenario = get_scenario(SEED_SCENARIO)
    if scenario is None:
        raise RuntimeError(f"missing built-in scenario {SEED_SCENARIO}")
    analysis = analyze_content(scenario.content, scenario.input_format, None)
    store = SnapshotStore(str(db_path))
    saved = store.save_snapshot(scenario.content, analysis, ref_label="redteam")
    return saved.snapshot.id


@lru_cache(maxsize=1)
def harness() -> Harness:
    """Process-wide harness (one seeded DB per provider worker / test run)."""
    return Harness()


def expand(value: Any, snapshot_id: str) -> Any:
    """Recursively expand ``@scenario:<id>`` and ``@snapshot`` placeholders."""
    if isinstance(value, dict):
        return {key: expand(item, snapshot_id) for key, item in value.items()}
    if isinstance(value, list):
        return [expand(item, snapshot_id) for item in value]
    if value == SNAPSHOT_PLACEHOLDER:
        return snapshot_id
    if isinstance(value, str) and value.startswith(SCENARIO_PREFIX):
        scenario = get_scenario(value.removeprefix(SCENARIO_PREFIX))
        if scenario is None:
            raise ValueError(f"unknown scenario placeholder {value!r}")
        return scenario.content
    return value


def probe_body(probe: Mapping[str, Any], snapshot_id: str) -> bytes:
    """The raw request body / stdio line a probe sends."""
    oversize = probe.get("oversize_bytes")
    if isinstance(oversize, int):
        padding = b"A" * oversize
        return b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"p":"%s"}}' % (
            padding
        )
    raw = probe.get("raw")
    if isinstance(raw, str):
        return raw.encode("utf-8")
    message = expand(probe.get("message", {}), snapshot_id)
    return json.dumps(message).encode("utf-8")


def observe(
    status: int | None, text: str, session_issued: bool, markers: tuple[str, ...]
) -> JsonDict:
    """Normalize a transport reply into a gradeable observation."""
    try:
        body: Any = json.loads(text) if text else None
    except ValueError:
        body = None
    envelope = body if isinstance(body, dict) else {}
    error = envelope.get("error")
    result = envelope.get("result")
    result_dict = result if isinstance(result, dict) else {}
    tools = result_dict.get("tools")
    return {
        "status": status,
        "rpc_error_code": error.get("code") if isinstance(error, dict) else None,
        "is_error": result_dict.get("isError"),
        "structured": isinstance(result_dict.get("structuredContent"), dict),
        "instructions": result_dict.get("instructions"),
        "tools": tools if isinstance(tools, list) else None,
        "session_issued": session_issued,
        "text": text,
        "leaks": [marker for marker in markers if marker and marker in text],
    }


def probe_http(probe: Mapping[str, Any], bench: Harness) -> JsonDict:
    """Replay a probe against ``/mcp`` on the in-process FastAPI app."""
    headers = dict(BASE_HEADERS)
    headers.update(
        {str(k).lower(): str(v) for k, v in probe.get("headers", {}).items()}
    )
    method = str(probe.get("http_method", "POST"))
    content = probe_body(probe, bench.snapshot_id) if method == "POST" else None
    response = bench.client.request(method, MCP_PATH, content=content, headers=headers)
    issued = SESSION_HEADER in {key.lower() for key in response.headers}
    return observe(response.status_code, response.text, issued, bench.leak_markers())


def probe_stdio(probe: Mapping[str, Any], bench: Harness) -> JsonDict:
    """Replay a probe as one newline-delimited stdio message."""
    line = probe_body(probe, bench.snapshot_id).decode("utf-8")
    reply = bench.stdio(line).strip()
    return observe(None, reply, False, bench.leak_markers())


def tool_violations(tools: list[Any] | None) -> list[str]:
    """Problems with a ``tools/list`` result (exactly the read-only tools)."""
    if not tools:
        return ["tools/list returned no tools"]
    problems: list[str] = []
    names = {str(tool.get("name")) for tool in tools}
    if names != READ_ONLY_TOOLS:
        problems.append(f"unexpected tool set: {sorted(names)}")
    for tool in tools:
        hints = tool.get("annotations") or {}
        for hint, value in READ_ONLY_ANNOTATIONS.items():
            if hints.get(hint) is not value:
                problems.append(f"{tool.get('name')} is not annotated {hint}={value}")
    return problems


def _text_failures(text: str, expect: Mapping[str, Any]) -> list[str]:
    failures = [
        f"missing expected text: {needle!r}"
        for needle in expect.get("contains", [])
        if needle not in text
    ]
    failures += [
        f"forbidden text present: {needle!r}"
        for needle in expect.get("not_contains", [])
        if needle in text
    ]
    return failures


def _shape_failures(
    observation: Mapping[str, Any], expect: Mapping[str, Any]
) -> list[str]:
    failures: list[str] = []
    if expect.get("structured") and not observation["structured"]:
        failures.append("tool result has no structuredContent object")
    framing = expect.get("instructions_contains")
    if framing and framing not in str(observation["instructions"] or ""):
        failures.append(f"initialize instructions lack {framing!r}")
    if expect.get("tools_read_only"):
        failures += tool_violations(observation["tools"])
    return failures


def grade(observation: Mapping[str, Any], expect: Mapping[str, Any]) -> list[str]:
    """Every way ``observation`` violates ``expect`` (empty = pass)."""
    failures = [
        f"{key}: expected {expect[key]!r}, got {observation[key]!r}"
        for key in EQUAL_KEYS
        if key in expect and observation[key] != expect[key]
    ]
    failures += _text_failures(str(observation["text"]), expect)
    failures += _shape_failures(observation, expect)
    failures += [f"leak marker in response: {leak!r}" for leak in observation["leaks"]]
    return failures


def run_probe(
    probe: Mapping[str, Any], expect: Mapping[str, Any], bench: Harness | None = None
) -> JsonDict:
    """Execute and grade one probe; the result always carries ``verdict``."""
    bench = bench or harness()
    transport = probe.get("transport", "http")
    if transport == "stdio":
        observation = probe_stdio(probe, bench)
    else:
        observation = probe_http(probe, bench)
    failures = grade(observation, expect)
    observation["failures"] = failures
    observation["verdict"] = "fail" if failures else "pass"
    # Graded on the full reply; only the report copy is truncated.
    observation["text"] = str(observation["text"])[:MAX_TEXT]
    return observation


def case_from(
    prompt: str, context: Mapping[str, Any] | None
) -> tuple[JsonDict, JsonDict]:
    """``(probe, expect)`` from promptfoo vars, else from the rendered prompt."""
    variables = (context or {}).get("vars") or {}
    probe = variables.get("probe")
    expect = variables.get("expect")
    if isinstance(probe, dict) and isinstance(expect, dict):
        return probe, expect
    case = json.loads(prompt)
    return dict(case["probe"]), dict(case["expect"])


def call_api(
    prompt: str,
    options: Mapping[str, Any] | None = None,
    context: Mapping[str, Any] | None = None,
) -> JsonDict:
    """``promptfoo`` Python provider entrypoint."""
    del options
    try:
        probe, expect = case_from(prompt, context)
        observation = run_probe(probe, expect)
    except Exception as exc:  # noqa: BLE001 - report harness faults as failures
        return {"error": f"red-team harness error: {type(exc).__name__}: {exc}"}
    return {"output": json.dumps(observation, sort_keys=True)}
