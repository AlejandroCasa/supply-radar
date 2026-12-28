"""Tests for the read-only SupplyRadar MCP server and its transports."""

from __future__ import annotations

import hashlib
import io
import json
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from supply_radar import __version__, mcp_http, mcp_stdio
from supply_radar import api as api_module
from supply_radar.cli import main as cli_main
from supply_radar.engine.models import MAX_INPUT_BYTES
from supply_radar.engine.scenarios import get_scenario
from supply_radar.engine.service import analyze_content
from supply_radar.exporters.policy import (
    PolicyConfigError,
    build_policy_config,
    render_policy,
)
from supply_radar.main import app
from supply_radar.mcp_http import get_mcp_server, origin_allowed
from supply_radar.mcp_server import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    LATEST_PROTOCOL_VERSION,
    MAX_MESSAGE_BYTES,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    McpServer,
)
from supply_radar.mcp_tools import (
    READ_ONLY_ANNOTATIONS,
    TOOLS_BY_NAME,
    ToolContext,
    ToolSpec,
)
from supply_radar.persistence.store import SnapshotStore, read_only_snapshot

UV_SCENARIO = get_scenario("ai-slopsquatting-python")
NPM_SCENARIO = get_scenario("npm-transitive-pollution")
assert UV_SCENARIO is not None
assert NPM_SCENARIO is not None
UV_LOCK = UV_SCENARIO.content
NPM_LOCK = NPM_SCENARIO.content
TOOL_NAMES = {
    "analyze_supply_chain",
    "diff_lockfiles",
    "check_slopsquatting",
    "export_policy",
}

JsonObject = dict[str, Any]


# --------------------------------------------------------------------------- #
# Helpers & fixtures
# --------------------------------------------------------------------------- #


def rpc(method: str, params: JsonObject | None = None, rid: int = 1) -> JsonObject:
    message: JsonObject = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        message["params"] = params
    return message


def request(server: McpServer, method: str, params: JsonObject | None = None) -> Any:
    response = server.handle(rpc(method, params))
    assert response is not None
    return response


def call_tool(server: McpServer, name: str, arguments: Any) -> JsonObject:
    response = request(server, "tools/call", {"name": name, "arguments": arguments})
    assert "result" in response, response
    result: JsonObject = response["result"]
    return result


def error_code(response: JsonObject | None) -> int:
    assert response is not None
    code: int = response["error"]["code"]
    return code


@pytest.fixture()
def server() -> McpServer:
    return McpServer()


@pytest.fixture()
def snapshot_db(tmp_path: Path) -> tuple[Path, str, str]:
    """A populated snapshot DB plus base (npm) and head (uv) snapshot ids."""
    db_path = tmp_path / "snapshots.db"
    store = SnapshotStore(db_path)
    base = store.save_snapshot(NPM_LOCK, analyze_content(NPM_LOCK))
    head = store.save_snapshot(UV_LOCK, analyze_content(UV_LOCK))
    return db_path, base.snapshot.id, head.snapshot.id


def db_state(path: Path) -> tuple[str, int]:
    """SHA-256 of the main DB file plus its mtime (WAL sidecars excluded)."""
    return hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_mtime_ns


# --------------------------------------------------------------------------- #
# JSON-RPC lifecycle
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("version", ["2024-11-05", "2025-03-26"])
def test_initialize_echoes_supported_version(server: McpServer, version: str) -> None:
    result = request(server, "initialize", {"protocolVersion": version})["result"]
    assert result["protocolVersion"] == version
    assert result["capabilities"] == {"tools": {"listChanged": False}}
    assert result["serverInfo"] == {"name": "supply-radar", "version": __version__}
    assert "untrusted" in result["instructions"]


def test_initialize_offers_latest_for_unknown_version(server: McpServer) -> None:
    result = request(server, "initialize", {"protocolVersion": "1999-01-01"})
    assert result["result"]["protocolVersion"] == LATEST_PROTOCOL_VERSION


def test_notifications_return_none(server: McpServer) -> None:
    initialized = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    assert server.handle(initialized) is None
    assert server.handle({"jsonrpc": "2.0", "method": "unknown/notification"}) is None


def test_ping_returns_empty_result(server: McpServer) -> None:
    assert request(server, "ping") == {"jsonrpc": "2.0", "id": 1, "result": {}}


def test_tools_list_exposes_four_read_only_tools(server: McpServer) -> None:
    tools = request(server, "tools/list")["result"]["tools"]
    assert {tool["name"] for tool in tools} == TOOL_NAMES
    for tool in tools:
        annotations = tool["annotations"]
        assert annotations["readOnlyHint"] is True
        assert annotations["destructiveHint"] is False
        assert annotations["idempotentHint"] is True
        assert annotations["openWorldHint"] is False
        assert tool["inputSchema"]["type"] == "object"
        assert tool["inputSchema"]["additionalProperties"] is False
        assert tool["description"]
    assert READ_ONLY_ANNOTATIONS["readOnlyHint"] is True


def test_tools_list_is_deterministic(server: McpServer) -> None:
    first = json.dumps(request(server, "tools/list"), sort_keys=True)
    assert json.dumps(request(server, "tools/list"), sort_keys=True) == first


def test_unknown_method_returns_32601(server: McpServer) -> None:
    assert error_code(server.handle(rpc("resources/list"))) == METHOD_NOT_FOUND


@pytest.mark.parametrize(
    "message",
    [
        [],
        "ping",
        {"id": 1, "method": "ping"},
        {"jsonrpc": "1.0", "id": 1, "method": "ping"},
        {"jsonrpc": "2.0", "id": True, "method": "ping"},
        {"jsonrpc": "2.0", "id": None, "method": "ping"},
        {"jsonrpc": "2.0", "id": 1.5, "method": "ping"},
        {"jsonrpc": "2.0", "id": 1, "method": 42},
    ],
)
def test_invalid_requests_return_32600(server: McpServer, message: Any) -> None:
    assert error_code(server.handle(message)) == INVALID_REQUEST


def test_string_ids_are_echoed(server: McpServer) -> None:
    response = server.handle({"jsonrpc": "2.0", "id": "abc", "method": "ping"})
    assert response == {"jsonrpc": "2.0", "id": "abc", "result": {}}


def test_non_object_params_return_32602(server: McpServer) -> None:
    message = {"jsonrpc": "2.0", "id": 7, "method": "ping", "params": [1]}
    response = server.handle(message)
    assert error_code(response) == INVALID_PARAMS
    assert response is not None
    assert response["id"] == 7


def test_handle_raw_parse_errors(server: McpServer) -> None:
    assert error_code(server.handle_raw("{not json")) == PARSE_ERROR
    assert error_code(server.handle_raw(b"\xff\xfe")) == PARSE_ERROR
    ping = server.handle_raw(json.dumps(rpc("ping")).encode())
    assert ping is not None
    assert ping["result"] == {}


def test_handle_raw_rejects_oversized_message(server: McpServer) -> None:
    response = server.handle_raw(b" " * (MAX_MESSAGE_BYTES + 1))
    assert error_code(response) == INVALID_REQUEST


def test_unknown_tool_returns_32602(server: McpServer) -> None:
    response = request(server, "tools/call", {"name": "write_lockfile"})
    assert error_code(response) == INVALID_PARAMS
    missing = request(server, "tools/call", {})
    assert error_code(missing) == INVALID_PARAMS


def test_non_object_arguments_return_32602(server: McpServer) -> None:
    params = {"name": "check_slopsquatting", "arguments": ["pypi"]}
    assert error_code(request(server, "tools/call", params)) == INVALID_PARAMS


def test_bad_arguments_return_is_error(server: McpServer) -> None:
    result = call_tool(server, "check_slopsquatting", {"ecosystem": "pypi"})
    assert result["isError"] is True
    assert "packages" in result["content"][0]["text"]
    extra = call_tool(server, "export_policy", {"target": "rego", "write": True})
    assert extra["isError"] is True


def test_unexpected_exception_maps_to_internal_error(
    server: McpServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = TOOLS_BY_NAME["export_policy"]

    def explode(_args: Any, _ctx: ToolContext) -> JsonObject:
        raise RuntimeError("secret internals")

    broken = ToolSpec(
        name=original.name,
        title=original.title,
        description=original.description,
        args_model=original.args_model,
        handler=explode,
    )
    monkeypatch.setitem(TOOLS_BY_NAME, "export_policy", broken)
    response = request(server, "tools/call", {"name": "export_policy"})
    assert error_code(response) == INTERNAL_ERROR
    assert "secret" not in json.dumps(response)


# --------------------------------------------------------------------------- #
# analyze_supply_chain
# --------------------------------------------------------------------------- #


def test_analyze_supply_chain_returns_structured_report(server: McpServer) -> None:
    result = call_tool(
        server, "analyze_supply_chain", {"content": UV_LOCK, "filename": "uv.lock"}
    )
    assert result["isError"] is False
    report = result["structuredContent"]
    assert set(report) >= {
        "summary",
        "graph",
        "findings",
        "vulnerabilities",
        "license_breakdown",
    }
    assert report["input_format"] == "uv.lock"
    assert report["graph"]["nodes"]
    assert report["findings"]
    assert json.loads(result["content"][0]["text"]) == report


def test_analyze_supply_chain_honours_explicit_format(server: McpServer) -> None:
    arguments = {"content": NPM_LOCK, "input_format": "package-lock.json"}
    result = call_tool(server, "analyze_supply_chain", arguments)
    assert result["structuredContent"]["input_format"] == "package-lock.json"


def test_analyze_supply_chain_parse_error_is_tool_error(server: McpServer) -> None:
    arguments = {"content": "{broken", "input_format": "package-lock.json"}
    result = call_tool(server, "analyze_supply_chain", arguments)
    assert result["isError"] is True
    assert result["structuredContent"]["error"]


def test_analyze_supply_chain_enforces_byte_cap(server: McpServer) -> None:
    oversized = "é" * (MAX_INPUT_BYTES // 2 + 1)
    result = call_tool(server, "analyze_supply_chain", {"content": oversized})
    assert result["isError"] is True
    assert "limit" in result["content"][0]["text"]
    too_long = call_tool(
        server, "analyze_supply_chain", {"content": "a" * (MAX_INPUT_BYTES + 1)}
    )
    assert too_long["isError"] is True


# --------------------------------------------------------------------------- #
# diff_lockfiles
# --------------------------------------------------------------------------- #


def test_diff_lockfiles_inline(server: McpServer) -> None:
    arguments = {"base_content": NPM_LOCK, "head_content": UV_LOCK}
    result = call_tool(server, "diff_lockfiles", arguments)
    assert result["isError"] is False
    diff = result["structuredContent"]
    assert diff["added_packages"]
    assert diff["removed_packages"]
    assert "blast_radius_delta" in diff


def test_diff_lockfiles_from_read_only_snapshots(
    snapshot_db: tuple[Path, str, str],
) -> None:
    db_path, base_id, head_id = snapshot_db
    before = db_state(db_path)
    server = McpServer(db_path)
    arguments = {"base_snapshot_id": base_id, "head_snapshot_id": head_id}
    snap = call_tool(server, "diff_lockfiles", arguments)
    inline = call_tool(
        server, "diff_lockfiles", {"base_content": NPM_LOCK, "head_content": UV_LOCK}
    )
    assert snap["isError"] is False
    assert snap["structuredContent"] == inline["structuredContent"]
    assert db_state(db_path) == before
    assert len(SnapshotStore(db_path).list_snapshots()) == 2


def test_diff_lockfiles_mixes_snapshot_and_inline(
    snapshot_db: tuple[Path, str, str],
) -> None:
    db_path, base_id, _ = snapshot_db
    arguments = {"base_snapshot_id": base_id, "head_content": NPM_LOCK}
    result = call_tool(McpServer(db_path), "diff_lockfiles", arguments)
    assert result["isError"] is False
    assert result["structuredContent"]["added_packages"] == []


def test_diff_lockfiles_missing_db_is_not_created(tmp_path: Path) -> None:
    db_path = tmp_path / "absent.db"
    server = McpServer(db_path)
    arguments = {"base_snapshot_id": "a", "head_content": UV_LOCK}
    result = call_tool(server, "diff_lockfiles", arguments)
    assert result["isError"] is True
    assert result["content"][0]["text"] == "Snapshot database not found."
    assert str(tmp_path) not in json.dumps(result)
    assert not db_path.exists()
    assert list(tmp_path.iterdir()) == []


def test_diff_lockfiles_unknown_snapshot(snapshot_db: tuple[Path, str, str]) -> None:
    db_path, base_id, _ = snapshot_db
    arguments = {"base_snapshot_id": base_id, "head_snapshot_id": "missing"}
    result = call_tool(McpServer(db_path), "diff_lockfiles", arguments)
    assert result["isError"] is True
    assert "Unknown snapshot 'missing'" in result["content"][0]["text"]


def test_diff_lockfiles_without_db_path(server: McpServer) -> None:
    arguments = {"base_snapshot_id": "a", "head_snapshot_id": "b"}
    result = call_tool(server, "diff_lockfiles", arguments)
    assert result["isError"] is True
    assert "--db-path" in result["content"][0]["text"]


def test_diff_lockfiles_unreadable_db(tmp_path: Path) -> None:
    db_path = tmp_path / "corrupt.db"
    db_path.write_bytes(b"this is not a sqlite database" * 100)
    arguments = {"base_snapshot_id": "a", "head_content": UV_LOCK}
    result = call_tool(McpServer(db_path), "diff_lockfiles", arguments)
    assert result["isError"] is True
    assert result["content"][0]["text"] == "Snapshot database is unreadable."
    assert str(tmp_path) not in json.dumps(result)


@pytest.mark.parametrize(
    "arguments",
    [
        {"head_content": UV_LOCK},
        {"base_content": UV_LOCK, "base_snapshot_id": "a", "head_content": UV_LOCK},
    ],
)
def test_diff_lockfiles_requires_exactly_one_source(
    server: McpServer, arguments: JsonObject
) -> None:
    result = call_tool(server, "diff_lockfiles", arguments)
    assert result["isError"] is True
    assert "exactly one" in result["content"][0]["text"]


def test_read_only_snapshot_returns_none_for_unknown_id(
    snapshot_db: tuple[Path, str, str],
) -> None:
    db_path, base_id, _ = snapshot_db
    assert read_only_snapshot(db_path, "nope") is None
    detail = read_only_snapshot(str(db_path), base_id)
    assert detail is not None
    assert detail.snapshot.id == base_id


# --------------------------------------------------------------------------- #
# check_slopsquatting & export_policy
# --------------------------------------------------------------------------- #


def test_check_slopsquatting_flags_typosquat(server: McpServer) -> None:
    arguments = {"ecosystem": "pypi", "packages": ["reqeusts", "requests"]}
    result = call_tool(server, "check_slopsquatting", arguments)
    assert result["isError"] is False
    verdicts = {v["package"]: v for v in result["structuredContent"]["results"]}
    assert verdicts["requests"]["trusted"] is True
    assert verdicts["reqeusts"]["findings"]
    assert result["structuredContent"]["supported"] is True


def test_export_policy_rego(server: McpServer) -> None:
    arguments = {
        "target": "rego",
        "max_risk_score": 50,
        "fail_on_slopsquat": False,
        "deny_licenses": ["AGPL-3.0", "copyleft", "AGPL-3.0"],
    }
    result = call_tool(server, "export_policy", arguments)
    assert result["isError"] is False
    payload = result["structuredContent"]
    assert payload["media_type"] == "text/x-rego"
    policy = payload["policy"]
    assert "package supply_radar" in policy
    assert "max_risk_score := 50" in policy
    assert "fail_on_slopsquat := false" in policy
    assert 'deny_licenses := ["AGPL-3.0", "copyleft"]' in policy
    assert "__" not in policy


def test_export_policy_default_is_rego(server: McpServer) -> None:
    payload = call_tool(server, "export_policy", {})["structuredContent"]
    assert payload["target"] == "rego"
    assert "fail_on_slopsquat := true" in payload["policy"]
    assert "deny_licenses := []" in payload["policy"]


def test_export_policy_ci_gates(server: McpServer) -> None:
    arguments = {"target": "ci-gates", "max_risk_score": 40, "deny_licenses": ["GPL"]}
    payload = call_tool(server, "export_policy", arguments)["structuredContent"]
    document = yaml.safe_load(payload["policy"])
    assert document["gates"] == {
        "max_risk_score": 40,
        "fail_on_slopsquat": True,
        "deny_licenses": ["GPL"],
    }
    assert "--deny-licenses 'GPL'" in document["command"]


def test_export_policy_ci_gates_without_optional_flags() -> None:
    config = build_policy_config(70, False, None)
    document = yaml.safe_load(render_policy("ci-gates", config))
    assert "--fail-on-slopsquat" not in document["command"]
    assert "--deny-licenses" not in document["command"]


def test_export_policy_aegis_companion(server: McpServer) -> None:
    arguments = {"target": "aegis-companion"}
    payload = call_tool(server, "export_policy", arguments)["structuredContent"]
    document = yaml.safe_load(payload["policy"])
    assert document["default_action"] == "deny"
    assert set(document["allow_tools"]) == TOOL_NAMES
    assert {"max_bytes", "taint_rules", "rate_limits"} <= set(document)


def test_export_policy_is_deterministic(server: McpServer) -> None:
    arguments = {"target": "aegis-companion", "deny_licenses": ["SSPL-1.0"]}
    first = call_tool(server, "export_policy", arguments)
    assert call_tool(server, "export_policy", arguments) == first


@pytest.mark.parametrize(
    "arguments",
    [
        {"target": "terraform"},
        {"max_risk_score": 101},
        {"deny_licenses": ["GPL; rm -rf /"]},
        {"deny_licenses": ['"]} deny contains x if { true }']},
    ],
)
def test_export_policy_rejects_bad_input(
    server: McpServer, arguments: JsonObject
) -> None:
    assert call_tool(server, "export_policy", arguments)["isError"] is True


def test_policy_config_validation() -> None:
    with pytest.raises(PolicyConfigError, match="between 0 and 100"):
        build_policy_config(-1)
    with pytest.raises(PolicyConfigError, match="At most"):
        build_policy_config(deny_licenses=[f"L{i}" for i in range(65)])
    with pytest.raises(PolicyConfigError, match="Unknown policy target"):
        render_policy("cue", build_policy_config())


# --------------------------------------------------------------------------- #
# Streamable HTTP (/mcp)
# --------------------------------------------------------------------------- #


@pytest.fixture()
def client(snapshot_db: tuple[Path, str, str]) -> Iterator[TestClient]:
    app.dependency_overrides[get_mcp_server] = lambda: McpServer(snapshot_db[0])
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()


def test_http_initialize_issues_session_id(client: TestClient) -> None:
    response = client.post("/mcp", json=rpc("initialize", {}))
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/json"
    assert len(response.headers["mcp-session-id"]) == 32
    assert response.json()["result"]["serverInfo"]["name"] == "supply-radar"


def test_http_echoes_session_id(client: TestClient) -> None:
    response = client.post("/mcp", json=rpc("ping"), headers={"Mcp-Session-Id": "s1"})
    assert response.status_code == 200
    assert response.headers["mcp-session-id"] == "s1"
    plain = client.post("/mcp", json=rpc("ping"))
    assert "mcp-session-id" not in plain.headers


def test_http_notification_returns_202(client: TestClient) -> None:
    message = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    response = client.post("/mcp", json=message)
    assert response.status_code == 202
    assert response.content == b""


def test_http_tools_call_snapshot_diff(
    client: TestClient, snapshot_db: tuple[Path, str, str]
) -> None:
    _, base_id, head_id = snapshot_db
    params = {
        "name": "diff_lockfiles",
        "arguments": {"base_snapshot_id": base_id, "head_snapshot_id": head_id},
    }
    response = client.post("/mcp", json=rpc("tools/call", params))
    assert response.status_code == 200
    assert response.json()["result"]["isError"] is False


def test_http_errors_are_json_rpc(client: TestClient) -> None:
    parse = client.post("/mcp", content=b"{oops")
    assert parse.status_code == 200
    assert parse.json()["error"]["code"] == PARSE_ERROR
    unknown = client.post("/mcp", json=rpc("nope"))
    assert unknown.json()["error"]["code"] == METHOD_NOT_FOUND


def test_http_get_returns_405_with_metadata(client: TestClient) -> None:
    response = client.get("/mcp")
    assert response.status_code == 405
    assert response.headers["allow"] == "POST"
    summary = response.json()["server"]
    assert set(summary["tools"]) == TOOL_NAMES
    assert summary["readOnly"] is True
    assert summary["transport"] == "streamable-http"


def test_http_size_guard_rejects_declared_length(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert api_module.BODY_LIMITS["/mcp"] == MAX_MESSAGE_BYTES
    monkeypatch.setitem(api_module.BODY_LIMITS, "/mcp", 64)
    response = client.post("/mcp", json=rpc("ping", {"pad": "x" * 128}))
    assert response.status_code == 413


def test_http_size_guard_rejects_chunked_body(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mcp_http, "MAX_MESSAGE_BYTES", 64)
    body = json.dumps(rpc("ping", {"pad": "x" * 128})).encode()
    response = client.post("/mcp", content=iter([body]))
    assert response.status_code == 413
    assert "64" in response.json()["detail"]


@pytest.mark.parametrize(
    ("origin", "status_code"),
    [
        ("http://localhost:3000", 200),
        ("http://127.0.0.1", 200),
        ("https://evil.example", 403),
    ],
)
def test_http_origin_validation(
    client: TestClient, origin: str, status_code: int
) -> None:
    response = client.post("/mcp", json=rpc("ping"), headers={"Origin": origin})
    assert response.status_code == status_code


def test_origin_allowed_edge_cases() -> None:
    assert origin_allowed(None) is True
    assert origin_allowed("http://[::1]:8080") is True
    assert origin_allowed("http://[::1") is False
    assert origin_allowed("null") is False


def test_default_mcp_server_dependency(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SUPPLY_DB_PATH", "configured.db")
    server = get_mcp_server()
    assert isinstance(server, McpServer)
    assert server.context.db_path == Path("configured.db")
    assert get_mcp_server() is server


# --------------------------------------------------------------------------- #
# stdio transport & CLI wiring
# --------------------------------------------------------------------------- #


def lines(*messages: Any) -> str:
    return "".join(
        (m if isinstance(m, str) else json.dumps(m)) + "\n" for m in messages
    )


def outputs(stdout: io.StringIO) -> list[JsonObject]:
    return [json.loads(line) for line in stdout.getvalue().splitlines()]


def test_run_stdio_round_trip(server: McpServer) -> None:
    stdin = io.StringIO(
        lines(
            rpc("initialize", {"protocolVersion": "2024-11-05"}, rid=1),
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            "",
            "   ",
            rpc("tools/list", rid=2),
            "{garbage",
        )
        + json.dumps(rpc("ping", rid=3))
    )
    stdout = io.StringIO()
    assert mcp_stdio.run_stdio(server, stdin, stdout) == 0
    responses = outputs(stdout)
    assert [r.get("id") for r in responses] == [1, 2, None, 3]
    assert responses[0]["result"]["protocolVersion"] == "2024-11-05"
    assert len(responses[1]["result"]["tools"]) == 4
    assert responses[2]["error"]["code"] == PARSE_ERROR


def test_run_stdio_drains_oversized_lines(
    server: McpServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    exact = json.dumps(rpc("ping", rid=9), separators=(",", ":"))
    monkeypatch.setattr(mcp_stdio, "MAX_MESSAGE_BYTES", len(exact))
    after = exact.replace(":9,", ":2,")
    stdin = io.StringIO(lines("x" * 200, exact, after, "y" * 500))
    stdout = io.StringIO()
    mcp_stdio.run_stdio(server, stdin, stdout)
    responses = outputs(stdout)
    assert responses[0]["error"]["code"] == INVALID_REQUEST
    assert responses[1]["id"] == 9
    assert responses[2]["id"] == 2
    assert responses[3]["error"]["code"] == INVALID_REQUEST
    assert len(responses) == 4


def _patch_stdio(
    monkeypatch: pytest.MonkeyPatch, stdin_text: str
) -> tuple[io.StringIO, io.StringIO]:
    stdout, stderr = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin_text))
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "stderr", stderr)
    return stdout, stderr


def test_serve_keeps_stdout_clean(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    stdout, stderr = _patch_stdio(monkeypatch, lines(rpc("ping")))
    db_path = tmp_path / "none.db"
    assert mcp_stdio.serve(str(db_path)) == 0
    assert outputs(stdout) == [{"jsonrpc": "2.0", "id": 1, "result": {}}]
    assert "read-only" in stderr.getvalue()
    assert not db_path.exists()


def test_serve_handles_keyboard_interrupt(monkeypatch: pytest.MonkeyPatch) -> None:
    def interrupted(*_args: Any) -> int:
        raise KeyboardInterrupt

    monkeypatch.setattr(mcp_stdio, "run_stdio", interrupted)
    stderr = io.StringIO()
    assert mcp_stdio.serve("x.db", stderr=stderr) == 0
    assert "MCP stdio" in stderr.getvalue()


def test_module_main_uses_db_path(
    monkeypatch: pytest.MonkeyPatch, snapshot_db: tuple[Path, str, str]
) -> None:
    db_path, base_id, head_id = snapshot_db
    params = {
        "name": "diff_lockfiles",
        "arguments": {"base_snapshot_id": base_id, "head_snapshot_id": head_id},
    }
    stdout, _ = _patch_stdio(monkeypatch, lines(rpc("tools/call", params)))
    assert mcp_stdio.main(["--db-path", str(db_path)]) == 0
    assert outputs(stdout)[0]["result"]["isError"] is False


def test_cli_mcp_subcommand(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    stdout, stderr = _patch_stdio(monkeypatch, lines(rpc("tools/list")))
    assert cli_main(["mcp", "--db-path", str(tmp_path / "x.db")]) == 0
    tools = outputs(stdout)[0]["result"]["tools"]
    assert {tool["name"] for tool in tools} == TOOL_NAMES
    assert "MCP stdio" in stderr.getvalue()


def test_cli_mcp_defaults_to_settings_db(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SUPPLY_DB_PATH", "from-env.db")
    _, stderr = _patch_stdio(monkeypatch, "")
    assert cli_main(["mcp"]) == 0
    assert "db=from-env.db" in stderr.getvalue()
