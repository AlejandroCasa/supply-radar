"""HTTP hardening: streaming body cap, defensive headers, CSP compatibility."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Iterator, Mapping
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from supply_radar import api as api_module
from supply_radar.config import DEFAULT_MAX_BODY_BYTES, Settings
from supply_radar.http_security import (
    DOCS_CSP,
    STRICT_CSP,
    BodySizeLimitMiddleware,
    RequestBodyTooLargeError,
    SecurityHeadersMiddleware,
    declared_content_length,
)
from supply_radar.main import app, create_app

APP_DIR = Path(__file__).resolve().parents[1] / "supply_radar"
EXPECTED_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
}


@pytest.fixture
def client() -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


def _rpc_ping(pad: int = 0) -> bytes:
    message = {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"p": "x" * pad}}
    return json.dumps(message).encode()


def _chunks(payload: bytes, size: int = 16) -> Iterator[bytes]:
    for start in range(0, len(payload), size):
        yield payload[start : start + size]


def _assert_defensive_headers(
    headers: Mapping[str, str], csp: str = STRICT_CSP
) -> None:
    for name, value in EXPECTED_HEADERS.items():
        assert headers[name] == value
    assert headers["content-security-policy"] == csp
    assert "camera=()" in headers["permissions-policy"]
    assert "microphone=()" in headers["permissions-policy"]
    assert "geolocation=()" in headers["permissions-policy"]


# --------------------------------------------------------------------------- #
# Streaming body-size guard (end-to-end through the FastAPI app)
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "path",
    ["/api/v1/analyze", "/api/v1/snapshots", "/api/v1/diff", "/api/v1/whatif", "/mcp"],
)
def test_chunked_body_without_content_length_over_limit_is_413(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    monkeypatch.setitem(api_module.BODY_LIMITS, path, 64)
    response = client.post(
        path,
        content=_chunks(_rpc_ping(pad=256)),
        headers={"content-type": "application/json"},
    )
    assert "content-length" not in response.request.headers
    assert response.request.headers["transfer-encoding"] == "chunked"
    assert response.status_code == 413
    assert response.json() == {"detail": "Request body exceeds 64 bytes."}
    _assert_defensive_headers(response.headers)


def test_chunked_mcp_body_under_limit_is_served(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    body = _rpc_ping(pad=8)
    monkeypatch.setitem(api_module.BODY_LIMITS, "/mcp", len(body))
    response = client.post(
        "/mcp", content=_chunks(body), headers={"content-type": "application/json"}
    )
    assert response.status_code == 200
    assert response.json()["result"] == {}
    _assert_defensive_headers(response.headers)


def test_declared_content_length_over_limit_fast_rejects(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(api_module.BODY_LIMITS, "/api/v1/analyze", 32)
    response = client.post(
        "/api/v1/analyze",
        content=b"{}",
        headers={"content-type": "application/json", "content-length": "33"},
    )
    assert response.status_code == 413
    assert response.headers["connection"] == "close"
    assert response.json() == {"detail": "Request body exceeds 32 bytes."}


def test_default_limit_from_settings_covers_unlisted_post_routes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SUPPLY_MAX_BODY_BYTES", "48")
    payload = json.dumps({"ecosystem": "pypi", "packages": ["x" * 64]}).encode()
    headers = {"content-type": "application/json"}
    with TestClient(create_app()) as small:
        chunked = small.post(
            "/api/v1/slopsquatting/check", content=_chunks(payload), headers=headers
        )
        declared = small.post(
            "/api/v1/slopsquatting/check", content=payload, headers=headers
        )
        ok = small.post(
            "/api/v1/slopsquatting/check",
            json={"ecosystem": "pypi", "packages": ["a"]},
        )
    assert chunked.status_code == 413
    assert declared.status_code == 413
    assert chunked.json()["detail"] == "Request body exceeds 48 bytes."
    assert ok.status_code == 200


def test_valid_payload_under_default_limit_is_200(client: TestClient) -> None:
    response = client.post(
        "/api/v1/slopsquatting/check",
        json={"ecosystem": "pypi", "packages": ["requests"]},
    )
    assert response.status_code == 200
    _assert_defensive_headers(response.headers)


def test_settings_default_and_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SUPPLY_MAX_BODY_BYTES", raising=False)
    assert Settings().max_body_bytes == DEFAULT_MAX_BODY_BYTES
    assert api_module.MAX_BODY_BYTES == DEFAULT_MAX_BODY_BYTES
    monkeypatch.setenv("SUPPLY_MAX_BODY_BYTES", "1024")
    assert Settings().max_body_bytes == 1024


# --------------------------------------------------------------------------- #
# Streaming body-size guard (raw ASGI harness, multi-chunk)
# --------------------------------------------------------------------------- #


class _Harness:
    """Drive an ASGI app with an explicit list of body chunks."""

    def __init__(self, chunks: list[bytes]) -> None:
        self.pending = list(chunks)
        self.pulled = 0
        self.sent: list[Message] = []

    async def receive(self) -> Message:
        if not self.pending:
            return {"type": "http.disconnect"}
        self.pulled += 1
        chunk = self.pending.pop(0)
        return {"type": "http.request", "body": chunk, "more_body": bool(self.pending)}

    async def send(self, message: Message) -> None:
        self.sent.append(message)

    @property
    def status(self) -> int:
        return int(self.sent[0]["status"])


def _scope(
    method: str = "POST",
    path: str = "/upload",
    headers: list[tuple[bytes, bytes]] | None = None,
) -> Scope:
    return {
        "type": "http",
        "method": method,
        "path": path,
        "headers": headers or [],
        "query_string": b"",
    }


async def _drain(scope: Scope, receive: Receive, send: Send) -> None:
    """Inner app that reads the full body, then answers 200 with its size."""
    total = 0
    more = True
    while more:
        message = await receive()
        total += len(message.get("body", b""))
        more = bool(message.get("more_body", False))
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": str(total).encode()})


def _guard(inner: ASGIApp = _drain, limit: int = 100) -> BodySizeLimitMiddleware:
    return BodySizeLimitMiddleware(inner, limits={"/small": 10}, default_limit=limit)


def test_streaming_counter_stops_reading_once_cap_is_crossed() -> None:
    harness = _Harness([b"x" * 40] * 100)
    asyncio.run(_guard()(_scope(), harness.receive, harness.send))
    assert harness.status == 413
    assert harness.pulled == 3  # 120 bytes > 100: nothing further is buffered
    assert b"exceeds 100 bytes" in harness.sent[1]["body"]


def test_streaming_body_at_exact_limit_passes() -> None:
    harness = _Harness([b"x" * 50, b"x" * 50])
    asyncio.run(_guard()(_scope(), harness.receive, harness.send))
    assert harness.status == 200
    assert harness.sent[1]["body"] == b"100"


def test_per_path_limit_overrides_default() -> None:
    guard = _guard()
    assert guard.limit_for("/small") == 10
    assert guard.limit_for("/other") == 100
    harness = _Harness([b"x" * 11])
    asyncio.run(guard(_scope(path="/small"), harness.receive, harness.send))
    assert harness.status == 413


def test_declared_length_rejects_without_calling_app() -> None:
    called: list[str] = []

    async def inner(scope: Scope, receive: Receive, send: Send) -> None:
        called.append(scope["path"])  # pragma: no cover

    harness = _Harness([b"x"])
    scope = _scope(headers=[(b"content-length", b"101")])
    asyncio.run(_guard(inner)(scope, harness.receive, harness.send))
    assert harness.status == 413
    assert called == []
    assert harness.pulled == 0


@pytest.mark.parametrize("method", ["PUT", "PATCH"])
def test_put_and_patch_are_capped(method: str) -> None:
    harness = _Harness([b"x" * 101])
    asyncio.run(_guard()(_scope(method=method), harness.receive, harness.send))
    assert harness.status == 413


def test_invalid_content_length_falls_back_to_streaming_count() -> None:
    scope = _scope(headers=[(b"content-length", b"not-a-number")])
    assert declared_content_length(scope) is None
    assert declared_content_length(_scope()) is None
    padded = _scope(headers=[(b"host", b"x"), (b"content-length", b" 7 ")])
    assert declared_content_length(padded) == 7
    harness = _Harness([b"x" * 60, b"x" * 60])
    asyncio.run(_guard()(scope, harness.receive, harness.send))
    assert harness.status == 413


def test_get_and_non_http_scopes_pass_through_untouched() -> None:
    harness = _Harness([b"x" * 500])
    asyncio.run(_guard()(_scope(method="GET"), harness.receive, harness.send))
    assert harness.status == 200
    seen: list[str] = []

    async def inner(scope: Scope, receive: Receive, send: Send) -> None:
        seen.append(scope["type"])

    asyncio.run(_guard(inner)({"type": "lifespan"}, harness.receive, harness.send))
    assert seen == ["lifespan"]


def test_overflow_after_response_started_is_reraised() -> None:
    async def eager(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        while True:
            await receive()

    harness = _Harness([b"x" * 60] * 3)
    with pytest.raises(RequestBodyTooLargeError) as caught:
        asyncio.run(_guard(eager)(_scope(), harness.receive, harness.send))
    assert caught.value.status_code == 413
    assert caught.value.limit == 100


def test_disconnect_messages_are_not_counted() -> None:
    async def reader(scope: Scope, receive: Receive, send: Send) -> None:
        first = await receive()
        second = await receive()
        body = f"{first['type']},{second['type']}".encode()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": body})

    harness = _Harness([b"x" * 100])
    asyncio.run(_guard(reader)(_scope(), harness.receive, harness.send))
    assert harness.status == 200
    assert harness.sent[1]["body"] == b"http.request,http.disconnect"


# --------------------------------------------------------------------------- #
# Defensive response headers
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("method", "path", "status_code"),
    [
        ("GET", "/", 200),
        ("GET", "/healthz", 200),
        ("GET", "/api/v1/meta", 200),
        ("GET", "/api/v1/scenarios", 200),
        ("GET", "/static/css/cockpit.css", 200),
        ("GET", "/static/js/main.js", 200),
        ("GET", "/openapi.json", 200),
        ("GET", "/mcp", 405),
        ("GET", "/does-not-exist", 404),
        ("GET", "/static/missing.js", 404),
        ("POST", "/api/v1/analyze", 422),
    ],
)
def test_defensive_headers_on_every_response(
    client: TestClient, method: str, path: str, status_code: int
) -> None:
    response = client.request(method, path)
    assert response.status_code == status_code
    _assert_defensive_headers(response.headers)


@pytest.mark.parametrize("path", ["/docs", "/redoc"])
def test_interactive_docs_get_scoped_relaxed_csp(client: TestClient, path: str) -> None:
    response = client.get(path)
    assert response.status_code == 200
    _assert_defensive_headers(response.headers, csp=DOCS_CSP)
    assert "frame-ancestors 'none'" in DOCS_CSP
    assert "object-src 'none'" in DOCS_CSP


def test_defensive_headers_on_unhandled_500() -> None:
    hardened = create_app()

    @hardened.get("/boom")
    def boom() -> None:
        raise RuntimeError("boom")

    with TestClient(hardened, raise_server_exceptions=False) as test_client:
        response = test_client.get("/boom")
    assert response.status_code == 500
    _assert_defensive_headers(response.headers)


def test_strict_csp_directives() -> None:
    directives = dict(part.split(" ", 1) for part in STRICT_CSP.split("; "))
    assert directives["default-src"] == "'self'"
    assert directives["script-src"] == "'self'"
    assert directives["style-src"] == "'self'"
    assert directives["img-src"] == "'self' data: blob:"
    assert directives["object-src"] == "'none'"
    assert directives["frame-ancestors"] == "'none'"
    assert directives["base-uri"] == "'self'"
    assert "unsafe-inline" not in STRICT_CSP
    assert "unsafe-eval" not in STRICT_CSP


def test_inner_headers_are_preserved_and_websocket_passes_through() -> None:
    async def inner(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return
        headers = [(b"x-frame-options", b"SAMEORIGIN")]
        await send({"type": "http.response.start", "status": 200, "headers": headers})
        await send({"type": "http.response.body", "body": b""})

    middleware = SecurityHeadersMiddleware(inner)
    harness = _Harness([])
    asyncio.run(middleware(_scope(method="GET"), harness.receive, harness.send))
    raw = dict(harness.sent[0]["headers"])
    assert raw[b"x-frame-options"] == b"SAMEORIGIN"
    assert raw[b"x-content-type-options"] == b"nosniff"
    asyncio.run(middleware({"type": "websocket"}, harness.receive, harness.send))
    assert len(harness.sent) == 2


def test_app_is_still_fastapi_with_dependency_overrides() -> None:
    assert isinstance(app, FastAPI)
    assert isinstance(app.dependency_overrides, dict)


# --------------------------------------------------------------------------- #
# Strict-CSP compatibility of the cockpit assets
# --------------------------------------------------------------------------- #


def test_cockpit_html_needs_no_inline_script_or_style() -> None:
    html = (APP_DIR / "templates" / "index.html").read_text(encoding="utf-8")
    scripts = re.findall(r"<script\b[^>]*>", html, flags=re.IGNORECASE)
    assert scripts
    assert all(" src=" in tag for tag in scripts)
    assert not re.search(r"<style\b", html, flags=re.IGNORECASE)
    assert not re.search(r"\sstyle\s*=", html, flags=re.IGNORECASE)
    assert not re.search(r"\son[a-z]+\s*=", html, flags=re.IGNORECASE)
    assert "javascript:" not in html.lower()


def test_static_assets_avoid_csp_blocked_constructs() -> None:
    js_dir = APP_DIR / "static" / "js"
    for path in sorted(js_dir.glob("*.js")):
        source = path.read_text(encoding="utf-8")
        assert 'setAttribute("style"' not in source, path.name
        assert "eval(" not in source, path.name
        assert "new Function" not in source, path.name
        assert not re.search(r"https?://(?!www\.w3\.org/)", source), path.name
    css = (APP_DIR / "static" / "css" / "cockpit.css").read_text(encoding="utf-8")
    assert "@import" not in css
    assert not re.search(r"url\(\s*['\"]?https?:", css)
