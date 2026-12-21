"""Streamable HTTP transport (``/mcp``) for the read-only SupplyRadar MCP server.

* ``POST /mcp`` accepts one JSON-RPC message: requests get ``200`` with a JSON
  response, notifications get ``202 Accepted`` with an empty body.
* ``GET /mcp`` returns ``405`` (no server-initiated SSE stream) with a static
  capability summary so humans and probes get clean metadata.
* ``initialize`` issues a fresh ``Mcp-Session-Id``; later requests echo the
  client's header. The server is stateless, so sessions carry no privileges.
* Browser ``Origin`` headers must be loopback (DNS-rebinding protection).
"""

from __future__ import annotations

import json
import uuid
from functools import lru_cache
from typing import Annotated, Final
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.responses import JSONResponse

from supply_radar.config import get_settings
from supply_radar.mcp_server import MAX_MESSAGE_BYTES, McpServer
from supply_radar.mcp_tools import JsonObject

MCP_PATH: Final = "/mcp"
SESSION_HEADER: Final = "Mcp-Session-Id"
LOOPBACK_HOSTS: Final = frozenset({"localhost", "127.0.0.1", "::1"})

router = APIRouter(tags=["mcp"])


@lru_cache(maxsize=8)
def _server_for(db_path: str) -> McpServer:
    return McpServer(db_path)


def get_mcp_server() -> McpServer:
    """FastAPI dependency returning the read-only MCP server."""
    return _server_for(get_settings().db_path)


ServerDep = Annotated[McpServer, Depends(get_mcp_server)]


def origin_allowed(origin: str | None) -> bool:
    """Allow requests without ``Origin`` or from a loopback origin only."""
    if origin is None:
        return True
    try:
        return urlsplit(origin).hostname in LOOPBACK_HOSTS
    except ValueError:
        return False


def _session_id(request: Request, response: JsonObject) -> str | None:
    if "protocolVersion" in response.get("result", {}):
        return uuid.uuid4().hex
    return request.headers.get(SESSION_HEADER)


def _json(status_code: int, body: JsonObject) -> JSONResponse:
    return JSONResponse(status_code=status_code, content=body)


def _rpc_response(request: Request, response: JsonObject | None) -> Response:
    if response is None:
        return Response(status_code=status.HTTP_202_ACCEPTED)
    session = _session_id(request, response)
    headers = {SESSION_HEADER: session} if session else None
    return Response(
        content=json.dumps(response),
        media_type="application/json",
        headers=headers,
    )


@router.post(MCP_PATH, responses={202: {}, 403: {}, 413: {}})
async def mcp_post(request: Request, server: ServerDep) -> Response:
    """Handle one JSON-RPC request or notification over Streamable HTTP."""
    if not origin_allowed(request.headers.get("origin")):
        return _json(status.HTTP_403_FORBIDDEN, {"detail": "Origin not allowed."})
    body = await request.body()
    if len(body) > MAX_MESSAGE_BYTES:
        detail = f"Request body exceeds {MAX_MESSAGE_BYTES} bytes."
        return _json(status.HTTP_413_CONTENT_TOO_LARGE, {"detail": detail})
    return _rpc_response(request, server.handle_raw(body))


@router.get(MCP_PATH, responses={405: {}})
def mcp_get(server: ServerDep) -> JSONResponse:
    """Describe the server; SSE streams are not offered (``405``)."""
    body = {"detail": "Use POST for JSON-RPC messages.", "server": server.describe()}
    return JSONResponse(
        status_code=status.HTTP_405_METHOD_NOT_ALLOWED,
        content=body,
        headers={"Allow": "POST"},
    )
