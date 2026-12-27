"""Pure ASGI HTTP hardening: streaming body-size cap and defensive headers.

Both middlewares are raw ASGI callables (never ``BaseHTTPMiddleware``, which
buffers bodies and responses):

* :class:`BodySizeLimitMiddleware` rejects ``POST``/``PUT``/``PATCH`` requests
  whose declared ``Content-Length`` exceeds the route cap *before* any byte is
  read, and wraps ``receive`` to count streamed chunks so bodies without a
  ``Content-Length`` (``Transfer-Encoding: chunked``) are cut off as soon as the
  cumulative size crosses the cap. Nothing beyond ``limit + one chunk`` is ever
  held in memory.
* :class:`SecurityHeadersMiddleware` stamps a strict Content-Security-Policy and
  related defensive headers onto every HTTP response (HTML, JSON, static, MCP,
  and error responses alike).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Final

from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

BODY_METHODS: Final = frozenset({"POST", "PUT", "PATCH"})

STRICT_CSP: Final = "; ".join(
    (
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data: blob:",
        "font-src 'self'",
        "connect-src 'self'",
        "object-src 'none'",
        "frame-ancestors 'none'",
        "base-uri 'self'",
        "form-action 'self'",
    )
)
# FastAPI's interactive docs pull Swagger UI / ReDoc from jsDelivr and boot them
# with a small inline script, so only those developer pages get this policy.
DOCS_CSP: Final = "; ".join(
    (
        "default-src 'self'",
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net "
        "https://fonts.googleapis.com",
        "img-src 'self' data: blob: https://fastapi.tiangolo.com https://cdn.redoc.ly",
        "font-src 'self' https://fonts.gstatic.com",
        "connect-src 'self'",
        "worker-src 'self' blob:",
        "object-src 'none'",
        "frame-ancestors 'none'",
        "base-uri 'self'",
        "form-action 'self'",
    )
)
DOCS_PATHS: Final = frozenset({"/docs", "/docs/oauth2-redirect", "/redoc"})
DEFENSIVE_HEADERS: Final[tuple[tuple[str, str], ...]] = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    (
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    ),
)


class RequestBodyTooLargeError(HTTPException):
    """Raised from ``receive`` once a streamed body crosses its byte cap.

    Subclassing :class:`HTTPException` lets FastAPI's body parsing re-raise it
    untouched (instead of mapping it to ``400``) so the app renders ``413``.
    """

    def __init__(self, limit: int) -> None:
        super().__init__(status_code=413, detail=too_large_detail(limit))
        self.limit = limit


def too_large_detail(limit: int) -> str:
    """Human-readable ``413`` detail shared by every body-size rejection."""
    return f"Request body exceeds {limit} bytes."


def declared_content_length(scope: Scope) -> int | None:
    """Return the declared ``Content-Length`` or ``None`` if absent/invalid."""
    for name, value in scope.get("headers", ()):
        if name == b"content-length":
            raw = value.decode("latin-1").strip()
            return int(raw) if raw.isdigit() else None
    return None


class _CountingReceive:
    """``receive`` wrapper that fails once cumulative body bytes exceed a cap."""

    def __init__(self, receive: Receive, limit: int) -> None:
        self._receive = receive
        self._limit = limit
        self.received = 0

    async def __call__(self) -> Message:
        message = await self._receive()
        if message["type"] == "http.request":
            self.received += len(message.get("body", b""))
            if self.received > self._limit:
                raise RequestBodyTooLargeError(self._limit)
        return message


class _StartTrackingSend:
    """``send`` wrapper remembering whether the response has started."""

    def __init__(self, send: Send) -> None:
        self._send = send
        self.started = False

    async def __call__(self, message: Message) -> None:
        if message["type"] == "http.response.start":
            self.started = True
        await self._send(message)


class BodySizeLimitMiddleware:
    """Cap request bodies on body-bearing methods by declared and streamed size.

    ``limits`` maps exact paths to byte caps and is consulted per request, so
    callers may keep (and tests may patch) a shared mutable mapping. Paths not
    listed fall back to ``default_limit``.
    """

    def __init__(
        self, app: ASGIApp, *, limits: Mapping[str, int], default_limit: int
    ) -> None:
        self.app = app
        self.limits = limits
        self.default_limit = default_limit

    def limit_for(self, path: str) -> int:
        """Return the byte cap enforced for ``path``."""
        return self.limits.get(path, self.default_limit)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] not in BODY_METHODS:
            await self.app(scope, receive, send)
            return
        limit = self.limit_for(scope["path"])
        declared = declared_content_length(scope)
        if declared is not None and declared > limit:
            await _reject(scope, receive, send, limit)
            return
        tracked_send = _StartTrackingSend(send)
        try:
            await self.app(scope, _CountingReceive(receive, limit), tracked_send)
        except RequestBodyTooLargeError:
            if tracked_send.started:
                raise
            await _reject(scope, receive, send, limit)


async def _reject(scope: Scope, receive: Receive, send: Send, limit: int) -> None:
    response = JSONResponse(
        status_code=413,
        content={"detail": too_large_detail(limit)},
        headers={"Connection": "close"},
    )
    await response(scope, receive, send)


class SecurityHeadersMiddleware:
    """Add CSP and defensive headers to every HTTP response.

    Headers already set by an inner handler are preserved (``setdefault``).
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        csp = DOCS_CSP if scope["path"] in DOCS_PATHS else STRICT_CSP

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.setdefault("Content-Security-Policy", csp)
                for name, value in DEFENSIVE_HEADERS:
                    headers.setdefault(name, value)
            await send(message)

        await self.app(scope, receive, send_with_headers)
