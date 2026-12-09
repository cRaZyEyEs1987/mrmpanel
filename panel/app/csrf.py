"""Session CSRF protection for HTML forms and same-origin fetch POSTs."""

from __future__ import annotations

import re
import secrets
from urllib.parse import parse_qs

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})
SESSION_KEY = "csrf_token"
FORM_FIELD = "csrf_token"
HEADER_NAME = "x-csrf-token"

# Bodies are buffered in memory to extract the form token — cap the buffer so
# concurrent multipart posts cannot exhaust RAM. Must exceed the largest
# legitimate upload (50 MB file manager cap plus multipart overhead).
MAX_BODY_BUFFER = 64 * 1024 * 1024


def ensure_csrf_token(request: Request) -> str:
    token = request.session.get(SESSION_KEY)
    if not isinstance(token, str) or len(token) < 16:
        token = secrets.token_urlsafe(32)
        request.session[SESSION_KEY] = token
    return token


def _tokens_match(expected: str, provided: str | None) -> bool:
    if not provided or not expected:
        return False
    return secrets.compare_digest(str(provided), str(expected))


def _csrf_from_urlencoded(body: bytes) -> str | None:
    parsed = parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
    vals = parsed.get(FORM_FIELD, [])
    return str(vals[0]) if vals else None


def _csrf_from_multipart(body: bytes, content_type: str) -> str | None:
    match = re.search(r"boundary=([^;\s]+)", content_type, re.I)
    if not match:
        return None
    boundary = match.group(1).strip('"').encode()
    marker = b"--" + boundary
    for part in body.split(marker):
        if b'name="csrf_token"' not in part and b"name='csrf_token'" not in part:
            continue
        if b"\r\n\r\n" not in part:
            continue
        value = part.split(b"\r\n\r\n", 1)[1]
        if value.endswith(b"\r\n"):
            value = value[:-2]
        if value.endswith(b"--"):
            value = value[:-2]
        return value.decode("utf-8", errors="replace")
    return None


def _csrf_from_body(body: bytes, content_type: str) -> str | None:
    ct = content_type.lower()
    if "application/x-www-form-urlencoded" in ct:
        return _csrf_from_urlencoded(body)
    if "multipart/form-data" in ct:
        return _csrf_from_multipart(body, content_type)
    return None


def _forbidden(request: Request) -> Response:
    accept = (request.headers.get("accept") or "").lower()
    wants_json = "application/json" in accept or request.url.path.startswith("/api/")
    if wants_json:
        return JSONResponse({"error": "CSRF token missing or invalid"}, status_code=403)
    return HTMLResponse(
        "<!DOCTYPE html><html><body><h1>Forbidden</h1>"
        "<p>CSRF token missing or invalid. Reload the page and try again.</p>"
        "</body></html>",
        status_code=403,
    )


class RequestEntityTooLarge(Exception):
    pass


async def _read_body(receive: Receive) -> bytes:
    body = b""
    while True:
        message = await receive()
        body += message.get("body", b"")
        if len(body) > MAX_BODY_BUFFER:
            raise RequestEntityTooLarge
        if not message.get("more_body", False):
            break
    return body


class CSRFMiddleware:
    """Pure ASGI middleware — avoids BaseHTTPMiddleware emptying POST bodies."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request = Request(scope, receive)
        ensure_csrf_token(request)
        method = request.method.upper()
        if method in SAFE_METHODS:
            await self.app(scope, receive, send)
            return

        # Webhook endpoints are authenticated by their per-site secret, not by
        # browser sessions — external services cannot present CSRF tokens.
        if request.url.path.startswith("/webhook/"):
            await self.app(scope, receive, send)
            return

        expected = str(request.session.get(SESSION_KEY) or "")
        header_token = request.headers.get(HEADER_NAME)
        if _tokens_match(expected, header_token):
            await self.app(scope, receive, send)
            return

        content_type = request.headers.get("content-type") or ""
        ct_lower = content_type.lower()
        if "application/x-www-form-urlencoded" in ct_lower or "multipart/form-data" in ct_lower:
            try:
                declared = int(request.headers.get("content-length") or 0)
            except ValueError:
                declared = 0
            if declared > MAX_BODY_BUFFER:
                response = JSONResponse({"error": "Request body too large"}, status_code=413)
                await response(scope, receive, send)
                return
            try:
                body = await _read_body(receive)
            except RequestEntityTooLarge:
                response = JSONResponse({"error": "Request body too large"}, status_code=413)
                await response(scope, receive, send)
                return
            form_token = _csrf_from_body(body, content_type)
            if not _tokens_match(expected, form_token):
                response = _forbidden(request)
                await response(scope, receive, send)
                return

            async def receive_replay() -> Message:
                return {"type": "http.request", "body": body, "more_body": False}

            await self.app(scope, receive_replay, send)
            return

        if not _tokens_match(expected, None):
            response = _forbidden(request)
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)
