"""Minimal single-user OAuth 2.1 for the remote MCP server.

claude.ai (and Claude Desktop) force an OAuth Dynamic Client Registration
handshake on every custom connector — they won't connect to a bare no-auth
server. This module implements just enough of the MCP authorization spec to
satisfy that client:

  * RFC 9728 protected-resource metadata + RFC 8414 authorization-server
    metadata (so discovery succeeds)
  * Dynamic Client Registration (accepts any client, returns a client_id)
  * Authorization Code + PKCE (S256), gated by a password login page
  * A token endpoint issuing access + refresh tokens
  * A Bearer gate on the /mcp endpoint

It's single-user: the only "login" is the shared secret
(WHOOP_MCP_SHARED_SECRET) entered on the authorize page. Tokens are stateless —
HMAC-signed blobs with an expiry — so nothing is stored server-side and auth
survives the free-tier's process restarts with no database.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time

from starlette.requests import Request
from starlette.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
)

ACCESS_TTL = 3600  # 1 hour
REFRESH_TTL = 90 * 24 * 3600  # 90 days
CODE_TTL = 300  # 5 minutes

# Only ever redirect an auth code back to a Claude-owned callback (or localhost
# for the desktop/code clients). Defense-in-depth against open redirects even
# for someone who somehow knows the password.
ALLOWED_REDIRECT_HOSTS = (
    "claude.ai",
    "claude.com",
    "localhost",
    "127.0.0.1",
)


def _password() -> str:
    secret = os.environ.get("WHOOP_MCP_SHARED_SECRET")
    if not secret:
        raise RuntimeError("WHOOP_MCP_SHARED_SECRET is required for OAuth mode.")
    return secret


def _signing_key() -> bytes:
    # Derived from the shared secret so there's nothing extra to configure.
    return hashlib.sha256(b"whoop-mcp-oauth\x00" + _password().encode()).digest()


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64u_decode(txt: str) -> bytes:
    pad = "=" * (-len(txt) % 4)
    return base64.urlsafe_b64decode(txt + pad)


def _sign(payload: dict) -> str:
    body = _b64u(json.dumps(payload, separators=(",", ":")).encode())
    sig = _b64u(hmac.new(_signing_key(), body.encode(), hashlib.sha256).digest())
    return f"{body}.{sig}"


def _verify(token: str, kind: str) -> dict | None:
    try:
        body, sig = token.split(".", 1)
        expected = _b64u(hmac.new(_signing_key(), body.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected):
            return None
        payload = json.loads(_b64u_decode(body))
    except Exception:
        return None
    if payload.get("k") != kind:
        return None
    if payload.get("exp", 0) < time.time():
        return None
    return payload


def _issue(kind: str, ttl: int, **extra) -> str:
    return _sign({"k": kind, "exp": time.time() + ttl, **extra})


def verify_access_token(token: str) -> bool:
    return _verify(token, "access") is not None


def _base_url(request: Request) -> str:
    # Behind Render's proxy the real scheme/host are in forwarded headers.
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme
    host = request.headers.get("x-forwarded-host") or request.headers.get(
        "host", request.url.netloc
    )
    return f"{proto}://{host}"


def _redirect_ok(redirect_uri: str) -> bool:
    from urllib.parse import urlparse

    try:
        host = urlparse(redirect_uri).hostname or ""
    except Exception:
        return False
    return host in ALLOWED_REDIRECT_HOSTS


# --- route handlers --------------------------------------------------------


async def _protected_resource(request: Request) -> JSONResponse:
    base = _base_url(request)
    return JSONResponse(
        {
            "resource": f"{base}/mcp",
            "authorization_servers": [base],
        }
    )


async def _authorization_server(request: Request) -> JSONResponse:
    base = _base_url(request)
    return JSONResponse(
        {
            "issuer": base,
            "authorization_endpoint": f"{base}/authorize",
            "token_endpoint": f"{base}/token",
            "registration_endpoint": f"{base}/register",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": ["whoop"],
        }
    )


async def _register(request: Request) -> JSONResponse:
    try:
        meta = await request.json()
    except Exception:
        meta = {}
    # Stateless: we don't persist clients. Echo back a client_id and the
    # metadata the client sent so its DCR step succeeds.
    client_id = _b64u(os.urandom(16))
    resp = {
        "client_id": client_id,
        "client_id_issued_at": int(time.time()),
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "redirect_uris": meta.get("redirect_uris", []),
    }
    return JSONResponse(resp, status_code=201)


_LOGIN_PAGE = """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connect WHOOP to Claude</title>
<style>
 body{{font-family:system-ui,sans-serif;background:#0b0b0d;color:#eee;
   display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}}
 form{{background:#17171b;padding:2rem;border-radius:12px;width:320px;
   box-shadow:0 8px 40px rgba(0,0,0,.5)}}
 h1{{font-size:1.15rem;margin:0 0 .35rem}} p{{color:#9a9aa2;font-size:.85rem;margin:0 0 1.25rem}}
 input{{width:100%;box-sizing:border-box;padding:.7rem;border-radius:8px;
   border:1px solid #333;background:#0e0e11;color:#eee;font-size:1rem}}
 button{{width:100%;margin-top:1rem;padding:.7rem;border:0;border-radius:8px;
   background:#5b8cff;color:#fff;font-weight:600;font-size:1rem;cursor:pointer}}
 .err{{color:#ff6b6b;font-size:.8rem;margin-top:.6rem;min-height:1rem}}
</style></head><body>
<form method="post" action="/authorize">
 <h1>Connect WHOOP</h1>
 <p>Enter your shared secret to authorize Claude to read your WHOOP data.</p>
 <input type="password" name="password" placeholder="Shared secret" autofocus required>
 <div class="err">{error}</div>
 {hidden}
 <button type="submit">Authorize</button>
</form></body></html>"""

_PASSTHROUGH = (
    "client_id",
    "redirect_uri",
    "code_challenge",
    "code_challenge_method",
    "state",
    "scope",
    "response_type",
    "resource",
)


def _hidden_inputs(params) -> str:
    import html

    out = []
    for k in _PASSTHROUGH:
        v = params.get(k)
        if v is not None:
            out.append(f'<input type="hidden" name="{k}" value="{html.escape(v, quote=True)}">')
    return "\n ".join(out)


async def _authorize(request: Request):
    if request.method == "GET":
        params = request.query_params
        redirect_uri = params.get("redirect_uri", "")
        if not _redirect_ok(redirect_uri):
            return PlainTextResponse("Invalid redirect_uri", status_code=400)
        return HTMLResponse(
            _LOGIN_PAGE.format(error="", hidden=_hidden_inputs(params))
        )

    form = await request.form()
    redirect_uri = form.get("redirect_uri", "")
    if not _redirect_ok(redirect_uri):
        return PlainTextResponse("Invalid redirect_uri", status_code=400)
    if not hmac.compare_digest(form.get("password", ""), _password()):
        return HTMLResponse(
            _LOGIN_PAGE.format(error="Incorrect secret.", hidden=_hidden_inputs(form)),
            status_code=401,
        )
    code = _issue(
        "code",
        CODE_TTL,
        cc=form.get("code_challenge", ""),
        ru=redirect_uri,
    )
    state = form.get("state", "")
    sep = "&" if "?" in redirect_uri else "?"
    location = f"{redirect_uri}{sep}code={code}"
    if state:
        from urllib.parse import quote

        location += f"&state={quote(state)}"
    return RedirectResponse(location, status_code=302)


def _pkce_ok(verifier: str, challenge: str) -> bool:
    if not verifier or not challenge:
        return False
    digest = hashlib.sha256(verifier.encode()).digest()
    return hmac.compare_digest(_b64u(digest), challenge)


async def _token(request: Request) -> JSONResponse:
    form = await request.form()
    grant = form.get("grant_type")

    if grant == "authorization_code":
        payload = _verify(form.get("code", ""), "code")
        if payload is None:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        if not _pkce_ok(form.get("code_verifier", ""), payload.get("cc", "")):
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        if form.get("redirect_uri", payload.get("ru")) != payload.get("ru"):
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
    elif grant == "refresh_token":
        if _verify(form.get("refresh_token", ""), "refresh") is None:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
    else:
        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)

    return JSONResponse(
        {
            "access_token": _issue("access", ACCESS_TTL),
            "token_type": "Bearer",
            "expires_in": ACCESS_TTL,
            "refresh_token": _issue("refresh", REFRESH_TTL),
            "scope": "whoop",
        }
    )


def add_oauth_routes(mcp) -> None:
    """Register the OAuth + discovery endpoints on the FastMCP app."""
    route = mcp.custom_route
    for path in (
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ):
        route(path, methods=["GET"])(_protected_resource)
    for path in (
        "/.well-known/oauth-authorization-server",
        "/.well-known/oauth-authorization-server/mcp",
    ):
        route(path, methods=["GET"])(_authorization_server)
    route("/register", methods=["POST"])(_register)
    route("/authorize", methods=["GET", "POST"])(_authorize)
    route("/token", methods=["POST"])(_token)


class BearerAuthMiddleware:
    """Pure-ASGI Bearer gate on the MCP endpoint.

    Kept as raw ASGI (not BaseHTTPMiddleware) so it never buffers the MCP
    streamable-HTTP SSE responses. Only guards /mcp; discovery, /authorize,
    /token, /register and /healthz pass through unauthenticated. An
    unauthenticated /mcp request gets a 401 with the WWW-Authenticate header
    that kicks off the client's OAuth discovery.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or not scope.get("path", "").startswith("/mcp"):
            return await self.app(scope, receive, send)

        headers = dict(scope.get("headers") or [])
        auth = headers.get(b"authorization", b"").decode()
        token = auth[7:] if auth[:7].lower() == "bearer " else ""

        if verify_access_token(token):
            return await self.app(scope, receive, send)

        proto = dict(headers).get(b"x-forwarded-proto", b"").decode() or scope.get(
            "scheme", "https"
        )
        host = (
            headers.get(b"x-forwarded-host")
            or headers.get(b"host")
            or b""
        ).decode()
        base = f"{proto}://{host}"
        www = f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource"'
        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"www-authenticate", www.encode()),
                ],
            }
        )
        await send(
            {"type": "http.response.body", "body": b'{"error":"invalid_token"}'}
        )
