"""One-time interactive OAuth 2.0 authorization for the WHOOP API.

Run once: `uv run whoop-authorize`. It opens your browser, you log in to WHOOP
and approve access, and the resulting tokens are saved to ~/.whoop-mcp/tokens.json.
The MCP server refreshes them automatically after that.
"""

from __future__ import annotations

import os
import secrets
import sys
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpx
from dotenv import load_dotenv

from .auth import (
    SCOPES,
    WHOOP_AUTH_URL,
    WHOOP_TOKEN_URL,
    store_token_response,
)

_result: dict = {}


def _make_handler(expected_state: str):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != urllib.parse.urlparse(REDIRECT_URI).path:
                self.send_response(404)
                self.end_headers()
                return
            params = urllib.parse.parse_qs(parsed.query)
            # Ignore stray hits to the callback path (favicon, browser prefetch,
            # a manual reload) that carry neither a code nor an error. Keep the
            # server running so the real redirect can still come through.
            if not params.get("code") and not params.get("error"):
                self.send_response(204)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            if params.get("error"):
                _result["error"] = params["error"][0]
                self.wfile.write(b"<h1>WHOOP authorization failed.</h1>"
                                 b"You can close this tab and check the terminal.")
                return
            if params.get("state", [None])[0] != expected_state:
                _result["error"] = "state mismatch (possible CSRF)"
                self.wfile.write(b"<h1>State mismatch.</h1>You can close this tab.")
                return
            _result["code"] = params.get("code", [None])[0]
            self.wfile.write(
                b"<h1>WHOOP connected.</h1>"
                b"You can close this tab and return to the terminal."
            )

        def log_message(self, *args):  # silence default logging
            pass

    return Handler


load_dotenv()
CLIENT_ID = os.environ.get("WHOOP_CLIENT_ID", "").strip()
CLIENT_SECRET = os.environ.get("WHOOP_CLIENT_SECRET", "").strip()
REDIRECT_URI = os.environ.get(
    "WHOOP_REDIRECT_URI", "http://localhost:8080/callback"
).strip()


def main() -> None:
    if not CLIENT_ID or not CLIENT_SECRET:
        sys.exit(
            "Missing WHOOP_CLIENT_ID / WHOOP_CLIENT_SECRET.\n"
            "Copy .env.example to .env and fill them in from your WHOOP app."
        )

    parsed = urllib.parse.urlparse(REDIRECT_URI)
    host = parsed.hostname or "localhost"
    port = parsed.port or 8080

    state = secrets.token_urlsafe(16)
    auth_params = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": " ".join(SCOPES),
        "state": state,
    }
    auth_url = f"{WHOOP_AUTH_URL}?{urllib.parse.urlencode(auth_params)}"

    server = HTTPServer((host, port), _make_handler(state))
    print(f"Listening for the WHOOP redirect on {REDIRECT_URI}")
    print("Opening your browser to authorize... (if it doesn't open, visit:)")
    print(auth_url)
    webbrowser.open(auth_url)

    # Serve requests until we get a code or an error.
    while "code" not in _result and "error" not in _result:
        server.handle_request()

    if _result.get("error"):
        sys.exit(f"Authorization failed: {_result['error']}")

    code = _result["code"]
    print("Got authorization code, exchanging for tokens...")
    resp = httpx.post(
        WHOOP_TOKEN_URL,
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
        },
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=30,
    )
    if resp.status_code >= 400:
        sys.exit(f"Token exchange failed ({resp.status_code}): {resp.text}")

    store_token_response(resp.json(), CLIENT_ID, CLIENT_SECRET)
    print("\n✅  WHOOP authorized. Tokens saved to ~/.whoop-mcp/tokens.json")
    print("You can now start the MCP server (or restart Claude).")


if __name__ == "__main__":
    main()
