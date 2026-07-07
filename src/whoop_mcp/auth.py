"""OAuth token storage and refresh for the WHOOP API v2.

Tokens live in ~/.whoop-mcp/tokens.json (0600). WHOOP uses *rotating* refresh
tokens: every refresh returns a new refresh token and invalidates the old one,
so we persist the new one immediately after each refresh.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import httpx

WHOOP_API_BASE = "https://api.prod.whoop.com/developer"
WHOOP_AUTH_URL = "https://api.prod.whoop.com/oauth/oauth2/auth"
WHOOP_TOKEN_URL = "https://api.prod.whoop.com/oauth/oauth2/token"

# offline is required to receive a refresh token.
SCOPES = [
    "offline",
    "read:recovery",
    "read:cycles",
    "read:sleep",
    "read:workout",
    "read:profile",
    "read:body_measurement",
]

CONFIG_DIR = Path(os.environ.get("WHOOP_MCP_HOME", Path.home() / ".whoop-mcp"))
TOKEN_PATH = CONFIG_DIR / "tokens.json"

# Refresh a bit before actual expiry to avoid races.
EXPIRY_SKEW_SECONDS = 120

# --- token persistence backends -------------------------------------------
# WHOOP rotates refresh tokens on every use, so the rotated token MUST outlive
# process restarts. Locally that's a 0600 file. On a free PaaS with no
# persistent disk (e.g. Render free tier), set UPSTASH_REDIS_REST_URL +
# UPSTASH_REDIS_REST_TOKEN and the token blob is stored in a durable, free
# external key-value store instead — no paid disk required.
REDIS_URL = os.environ.get("UPSTASH_REDIS_REST_URL", "").rstrip("/")
REDIS_TOKEN = os.environ.get("UPSTASH_REDIS_REST_TOKEN", "")
REDIS_KEY = os.environ.get("WHOOP_TOKENS_KEY", "whoop:tokens")


class WhoopAuthError(RuntimeError):
    """Raised when we have no usable credentials and can't recover."""


def _now() -> float:
    return time.time()


def _redis_enabled() -> bool:
    return bool(REDIS_URL and REDIS_TOKEN)


def _redis_read() -> dict | None:
    resp = httpx.get(
        f"{REDIS_URL}/get/{REDIS_KEY}",
        headers={"Authorization": f"Bearer {REDIS_TOKEN}"},
        timeout=15,
    )
    resp.raise_for_status()
    result = resp.json().get("result")
    return json.loads(result) if result else None


def _redis_write(data: dict) -> None:
    resp = httpx.post(
        f"{REDIS_URL}/set/{REDIS_KEY}",
        headers={"Authorization": f"Bearer {REDIS_TOKEN}"},
        content=json.dumps(data),
        timeout=15,
    )
    resp.raise_for_status()


def save_tokens(data: dict) -> None:
    """Persist the token record to the active backend (Redis or 0600 file)."""
    if _redis_enabled():
        _redis_write(data)
        return
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    tmp = TOKEN_PATH.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2))
    os.chmod(tmp, 0o600)
    tmp.replace(TOKEN_PATH)
    os.chmod(TOKEN_PATH, 0o600)


def _read_tokens() -> dict | None:
    """Return the stored token record, or None if there isn't one yet."""
    if _redis_enabled():
        return _redis_read()
    if not TOKEN_PATH.exists():
        return None
    return json.loads(TOKEN_PATH.read_text())


def seed_from_env() -> bool:
    """Bootstrap the token store from env vars if it's empty.

    For remote/headless deploys where you can't run the browser authorize flow.
    Set WHOOP_CLIENT_ID, WHOOP_CLIENT_SECRET, and WHOOP_REFRESH_TOKEN (from a
    local `uv run whoop-authorize`). We store the refresh token with
    expires_at=0 so the first API call forces a refresh, which yields a live
    access token *and* a freshly rotated refresh token.

    The seed only writes when the store is empty, so once the rotated token is
    persisted (to Redis or a disk) it's never clobbered by the now-dead env
    seed. Returns True if a seed was written.
    """
    if _read_tokens() is not None:
        return False
    client_id = os.environ.get("WHOOP_CLIENT_ID")
    client_secret = os.environ.get("WHOOP_CLIENT_SECRET")
    refresh_token = os.environ.get("WHOOP_REFRESH_TOKEN")
    if not (client_id and client_secret and refresh_token):
        return False
    save_tokens(
        {
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": refresh_token,
            "access_token": "",
            "expires_at": 0,  # force a refresh on first use
            "scope": " ".join(SCOPES),
        }
    )
    return True


def load_tokens() -> dict:
    record = _read_tokens()
    if record is None and seed_from_env():
        record = _read_tokens()
    if record is None:
        raise WhoopAuthError(
            "No WHOOP tokens found. Run the one-time authorization "
            "`uv run whoop-authorize`, or set WHOOP_CLIENT_ID / "
            "WHOOP_CLIENT_SECRET / WHOOP_REFRESH_TOKEN (and, for the free "
            "remote deploy, UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN)."
        )
    return record


def store_token_response(
    payload: dict, client_id: str, client_secret: str, existing: dict | None = None
) -> dict:
    """Merge a token endpoint response into a persisted token record."""
    record = dict(existing or {})
    record["client_id"] = client_id
    record["client_secret"] = client_secret
    record["access_token"] = payload["access_token"]
    # Rotating refresh token: a fresh one comes back on every exchange.
    if payload.get("refresh_token"):
        record["refresh_token"] = payload["refresh_token"]
    record["expires_at"] = _now() + int(payload.get("expires_in", 3600))
    record["scope"] = payload.get("scope", record.get("scope"))
    save_tokens(record)
    return record


def _refresh(record: dict) -> dict:
    refresh_token = record.get("refresh_token")
    if not refresh_token:
        raise WhoopAuthError(
            "No refresh token stored. Re-run `uv run whoop-authorize` "
            "and make sure the 'offline' scope is granted."
        )
    resp = httpx.post(
        WHOOP_TOKEN_URL,
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": record["client_id"],
            "client_secret": record["client_secret"],
            # WHOOP requires scope on refresh to keep issuing refresh tokens.
            "scope": "offline",
        },
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=30,
    )
    if resp.status_code >= 400:
        raise WhoopAuthError(
            f"Token refresh failed ({resp.status_code}): {resp.text}. "
            "You may need to re-authorize with `uv run whoop-authorize`."
        )
    return store_token_response(
        resp.json(), record["client_id"], record["client_secret"], existing=record
    )


def get_access_token() -> str:
    """Return a valid access token, refreshing on demand."""
    record = load_tokens()
    if record.get("expires_at", 0) - EXPIRY_SKEW_SECONDS <= _now():
        record = _refresh(record)
    return record["access_token"]
