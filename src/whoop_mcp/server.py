"""WHOOP MCP server.

Exposes your WHOOP recovery, sleep, strain, and workout data to Claude over the
Model Context Protocol. Uses the official WHOOP API v2 with automatic token
refresh (see auth.py).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from mcp.server.fastmcp import FastMCP

from .auth import WHOOP_API_BASE, WhoopAuthError, get_access_token
from .oauth import BearerAuthMiddleware, add_oauth_routes

mcp = FastMCP("whoop")


def _get(path: str, params: dict[str, Any] | None = None) -> dict:
    """GET a WHOOP API endpoint with a fresh access token."""
    token = get_access_token()
    resp = httpx.get(
        f"{WHOOP_API_BASE}{path}",
        params=params,
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
    )
    if resp.status_code == 401:
        raise WhoopAuthError(
            "WHOOP rejected the access token (401). Try re-running "
            "`uv run whoop-authorize`."
        )
    resp.raise_for_status()
    return resp.json()


def _all(path: str, params: dict[str, Any], max_pages: int = 20) -> dict:
    """Follow WHOOP's next_token so longer date ranges come back complete.

    WHOOP returns at most 25 records per page. max_pages caps one call at 500.
    """
    query = dict(params)
    records: list = []
    token = None
    for _ in range(max_pages):
        data = _get(path, query)
        records.extend(data.get("records", []))
        token = data.get("next_token")
        if not token:
            break
        query["nextToken"] = token
    return {"records": records, "next_token": token}


def _latest(path: str, params: dict[str, Any] | None = None) -> dict | None:
    """Return the most recent record from a paginated collection endpoint."""
    p = {"limit": 1}
    if params:
        p.update(params)
    data = _get(path, p)
    records = data.get("records", [])
    return records[0] if records else None


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _mins(seconds_or_millis: Any, is_millis: bool = True) -> float | None:
    if seconds_or_millis is None:
        return None
    val = seconds_or_millis / 1000 if is_millis else seconds_or_millis
    return round(val / 60, 1)


def _local(iso_utc: Any, tz_offset: Any) -> str | None:
    """Convert a UTC ISO-8601 string to the user's local wall-clock time.

    WHOOP returns timestamps in UTC (e.g. "2026-07-07T05:10:48.550Z") plus a
    per-record `timezone_offset` like "-04:00". Answering "what time did I wake
    up?" needs local time, so we surface it pre-converted, e.g.
    "2026-07-07 01:10 (-04:00)".
    """
    if not iso_utc or not tz_offset:
        return None
    try:
        dt = datetime.fromisoformat(str(iso_utc).replace("Z", "+00:00"))
        sign = -1 if str(tz_offset)[0] == "-" else 1
        hh, mm = int(str(tz_offset)[1:3]), int(str(tz_offset)[4:6])
        local = dt.astimezone(timezone(sign * timedelta(hours=hh, minutes=mm)))
        return f"{local.strftime('%Y-%m-%d %H:%M')} ({tz_offset})"
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------


@mcp.tool()
def daily_summary() -> dict:
    """Get an at-a-glance snapshot of how the user is doing RIGHT NOW.

    Combines the latest recovery score (HRV, resting heart rate), last night's
    sleep, and today's accumulated strain into one view. Use this first when the
    user asks "how am I doing", "am I recovered", "did I sleep well", "what time
    did I wake up / go to bed", or anything about their current physical state.
    last_sleep includes local bedtime and wake time.
    """
    out: dict[str, Any] = {}

    recovery = _latest("/v2/recovery")
    if recovery:
        score = recovery.get("score") or {}
        out["recovery"] = {
            "recovery_score_pct": score.get("recovery_score"),
            "hrv_ms": (
                round(score["hrv_rmssd_milli"], 1)
                if score.get("hrv_rmssd_milli") is not None
                else None
            ),
            "resting_heart_rate_bpm": score.get("resting_heart_rate"),
            "user_calibrating": score.get("user_calibrating"),
            "as_of": recovery.get("updated_at"),
        }

    sleep = _latest("/v2/activity/sleep")
    if sleep:
        score = sleep.get("score") or {}
        stage = score.get("stage_summary") or {}
        tz = sleep.get("timezone_offset")
        out["last_sleep"] = {
            "sleep_performance_pct": score.get("sleep_performance_percentage"),
            "bedtime_local": _local(sleep.get("start"), tz),
            "wake_time_local": _local(sleep.get("end"), tz),
            "in_bed_minutes": _mins(stage.get("total_in_bed_time_milli")),
            "rem_minutes": _mins(stage.get("total_rem_sleep_time_milli")),
            "deep_minutes": _mins(stage.get("total_slow_wave_sleep_time_milli")),
            "light_minutes": _mins(stage.get("total_light_sleep_time_milli")),
            "awake_minutes": _mins(stage.get("total_awake_time_milli")),
            "respiratory_rate": score.get("respiratory_rate"),
            "start_utc": sleep.get("start"),
            "end_utc": sleep.get("end"),
        }

    cycle = _latest("/v2/cycle")
    if cycle:
        score = cycle.get("score") or {}
        out["today_strain"] = {
            "strain": score.get("strain"),
            "average_heart_rate_bpm": score.get("average_heart_rate"),
            "max_heart_rate_bpm": score.get("max_heart_rate"),
            "kilojoules": score.get("kilojoule"),
            "cycle_start": cycle.get("start"),
        }

    if not out:
        return {"note": "No WHOOP data returned. Is the device synced recently?"}
    return out


@mcp.tool()
def get_recovery(days: int = 7) -> dict:
    """Get recovery records (score, HRV, resting heart rate) for the last N days.

    Recovery reflects how ready the body is for strain. days defaults to 7.
    """
    start = _iso(datetime.now(timezone.utc) - timedelta(days=days))
    return _all("/v2/recovery", {"start": start, "limit": 25})


@mcp.tool()
def get_sleep(days: int = 7) -> dict:
    """Get sleep records for the last N days: performance %, stages, duration,
    and the local bedtime + wake time for each night.

    Use this (or daily_summary for just last night) to answer "what time did I
    wake up / go to bed", "how long was I awake", or sleep-stage questions.
    days defaults to 7.
    """
    start = _iso(datetime.now(timezone.utc) - timedelta(days=days))
    data = _all("/v2/activity/sleep", {"start": start, "limit": 25})
    for rec in data.get("records", []):
        tz = rec.get("timezone_offset")
        rec["bedtime_local"] = _local(rec.get("start"), tz)
        rec["wake_time_local"] = _local(rec.get("end"), tz)
    return data


@mcp.tool()
def get_strain(days: int = 7) -> dict:
    """Get daily strain / cycle data (day strain, avg & max heart rate) for N days.

    days defaults to 7. Strain is WHOOP's 0-21 cardiovascular load score.
    """
    start = _iso(datetime.now(timezone.utc) - timedelta(days=days))
    return _all("/v2/cycle", {"start": start, "limit": 25})


@mcp.tool()
def get_workouts(days: int = 14) -> dict:
    """Get workout activities (sport, strain, avg/max HR, zones) for the last N days.

    days defaults to 14. Each workout includes its local start and end time.
    """
    start = _iso(datetime.now(timezone.utc) - timedelta(days=days))
    data = _all("/v2/activity/workout", {"start": start, "limit": 25})
    for rec in data.get("records", []):
        tz = rec.get("timezone_offset")
        rec["start_local"] = _local(rec.get("start"), tz)
        rec["end_local"] = _local(rec.get("end"), tz)
    return data


@mcp.tool()
def get_profile() -> dict:
    """Get the user's basic WHOOP profile (name, email, user id)."""
    return _get("/v2/user/profile/basic")


@mcp.tool()
def get_body_measurement() -> dict:
    """Get the user's body measurements: height, weight, and max heart rate."""
    return _get("/v2/user/measurement/body")


def main() -> None:
    """Local entrypoint: stdio transport, for `claude mcp add` on this machine."""
    mcp.run()


def serve_http() -> None:
    """Remote entrypoint: streamable-HTTP transport for the Claude apps.

    The MCP endpoint is served at /mcp behind an OAuth 2.1 Bearer gate (see
    oauth.py) — claude.ai custom connectors force an OAuth handshake and won't
    connect to a no-auth server. WHOOP_MCP_SHARED_SECRET is the password on the
    authorize login page. Point the connector at:

        https://<host>/mcp
    """
    import os

    import uvicorn
    from starlette.responses import PlainTextResponse
    from starlette.requests import Request

    if not os.environ.get("WHOOP_MCP_SHARED_SECRET"):
        raise SystemExit(
            "WHOOP_MCP_SHARED_SECRET is required for HTTP mode. Set it to a "
            "long random string; it's the login password on the authorize page."
        )

    mcp.settings.streamable_http_path = "/mcp"

    # FastMCP's streamable-HTTP transport enables DNS-rebinding protection by
    # default, allowing only localhost Host/Origin headers — which 421s every
    # request once deployed behind a real hostname (e.g. *.onrender.com). That
    # protection guards browser attacks on localhost-bound dev servers; here the
    # server is public, TLS-terminated by the platform, and already gated by the
    # OAuth Bearer token, so we turn it off.
    from mcp.server.transport_security import TransportSecuritySettings

    mcp.settings.transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=False
    )

    # Unauthenticated liveness probe for the platform health check.
    @mcp.custom_route("/healthz", methods=["GET"])
    async def healthz(_request: Request) -> PlainTextResponse:
        return PlainTextResponse("ok")

    add_oauth_routes(mcp)

    app = BearerAuthMiddleware(mcp.streamable_http_app())
    uvicorn.run(
        app,
        host="0.0.0.0",  # noqa: S104 — bind all interfaces; the PaaS fronts it
        port=int(os.environ.get("PORT", "8080")),
    )


if __name__ == "__main__":
    main()
