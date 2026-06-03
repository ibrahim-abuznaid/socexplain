"""
Wazuh-backed implementations of the five SocExplain agent tools.

These are called when scenario_id starts with "live-", meaning the alert
came from Wazuh and logs should be queried from OpenSearch instead of
the static JSON scenario files.

Each function has the same signature as its counterpart in tools.py so
the ToolExecutor and agent prompt need no changes.

Fallback (demo / simulation mode):
  If OpenSearch is unavailable (WAZUH_* vars not set OR connection fails)
  AND the scenario_id encodes a known scenario ("live-01_password_spray"),
  the tool transparently falls back to the matching static JSON scenario.
  This allows full investigations to run without a live Wazuh stack.

The alert_id (= scenario_id stripped of "live-" prefix) is used to
scope queries to the relevant time window and agent, not as an OpenSearch
document ID (Wazuh stores by time-bucketed indices, not by alert ID).
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone, timedelta
from typing import Any

from app.wazuh_client import get_wazuh_client, wazuh_available

log = logging.getLogger(__name__)

# ── Scenario fallback ────────────────────────────────────────────────────────

def _extract_scenario_fallback(scenario_id: str) -> str | None:
    """
    If scenario_id is "live-{real_scenario_id}" and the real scenario exists
    in the JSON store, return the real scenario_id; otherwise return None.

    Examples:
      "live-01_password_spray" -> "01_password_spray"
      "live-1711234567.12345"  -> None  (no matching scenario)
    """
    if not scenario_id.startswith("live-"):
        return None
    candidate = scenario_id[len("live-"):]
    from app.data.loader import load_scenario
    if load_scenario(candidate):
        return candidate
    return None

# How far back to look for correlated logs (centred around the alert timestamp)
_LOOKBACK_MINUTES = 30
_LOOKAHEAD_MINUTES = 5


def _time_window(timestamp: str | None) -> tuple[str | None, str | None]:
    """
    Given an alert timestamp, return a (start, end) ISO8601 window for queries.
    Falls back to last 30 minutes if timestamp is missing.
    """
    if not timestamp:
        end = datetime.now(timezone.utc)
        start = end - timedelta(minutes=_LOOKBACK_MINUTES)
        return start.isoformat(), end.isoformat()
    try:
        ts = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        start = ts - timedelta(minutes=_LOOKBACK_MINUTES)
        end = ts + timedelta(minutes=_LOOKAHEAD_MINUTES)
        return start.isoformat(), end.isoformat()
    except ValueError:
        end = datetime.now(timezone.utc)
        start = end - timedelta(minutes=_LOOKBACK_MINUTES)
        return start.isoformat(), end.isoformat()


def _unavailable(tool_name: str) -> dict:
    return {
        "error": (
            f"Wazuh is not configured. Set WAZUH_* environment variables "
            f"to enable live {tool_name} queries."
        ),
        "logs": [],
        "count": 0,
        "source": "unavailable",
    }


# ── Tool: query_auth_logs (live) ─────────────────────────────────────────────

async def query_auth_logs_live(
    scenario_id: str,
    username: str | None = None,
    source_ip: str | None = None,
    time_start: str | None = None,
    time_end: str | None = None,
    event_type: str = "all",
    alert_timestamp: str | None = None,
) -> dict[str, Any]:
    """
    Query Wazuh OpenSearch for authentication events correlated with this alert.
    Falls back to the matching scenario JSON when OpenSearch is unavailable.
    """
    # ── Scenario fallback (demo / simulation mode) ─────────────────────────
    fallback_sid = _extract_scenario_fallback(scenario_id)
    if fallback_sid and not wazuh_available():
        log.info("query_auth_logs_live: using scenario fallback '%s'", fallback_sid)
        from app.tools import query_auth_logs
        return query_auth_logs(
            scenario_id=fallback_sid,
            username=username,
            source_ip=source_ip,
            time_start=time_start,
            time_end=time_end,
            event_type=event_type,
        )

    if not wazuh_available():
        return _unavailable("auth_logs")

    client = get_wazuh_client()
    ts_start, ts_end = _time_window(alert_timestamp)
    actual_start = time_start or ts_start
    actual_end = time_end or ts_end

    try:
        return await client.indexer.query_auth_logs(
            alert_id=scenario_id,
            username=username,
            source_ip=source_ip,
            time_start=actual_start,
            time_end=actual_end,
            event_type=event_type,
        )
    except Exception as exc:
        log.error("Live query_auth_logs failed: %s", exc)
        # Try scenario fallback on OpenSearch error too
        if fallback_sid:
            log.info("query_auth_logs_live: OpenSearch failed, using scenario fallback")
            from app.tools import query_auth_logs
            return query_auth_logs(scenario_id=fallback_sid, username=username,
                                   source_ip=source_ip, time_start=time_start,
                                   time_end=time_end, event_type=event_type)
        return {"error": f"OpenSearch query failed: {exc}", "logs": [], "count": 0, "source": "wazuh_live"}


# ── Tool: query_network_logs (live) ─────────────────────────────────────────

async def query_network_logs_live(
    scenario_id: str,
    source_ip: str | None = None,
    dest_ip: str | None = None,
    dest_port: int | None = None,
    time_start: str | None = None,
    time_end: str | None = None,
    alert_timestamp: str | None = None,
) -> dict[str, Any]:
    """
    Query Wazuh OpenSearch for network/firewall events correlated with this alert.
    Falls back to the matching scenario JSON when OpenSearch is unavailable.
    """
    fallback_sid = _extract_scenario_fallback(scenario_id)
    if fallback_sid and not wazuh_available():
        log.info("query_network_logs_live: using scenario fallback '%s'", fallback_sid)
        from app.tools import query_network_logs
        return query_network_logs(
            scenario_id=fallback_sid,
            source_ip=source_ip,
            dest_ip=dest_ip,
            dest_port=dest_port,
            time_start=time_start,
            time_end=time_end,
        )

    if not wazuh_available():
        return _unavailable("network_logs")

    client = get_wazuh_client()
    ts_start, ts_end = _time_window(alert_timestamp)
    actual_start = time_start or ts_start
    actual_end = time_end or ts_end

    try:
        return await client.indexer.query_network_logs(
            alert_id=scenario_id,
            source_ip=source_ip,
            dest_ip=dest_ip,
            dest_port=dest_port,
            time_start=actual_start,
            time_end=actual_end,
        )
    except Exception as exc:
        log.error("Live query_network_logs failed: %s", exc)
        if fallback_sid:
            log.info("query_network_logs_live: OpenSearch failed, using scenario fallback")
            from app.tools import query_network_logs
            return query_network_logs(scenario_id=fallback_sid, source_ip=source_ip,
                                      dest_ip=dest_ip, dest_port=dest_port,
                                      time_start=time_start, time_end=time_end)
        return {"error": f"OpenSearch query failed: {exc}", "logs": [], "count": 0, "source": "wazuh_live"}


# ── Tool: query_endpoint_logs (live) ────────────────────────────────────────

async def query_endpoint_logs_live(
    scenario_id: str,
    hostname: str | None = None,
    username: str | None = None,
    process_name: str | None = None,
    event_type: str | None = None,
    time_start: str | None = None,
    time_end: str | None = None,
    alert_timestamp: str | None = None,
) -> dict[str, Any]:
    """
    Query Wazuh OpenSearch for endpoint events (Sysmon, Windows Security).
    Falls back to the matching scenario JSON when OpenSearch is unavailable.
    """
    fallback_sid = _extract_scenario_fallback(scenario_id)
    if fallback_sid and not wazuh_available():
        log.info("query_endpoint_logs_live: using scenario fallback '%s'", fallback_sid)
        from app.tools import query_endpoint_logs
        return query_endpoint_logs(
            scenario_id=fallback_sid,
            hostname=hostname,
            username=username,
            process_name=process_name,
            event_type=event_type,
            time_start=time_start,
            time_end=time_end,
        )

    if not wazuh_available():
        return _unavailable("endpoint_logs")

    client = get_wazuh_client()
    ts_start, ts_end = _time_window(alert_timestamp)
    actual_start = time_start or ts_start
    actual_end = time_end or ts_end

    try:
        return await client.indexer.query_endpoint_logs(
            alert_id=scenario_id,
            hostname=hostname,
            username=username,
            process_name=process_name,
            event_type=event_type,
            time_start=actual_start,
            time_end=actual_end,
        )
    except Exception as exc:
        log.error("Live query_endpoint_logs failed: %s", exc)
        if fallback_sid:
            log.info("query_endpoint_logs_live: OpenSearch failed, using scenario fallback")
            from app.tools import query_endpoint_logs
            return query_endpoint_logs(scenario_id=fallback_sid, hostname=hostname,
                                       username=username, process_name=process_name,
                                       event_type=event_type, time_start=time_start,
                                       time_end=time_end)
        return {"error": f"OpenSearch query failed: {exc}", "logs": [], "count": 0, "source": "wazuh_live"}


# ── Tool: check_threat_intel (live) ─────────────────────────────────────────
# Threat intel still uses the local JSON store.
# Wazuh CDB lists are a stretch goal — the local DB is already comprehensive.

def check_threat_intel_live(indicator: str) -> dict[str, Any]:
    """
    Delegate to the original threat intel tool (same data source).
    Wazuh CDB list enrichment is a future enhancement.
    """
    from app.tools import check_threat_intel
    return check_threat_intel(indicator)


# ── Tool: get_user_context (live) ────────────────────────────────────────────
# Wazuh does not natively store HR/directory user profiles.
# We synthesize context from OpenSearch auth event history for live alerts.

async def get_user_context_live(
    scenario_id: str,
    username: str,
    alert_timestamp: str | None = None,
) -> dict[str, Any]:
    """
    Build a user context from Wazuh authentication history.
    Falls back to the matching scenario JSON when OpenSearch is unavailable.
    """
    fallback_sid = _extract_scenario_fallback(scenario_id)
    if fallback_sid and not wazuh_available():
        log.info("get_user_context_live: using scenario fallback '%s'", fallback_sid)
        from app.tools import get_user_context
        return get_user_context(scenario_id=fallback_sid, username=username)

    if not wazuh_available():
        return _unavailable("user_context")

    client = get_wazuh_client()

    try:
        # Look at a full week of auth history to build a baseline
        from datetime import datetime, timezone, timedelta
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=7)

        result = await client.indexer.query_auth_logs(
            alert_id=scenario_id,
            username=username,
            time_start=start.isoformat(),
            time_end=end.isoformat(),
            event_type="all",
        )

        logs = result.get("logs", [])
        if not logs:
            return {
                "found": False,
                "username": username,
                "note": "No authentication history found in Wazuh for this user. May be a new account or external identity.",
                "source": "wazuh_live",
            }

        successes = [l for l in logs if l.get("event_type") == "success"]
        failures = [l for l in logs if l.get("event_type") == "failure"]
        source_ips = list({l.get("source_ip", "") for l in logs if l.get("source_ip")})
        target_hosts = list({l.get("target_host", "") for l in logs if l.get("target_host")})

        # Infer typical working hours from success login timestamps
        login_hours: list[int] = []
        for l in successes:
            try:
                dt = datetime.fromisoformat(l["timestamp"].replace("Z", "+00:00"))
                login_hours.append(dt.hour)
            except Exception:
                pass

        typical_hours = "unknown"
        if login_hours:
            avg_hour = sum(login_hours) // len(login_hours)
            typical_hours = f"{max(0, avg_hour - 2):02d}:00 - {min(23, avg_hour + 10):02d}:00 UTC"

        return {
            "found": True,
            "username": username,
            "source": "wazuh_live",
            "auth_summary_7d": {
                "total_logins": len(logs),
                "successful_logins": len(successes),
                "failed_logins": len(failures),
                "failure_rate_pct": round(len(failures) / max(len(logs), 1) * 100, 1),
                "unique_source_ips": source_ips[:10],
                "typical_login_hosts": target_hosts[:5],
                "inferred_typical_hours": typical_hours,
            },
            "note": (
                "Context built from Wazuh authentication history. "
                "HR profile data not available in this environment."
            ),
        }

    except Exception as exc:
        log.error("Live get_user_context failed: %s", exc)
        if fallback_sid:
            from app.tools import get_user_context
            return get_user_context(scenario_id=fallback_sid, username=username)
        return {
            "found": False,
            "username": username,
            "error": f"OpenSearch query failed: {exc}",
            "source": "wazuh_live",
        }
