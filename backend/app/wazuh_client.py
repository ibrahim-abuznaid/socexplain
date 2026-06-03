"""
Wazuh SIEM client — handles all communication with the Wazuh stack.

Two sub-clients:
  WazuhManagerClient  — REST API (port 55000), JWT-authenticated
  WazuhIndexerClient  — OpenSearch API (port 9200), basic-auth

Top-level WazuhClient composes both and exposes the methods
that the agent tools and webhook handler need.

All environment variables are read once at import time and cached.
If WAZUH_API_URL is not set, wazuh_available() returns False and
the live-mode falls back gracefully.
"""
from __future__ import annotations

import asyncio
import logging
import os
import time
from datetime import datetime, timezone, timedelta
from typing import Any

import httpx

log = logging.getLogger(__name__)

# ── Configuration from environment ──────────────────────────────────────────

_API_URL: str = os.getenv("WAZUH_API_URL", "")
_API_USER: str = os.getenv("WAZUH_API_USER", "wazuh-wui")
_API_PASSWORD: str = os.getenv("WAZUH_API_PASSWORD", "")
_INDEXER_URL: str = os.getenv("WAZUH_INDEXER_URL", "")
_INDEXER_USER: str = os.getenv("WAZUH_INDEXER_USER", "admin")
_INDEXER_PASSWORD: str = os.getenv("WAZUH_INDEXER_PASSWORD", "")

# Token cache — avoid authenticating on every request
_jwt_token: str | None = None
_jwt_expires_at: float = 0.0
_JWT_TTL_SECONDS = 840  # Wazuh tokens last 15 min; refresh at 14 min


def wazuh_available() -> bool:
    """Return True if Wazuh connection vars are configured."""
    return bool(_API_URL and _API_PASSWORD and _INDEXER_URL and _INDEXER_PASSWORD)


# ── Shared httpx client (SSL verification disabled for self-signed certs) ───

def _make_client(base_url: str, **kwargs) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        base_url=base_url,
        verify=False,  # Wazuh uses self-signed certs in Docker
        timeout=30.0,
        **kwargs,
    )


# ── Wazuh Manager REST API client ───────────────────────────────────────────

class WazuhManagerClient:
    """
    Authenticated client for the Wazuh Manager REST API (port 55000).
    JWT token is fetched once and reused until it expires.
    """

    def __init__(self):
        self._client = _make_client(_API_URL)

    async def _get_token(self) -> str:
        global _jwt_token, _jwt_expires_at

        if _jwt_token and time.monotonic() < _jwt_expires_at:
            return _jwt_token

        log.info("Refreshing Wazuh JWT token...")
        resp = await self._client.post(
            "/security/user/authenticate",
            auth=(_API_USER, _API_PASSWORD),
            params={"raw": "true"},
        )
        resp.raise_for_status()
        _jwt_token = resp.text.strip().strip('"')
        _jwt_expires_at = time.monotonic() + _JWT_TTL_SECONDS
        return _jwt_token

    async def _get(self, path: str, **params) -> dict:
        token = await self._get_token()
        resp = await self._client.get(
            path,
            headers={"Authorization": f"Bearer {token}"},
            params=params,
        )
        resp.raise_for_status()
        return resp.json()

    async def get_agents(self) -> list[dict]:
        """List registered Wazuh agents."""
        data = await self._get("/agents", limit=500)
        return data.get("data", {}).get("affected_items", [])

    async def get_manager_info(self) -> dict:
        """Return Wazuh manager version and status."""
        return await self._get("/manager/info")

    async def close(self) -> None:
        await self._client.aclose()


# ── Wazuh OpenSearch (indexer) client ───────────────────────────────────────

_ALERTS_INDEX = "wazuh-alerts-*"
_ARCHIVES_INDEX = "wazuh-archives-*"

_SEVERITY_RANGES = {
    # (min_level inclusive, max_level inclusive) -> SocExplain severity
    (12, 15): "critical",
    (8, 11): "high",
    (4, 7): "medium",
    (0, 3): "low",
}


def _level_to_severity(level: int) -> str:
    for (lo, hi), sev in _SEVERITY_RANGES.items():
        if lo <= level <= hi:
            return sev
    return "medium"


class WazuhIndexerClient:
    """
    OpenSearch client for the Wazuh indexer (port 9200).
    Uses the OpenSearch REST API directly (no SDK dependency).
    """

    def __init__(self):
        self._client = _make_client(
            _INDEXER_URL,
            auth=(_INDEXER_USER, _INDEXER_PASSWORD),
        )

    async def search(self, index: str, query: dict, size: int = 100) -> list[dict]:
        """Run an OpenSearch query and return the raw _source hits."""
        body = {"query": query, "size": size, "sort": [{"timestamp": {"order": "asc"}}]}
        resp = await self._client.post(
            f"/{index}/_search",
            json=body,
            headers={"Content-Type": "application/json"},
        )
        resp.raise_for_status()
        hits = resp.json().get("hits", {}).get("hits", [])
        return [h.get("_source", h) for h in hits]

    # ── Auth log queries ─────────────────────────────────────────────────

    async def query_auth_logs(
        self,
        alert_id: str,
        username: str | None = None,
        source_ip: str | None = None,
        time_start: str | None = None,
        time_end: str | None = None,
        event_type: str = "all",
    ) -> dict:
        """
        Query Wazuh authentication events.
        Maps to Windows EventID 4624 (success) and 4625 (failure),
        plus Linux PAM and SSH decoder groups.
        """
        must: list[dict] = [
            {
                "bool": {
                    "should": [
                        {"terms": {"rule.groups": ["authentication_failed", "authentication_success", "authentication_failures"]}},
                        {"terms": {"data.win.system.eventID": ["4624", "4625", "4776", "4648"]}},
                        {"terms": {"rule.groups": ["sshd", "pam"]}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        ]

        if event_type == "success":
            must.append({"terms": {"rule.groups": ["authentication_success"]}})
        elif event_type == "failure":
            must.append({"terms": {"rule.groups": ["authentication_failed", "authentication_failures"]}})

        if username:
            must.append({"bool": {"should": [
                {"wildcard": {"data.srcuser": f"*{username}*"}},
                {"wildcard": {"data.dstuser": f"*{username}*"}},
                {"wildcard": {"data.win.eventdata.targetUserName": f"*{username}*"}},
            ], "minimum_should_match": 1}})

        if source_ip:
            must.append({"bool": {"should": [
                {"term": {"data.srcip": source_ip}},
                {"term": {"agent.ip": source_ip}},
                {"term": {"data.win.eventdata.ipAddress": source_ip}},
            ], "minimum_should_match": 1}})

        _add_time_range(must, time_start, time_end)

        raw = await self.search(_ALERTS_INDEX, {"bool": {"must": must}}, size=200)
        logs = [_normalize_auth_event(r) for r in raw]

        return {
            "count": len(logs),
            "logs": logs,
            "source": "wazuh_live",
            "summary": {
                "total": len(logs),
                "successes": sum(1 for l in logs if l["event_type"] == "success"),
                "failures": sum(1 for l in logs if l["event_type"] == "failure"),
                "unique_usernames": list({l["username"] for l in logs if l["username"]}),
                "unique_source_ips": list({l["source_ip"] for l in logs if l["source_ip"]}),
                "unique_targets": list({l["target_host"] for l in logs if l["target_host"]}),
            },
        }

    # ── Network log queries ──────────────────────────────────────────────

    async def query_network_logs(
        self,
        alert_id: str,
        source_ip: str | None = None,
        dest_ip: str | None = None,
        dest_port: int | None = None,
        time_start: str | None = None,
        time_end: str | None = None,
    ) -> dict:
        """
        Query Wazuh network/firewall events.
        Covers iptables, Suricata IDS, Windows Firewall, and netflow decoder groups.
        """
        must: list[dict] = [
            {
                "bool": {
                    "should": [
                        {"terms": {"rule.groups": ["firewall", "ids", "siem", "network"]}},
                        {"terms": {"decoder.name": ["iptables", "cisco-ios", "suricata", "windows-firewall"]}},
                        {"term": {"data.win.system.eventID": "5156"}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        ]

        if source_ip:
            must.append({"bool": {"should": [
                {"term": {"data.srcip": source_ip}},
                {"term": {"data.src_ip": source_ip}},
            ], "minimum_should_match": 1}})

        if dest_ip:
            must.append({"bool": {"should": [
                {"term": {"data.dstip": dest_ip}},
                {"term": {"data.dst_ip": dest_ip}},
            ], "minimum_should_match": 1}})

        if dest_port:
            must.append({"bool": {"should": [
                {"term": {"data.dstport": str(dest_port)}},
                {"term": {"data.dst_port": str(dest_port)}},
            ], "minimum_should_match": 1}})

        _add_time_range(must, time_start, time_end)

        raw = await self.search(_ALERTS_INDEX, {"bool": {"must": must}}, size=200)
        logs = [_normalize_network_event(r) for r in raw]

        total_bytes_sent = sum(l.get("bytes_sent", 0) for l in logs)
        total_bytes_recv = sum(l.get("bytes_received", 0) for l in logs)

        return {
            "count": len(logs),
            "logs": logs,
            "source": "wazuh_live",
            "summary": {
                "total_bytes_sent": total_bytes_sent,
                "total_bytes_received": total_bytes_recv,
                "unique_dest_ips": list({l["dest_ip"] for l in logs if l.get("dest_ip")}),
                "unique_dest_ports": list({l["dest_port"] for l in logs if l.get("dest_port")}),
            },
        }

    # ── Endpoint log queries ─────────────────────────────────────────────

    async def query_endpoint_logs(
        self,
        alert_id: str,
        hostname: str | None = None,
        username: str | None = None,
        process_name: str | None = None,
        event_type: str | None = None,
        time_start: str | None = None,
        time_end: str | None = None,
    ) -> dict:
        """
        Query Wazuh endpoint events (process creation, file writes, registry changes).
        Primarily covers Sysmon events and Windows Security event logs.
        """
        # Sysmon EventIDs: 1=process_creation, 11=FileCreate, 13=RegistryValueSet
        sysmon_ids: list[str] = []
        if event_type == "process_creation":
            sysmon_ids = ["1"]
        elif event_type == "file_write":
            sysmon_ids = ["11", "23"]
        elif event_type == "registry_change":
            sysmon_ids = ["12", "13", "14"]
        else:
            sysmon_ids = ["1", "11", "12", "13", "14", "23"]

        must: list[dict] = [
            {
                "bool": {
                    "should": [
                        {"terms": {"data.win.system.eventID": sysmon_ids}},
                        {"terms": {"rule.groups": ["sysmon", "windows_security"]}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        ]

        if hostname:
            must.append({"wildcard": {"agent.name": f"*{hostname}*"}})

        if username:
            must.append({"bool": {"should": [
                {"wildcard": {"data.win.eventdata.user": f"*{username}*"}},
                {"wildcard": {"data.srcuser": f"*{username}*"}},
            ], "minimum_should_match": 1}})

        if process_name:
            must.append({"bool": {"should": [
                {"wildcard": {"data.win.eventdata.image": f"*{process_name}*"}},
                {"wildcard": {"data.win.eventdata.parentImage": f"*{process_name}*"}},
            ], "minimum_should_match": 1}})

        _add_time_range(must, time_start, time_end)

        raw = await self.search(_ALERTS_INDEX, {"bool": {"must": must}}, size=200)
        logs = [_normalize_endpoint_event(r) for r in raw]

        return {
            "count": len(logs),
            "logs": logs,
            "source": "wazuh_live",
            "summary": {
                "process_creations": sum(1 for l in logs if l["event_type"] == "process_creation"),
                "file_writes": sum(1 for l in logs if l["event_type"] == "file_write"),
                "registry_changes": sum(1 for l in logs if l["event_type"] == "registry_change"),
                "unique_processes": list({l["process_name"] for l in logs if l.get("process_name")}),
                "unique_hosts": list({l["hostname"] for l in logs if l.get("hostname")}),
            },
        }

    async def get_recent_alerts(self, limit: int = 50, min_level: int = 6) -> list[dict]:
        """
        Fetch recent high-severity alerts from Wazuh for the live queue.
        Returns alerts sorted by timestamp descending.
        """
        must: list[dict] = [
            {"range": {"rule.level": {"gte": min_level}}},
            {"range": {"timestamp": {"gte": "now-1h"}}},
        ]
        body = {
            "query": {"bool": {"must": must}},
            "size": limit,
            "sort": [{"timestamp": {"order": "desc"}}],
        }
        resp = await self._client.post(
            f"/{_ALERTS_INDEX}/_search",
            json=body,
            headers={"Content-Type": "application/json"},
        )
        resp.raise_for_status()
        hits = resp.json().get("hits", {}).get("hits", [])
        return [h.get("_source", h) for h in hits]

    async def close(self) -> None:
        await self._client.aclose()


# ── Event normalizers ────────────────────────────────────────────────────────

def _get_nested(d: dict, *keys: str, default: Any = None) -> Any:
    """Safe nested dict access."""
    for k in keys:
        if not isinstance(d, dict):
            return default
        d = d.get(k, {})
    return d if d != {} else default


def _normalize_auth_event(raw: dict) -> dict:
    """Map a Wazuh auth alert to the schema expected by SocExplain auth tools."""
    data = raw.get("data", {})
    win = data.get("win", {})
    ev = win.get("eventdata", {})
    groups = raw.get("rule", {}).get("groups", [])

    is_success = any(g in groups for g in ["authentication_success"])
    # Windows EventID 4624 = success
    event_id = str(_get_nested(raw, "data", "win", "system", "eventID") or "")
    if event_id == "4624":
        is_success = True
    elif event_id in ("4625", "4776"):
        is_success = False

    username = (
        ev.get("targetUserName")
        or ev.get("subjectUserName")
        or data.get("dstuser")
        or data.get("srcuser")
        or ""
    )
    source_ip = (
        ev.get("ipAddress")
        or data.get("srcip")
        or raw.get("agent", {}).get("ip")
        or ""
    )
    target_host = (
        _get_nested(raw, "data", "win", "system", "computer")
        or raw.get("agent", {}).get("name")
        or ""
    )

    return {
        "timestamp": raw.get("timestamp", ""),
        "source_ip": source_ip,
        "username": username,
        "target_host": target_host,
        "event_type": "success" if is_success else "failure",
        "failure_reason": ev.get("status") or ev.get("subStatus") or ("" if is_success else "AuthFailure"),
        "logon_type": ev.get("logonType") or "Network",
        "rule_id": raw.get("rule", {}).get("id", ""),
        "rule_description": raw.get("rule", {}).get("description", ""),
    }


def _normalize_network_event(raw: dict) -> dict:
    """Map a Wazuh network/firewall alert to the SocExplain network log schema."""
    data = raw.get("data", {})
    return {
        "timestamp": raw.get("timestamp", ""),
        "source_ip": data.get("srcip") or data.get("src_ip") or "",
        "dest_ip": data.get("dstip") or data.get("dst_ip") or "",
        "dest_port": _safe_int(data.get("dstport") or data.get("dst_port")),
        "protocol": data.get("proto") or data.get("protocol") or "TCP",
        "bytes_sent": _safe_int(data.get("bytes_sent") or data.get("sent")),
        "bytes_received": _safe_int(data.get("bytes_received") or data.get("recv")),
        "connection_count": 1,
        "duration_seconds": _safe_int(data.get("duration")),
        "rule_id": raw.get("rule", {}).get("id", ""),
        "rule_description": raw.get("rule", {}).get("description", ""),
    }


def _normalize_endpoint_event(raw: dict) -> dict:
    """Map a Wazuh endpoint/Sysmon alert to the SocExplain endpoint log schema."""
    data = raw.get("data", {})
    ev = _get_nested(raw, "data", "win", "eventdata") or {}
    event_id = str(_get_nested(raw, "data", "win", "system", "eventID") or "")

    if event_id == "1":
        etype = "process_creation"
    elif event_id in ("11", "23"):
        etype = "file_write"
    elif event_id in ("12", "13", "14"):
        etype = "registry_change"
    else:
        etype = "process_creation"

    process_name = (ev.get("image") or "").split("\\")[-1] or data.get("process", {}).get("name", "")
    parent_name = (ev.get("parentImage") or "").split("\\")[-1]

    return {
        "timestamp": raw.get("timestamp", ""),
        "hostname": raw.get("agent", {}).get("name", ""),
        "username": ev.get("user") or data.get("srcuser") or "",
        "event_type": etype,
        "process_name": process_name,
        "process_id": _safe_int(ev.get("processId")),
        "parent_process": parent_name,
        "command_line": ev.get("commandLine") or "",
        "file_path": ev.get("targetFilename") or ev.get("image") or "",
        "registry_key": ev.get("targetObject") or "",
        "rule_id": raw.get("rule", {}).get("id", ""),
        "rule_description": raw.get("rule", {}).get("description", ""),
    }


def _safe_int(val: Any) -> int:
    try:
        return int(val or 0)
    except (ValueError, TypeError):
        return 0


def _add_time_range(must: list, time_start: str | None, time_end: str | None) -> None:
    """Append a range clause to the bool/must list if time bounds are given."""
    if time_start or time_end:
        r: dict[str, str] = {}
        if time_start:
            r["gte"] = time_start
        if time_end:
            r["lte"] = time_end
        must.append({"range": {"timestamp": r}})


# ── Composite WazuhClient ────────────────────────────────────────────────────

class WazuhClient:
    """
    Top-level Wazuh client that combines manager API and indexer access.
    Instantiated lazily — call wazuh_available() before using.
    """

    def __init__(self):
        self.manager = WazuhManagerClient()
        self.indexer = WazuhIndexerClient()

    async def health_check(self) -> dict:
        """Quick liveness check — returns version info or error."""
        try:
            info = await self.manager.get_manager_info()
            return {"status": "ok", "wazuh": info}
        except Exception as exc:
            return {"status": "error", "detail": str(exc)}

    async def close(self) -> None:
        await self.manager.close()
        await self.indexer.close()


# ── Singleton instance ───────────────────────────────────────────────────────

_client_instance: WazuhClient | None = None


def get_wazuh_client() -> WazuhClient | None:
    """Return the singleton WazuhClient, or None if Wazuh is not configured."""
    global _client_instance
    if not wazuh_available():
        return None
    if _client_instance is None:
        _client_instance = WazuhClient()
    return _client_instance
