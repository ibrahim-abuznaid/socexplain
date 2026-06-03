"""
Agent tools that query the simulated log store and public OSINT sources.
Each function takes typed arguments and returns structured data the LLM can reason over.

Also exports ToolExecutor — a structured execution harness with:
  - Wall-clock timing per tool call
  - Clean error recovery (no raw tracebacks in context)
  - Observation truncation so the context window stays lean
  - Parallel execution of concurrent tool_calls batches
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import datetime
from typing import Any

log = logging.getLogger(__name__)

from app.data.loader import load_scenario, load_threat_intel
from app.web_search import online_search


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _in_window(ts: str, start: str | None, end: str | None) -> bool:
    if not start and not end:
        return True
    event_dt = _parse_ts(ts)
    if start and _parse_ts(start) > event_dt:
        return False
    if end and _parse_ts(end) < event_dt:
        return False
    return True


def _active_scenario_logs(scenario_id: str) -> dict | None:
    return load_scenario(scenario_id)


# ---------------------------------------------------------------------------
# Tool 1 — Authentication logs
# ---------------------------------------------------------------------------

def query_auth_logs(
    scenario_id: str,
    username: str | None = None,
    source_ip: str | None = None,
    time_start: str | None = None,
    time_end: str | None = None,
    event_type: str = "all",
) -> dict[str, Any]:
    """
    Return authentication log entries filtered by the given criteria.

    Args:
        scenario_id: Which scenario dataset to query.
        username: Filter by username (partial match supported).
        source_ip: Filter by source IP (exact match).
        time_start: ISO8601 start of window (inclusive).
        time_end: ISO8601 end of window (inclusive).
        event_type: 'success', 'failure', or 'all'.
    """
    data = _active_scenario_logs(scenario_id)
    if not data:
        return {"error": f"Unknown scenario '{scenario_id}'", "logs": []}

    logs = data.get("auth_logs", [])
    results = []
    for entry in logs:
        if username and username.lower() not in (entry.get("username") or "").lower():
            continue
        if source_ip and entry.get("source_ip") != source_ip:
            continue
        if event_type != "all" and entry.get("event_type") != event_type:
            continue
        if not _in_window(entry.get("timestamp", ""), time_start, time_end):
            continue
        results.append(entry)

    return {
        "count": len(results),
        "logs": sorted(results, key=lambda x: x.get("timestamp", "")),
        "summary": {
            "total": len(results),
            "successes": sum(1 for r in results if r.get("event_type") == "success"),
            "failures": sum(1 for r in results if r.get("event_type") == "failure"),
            "unique_usernames": list({r.get("username") for r in results if r.get("username")}),
            "unique_source_ips": list({r.get("source_ip") for r in results if r.get("source_ip")}),
            "unique_targets": list({r.get("target_host") for r in results if r.get("target_host")}),
        },
    }


# ---------------------------------------------------------------------------
# Tool 2 — Network logs
# ---------------------------------------------------------------------------

def query_network_logs(
    scenario_id: str,
    source_ip: str | None = None,
    dest_ip: str | None = None,
    dest_port: int | None = None,
    time_start: str | None = None,
    time_end: str | None = None,
) -> dict[str, Any]:
    """
    Return network connection entries filtered by the given criteria.

    Args:
        scenario_id: Which scenario dataset to query.
        source_ip: Filter by source IP (exact match).
        dest_ip: Filter by destination IP (exact match).
        dest_port: Filter by destination port.
        time_start: ISO8601 start of window (inclusive).
        time_end: ISO8601 end of window (inclusive).
    """
    data = _active_scenario_logs(scenario_id)
    if not data:
        return {"error": f"Unknown scenario '{scenario_id}'", "logs": []}

    logs = data.get("network_logs", [])
    results = []
    for entry in logs:
        if source_ip and entry.get("source_ip") != source_ip:
            continue
        if dest_ip and entry.get("dest_ip") != dest_ip:
            continue
        if dest_port and entry.get("dest_port") != dest_port:
            continue
        if not _in_window(entry.get("timestamp", ""), time_start, time_end):
            continue
        results.append(entry)

    total_bytes_sent = sum(r.get("bytes_sent", 0) for r in results)
    total_bytes_recv = sum(r.get("bytes_received", 0) for r in results)

    return {
        "count": len(results),
        "logs": sorted(results, key=lambda x: x.get("timestamp", "")),
        "summary": {
            "total_bytes_sent": total_bytes_sent,
            "total_bytes_sent_human": _human_bytes(total_bytes_sent),
            "total_bytes_received": total_bytes_recv,
            "total_bytes_received_human": _human_bytes(total_bytes_recv),
            "unique_dest_ips": list({r.get("dest_ip") for r in results if r.get("dest_ip")}),
            "unique_dest_ports": list({r.get("dest_port") for r in results if r.get("dest_port") is not None}),
        },
    }


def _human_bytes(b: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if b < 1024:
            return f"{b:.1f} {unit}"
        b //= 1024
    return f"{b:.1f} PB"


# ---------------------------------------------------------------------------
# Tool 3 — Endpoint logs
# ---------------------------------------------------------------------------

def query_endpoint_logs(
    scenario_id: str,
    hostname: str | None = None,
    username: str | None = None,
    process_name: str | None = None,
    event_type: str | None = None,
    time_start: str | None = None,
    time_end: str | None = None,
) -> dict[str, Any]:
    """
    Return endpoint events (process creation, file writes, registry changes).

    Args:
        scenario_id: Which scenario dataset to query.
        hostname: Filter by hostname (partial match).
        username: Filter by username (partial match).
        process_name: Filter by process name (partial match).
        event_type: 'process_creation', 'file_write', 'registry_change', or None for all.
        time_start: ISO8601 start of window (inclusive).
        time_end: ISO8601 end of window (inclusive).
    """
    data = _active_scenario_logs(scenario_id)
    if not data:
        return {"error": f"Unknown scenario '{scenario_id}'", "logs": []}

    logs = data.get("endpoint_logs", [])
    results = []
    for entry in logs:
        if hostname and hostname.lower() not in (entry.get("hostname") or "").lower():
            continue
        if username and username.lower() not in (entry.get("username") or "").lower():
            continue
        if process_name and process_name.lower() not in (entry.get("process_name") or "").lower():
            continue
        if event_type and entry.get("event_type") != event_type:
            continue
        if not _in_window(entry.get("timestamp", ""), time_start, time_end):
            continue
        results.append(entry)

    return {
        "count": len(results),
        "logs": sorted(results, key=lambda x: x.get("timestamp", "")),
        "summary": {
            "process_creations": sum(1 for r in results if r.get("event_type") == "process_creation"),
            "file_writes": sum(1 for r in results if r.get("event_type") == "file_write"),
            "registry_changes": sum(1 for r in results if r.get("event_type") == "registry_change"),
            "unique_processes": list({r.get("process_name") for r in results if r.get("process_name")}),
            "unique_hosts": list({r.get("hostname") for r in results if r.get("hostname")}),
        },
    }


# ---------------------------------------------------------------------------
# Tool 4 — Threat intelligence lookup
# ---------------------------------------------------------------------------

def check_threat_intel(indicator: str) -> dict[str, Any]:
    """
    Look up an IP address, domain, or file hash in the threat intelligence database.

    Args:
        indicator: The IP address, domain name, or SHA256 hash to look up.
    """
    intel = load_threat_intel()

    # Try each category
    for category in ("ips", "domains", "hashes"):
        if indicator in intel.get(category, {}):
            return {
                "found": True,
                "category": category,
                **intel[category][indicator],
            }

    return {
        "found": False,
        "indicator": indicator,
        "malicious": False,
        "confidence": 0.0,
        "note": "No records found in threat intelligence database.",
    }


# ---------------------------------------------------------------------------
# Tool 5 — User context
# ---------------------------------------------------------------------------

def get_user_context(scenario_id: str, username: str) -> dict[str, Any]:
    """
    Return user profile and behavioral baseline for anomaly assessment.

    Args:
        scenario_id: Which scenario dataset to query.
        username: The username to look up.
    """
    data = _active_scenario_logs(scenario_id)
    if not data:
        return {"error": f"Unknown scenario '{scenario_id}'"}

    users = data.get("users", {})
    user = users.get(username)
    if not user:
        # Try partial match
        for key, val in users.items():
            if username.lower() in key.lower():
                user = val
                break

    if not user:
        return {
            "found": False,
            "username": username,
            "note": "User not found in directory. May be a service account or external identity.",
        }

    return {"found": True, **user}


# ---------------------------------------------------------------------------
# Tool registry — used by the agent to describe tools to the LLM
# ---------------------------------------------------------------------------

TOOL_FUNCTIONS: dict[str, callable] = {
    "query_auth_logs": query_auth_logs,
    "query_network_logs": query_network_logs,
    "query_endpoint_logs": query_endpoint_logs,
    "check_threat_intel": check_threat_intel,
    "get_user_context": get_user_context,
    "online_search": online_search,
}

# ---------------------------------------------------------------------------
# Live tool registry — Wazuh OpenSearch-backed versions
# Populated lazily on first access to avoid import-time circular deps.
# ---------------------------------------------------------------------------

_LIVE_TOOL_FUNCTIONS: dict[str, callable] | None = None


def _get_live_tools() -> dict[str, callable]:
    global _LIVE_TOOL_FUNCTIONS
    if _LIVE_TOOL_FUNCTIONS is None:
        from app.wazuh_tools import (
            query_auth_logs_live,
            query_network_logs_live,
            query_endpoint_logs_live,
            check_threat_intel_live,
            get_user_context_live,
        )
        _LIVE_TOOL_FUNCTIONS = {
            "query_auth_logs": query_auth_logs_live,
            "query_network_logs": query_network_logs_live,
            "query_endpoint_logs": query_endpoint_logs_live,
            "check_threat_intel": check_threat_intel_live,
            "get_user_context": get_user_context_live,
            "online_search": online_search,
        }
    return _LIVE_TOOL_FUNCTIONS


def _is_live_call(args: dict) -> bool:
    """Return True if this tool call targets a live Wazuh alert."""
    sid = args.get("scenario_id", "")
    return isinstance(sid, str) and sid.startswith("live-")

# ---------------------------------------------------------------------------
# ToolExecutor — structured harness around raw tool functions
# ---------------------------------------------------------------------------

class ToolExecutor:
    """
    Wraps TOOL_FUNCTIONS with timing, error recovery, and observation truncation.
    Can execute a batch of tool_calls in parallel when parallel_tool_calls=True.
    """

    def __init__(self, max_observation_chars: int = 3000, parallel: bool = True, timeout: float = 30.0):
        self.max_observation_chars = max_observation_chars
        self.parallel = parallel
        self.timeout = timeout

    async def execute_batch(
        self,
        tool_calls: list[dict],
    ) -> list[dict]:
        """
        Execute a list of tool_call dicts (as returned by the LLM).
        Returns a list of result dicts with keys: id, name, result, elapsed_ms, error.
        """
        if self.parallel and len(tool_calls) > 1:
            results = await asyncio.gather(
                *[self._execute_one(tc) for tc in tool_calls],
                return_exceptions=False,
            )
            return list(results)
        else:
            return [await self._execute_one(tc) for tc in tool_calls]

    async def _execute_one(self, tool_call: dict) -> dict:
        """Execute a single tool call and return a result envelope.

        Routing logic:
        - If scenario_id starts with 'live-', delegate to the Wazuh live tool.
          Live tools are async coroutines, so they are awaited directly.
        - Otherwise use the synchronous scenario tool via run_in_executor.
        """
        call_id = tool_call.get("id", "unknown")
        fn_info = tool_call.get("function", {})
        name = fn_info.get("name", "")
        raw_args = fn_info.get("arguments", "{}")

        t0 = time.perf_counter()
        error: str | None = None
        result_data: Any = None

        try:
            args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
        except json.JSONDecodeError as exc:
            args = {}
            error = f"Invalid JSON arguments: {exc}"

        if not error:
            is_live = _is_live_call(args)

            if is_live:
                # Wazuh live path — async coroutines
                fn = _get_live_tools().get(name)
                if fn is None:
                    error = f"Unknown tool: {name!r}"
                else:
                    try:
                        import inspect
                        if inspect.iscoroutinefunction(fn):
                            result_data = await asyncio.wait_for(
                                fn(**args),
                                timeout=self.timeout,
                            )
                        else:
                            # Synchronous live tool (e.g. check_threat_intel_live)
                            result_data = await asyncio.wait_for(
                                asyncio.to_thread(fn, **args),
                                timeout=self.timeout,
                            )
                    except asyncio.TimeoutError:
                        error = f"Tool '{name}' timed out after {self.timeout}s"
                    except TypeError as exc:
                        error = f"Invalid arguments for '{name}': {exc}"
                    except Exception as exc:
                        log.exception("Live tool %r raised unexpectedly", name)
                        error = f"Tool error: {type(exc).__name__}: {exc}"
            else:
                # Scenario path — synchronous functions run in thread executor
                fn = TOOL_FUNCTIONS.get(name)
                if fn is None:
                    error = f"Unknown tool: {name!r}"
                else:
                    try:
                        result_data = await asyncio.wait_for(
                            asyncio.to_thread(fn, **args),
                            timeout=self.timeout,
                        )
                    except asyncio.TimeoutError:
                        error = f"Tool '{name}' timed out after {self.timeout}s"
                    except TypeError as exc:
                        error = f"Invalid arguments for '{name}': {exc}"
                    except Exception as exc:
                        log.exception("Tool %r raised unexpectedly", name)
                        error = f"Tool error: {type(exc).__name__}: {exc}"

        elapsed_ms = round((time.perf_counter() - t0) * 1000)

        if error:
            observation = {"error": error, "tool": name, "elapsed_ms": elapsed_ms}
        else:
            observation = result_data

        # Truncate to keep context lean
        observation_str = json.dumps(observation, default=str)
        truncated = False
        if len(observation_str) > self.max_observation_chars:
            # Keep the summary sub-key if present (top-level dict)
            if isinstance(observation, dict) and "summary" in observation:
                trimmed = {"summary": observation["summary"], "_truncated": True, "elapsed_ms": elapsed_ms}
                observation_str = json.dumps(trimmed, default=str)
            else:
                observation_str = observation_str[: self.max_observation_chars] + "... [truncated]"
            truncated = True

        return {
            "id": call_id,
            "name": name,
            "args": args,
            "observation_str": observation_str,
            "elapsed_ms": elapsed_ms,
            "truncated": truncated,
            "error": error,
        }


TOOL_SCHEMAS: list[dict] = [
    {
        "type": "function",
        "function": {
            "name": "query_auth_logs",
            "description": "Query authentication logs for login events. Use to detect brute force, password spray, account takeover, and suspicious logon patterns.",
            "parameters": {
                "type": "object",
                "properties": {
                    "scenario_id": {"type": "string", "description": "The scenario dataset ID to query."},
                    "username": {"type": "string", "description": "Filter by username (partial match)."},
                    "source_ip": {"type": "string", "description": "Filter by source IP address (exact)."},
                    "time_start": {"type": "string", "description": "ISO8601 start datetime (e.g. 2025-03-15T02:00:00Z)."},
                    "time_end": {"type": "string", "description": "ISO8601 end datetime."},
                    "event_type": {"type": "string", "enum": ["success", "failure", "all"], "description": "Filter by event outcome."},
                },
                "required": ["scenario_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "query_network_logs",
            "description": "Query network connection logs. Use to detect lateral movement, C2 beaconing, data exfiltration, and suspicious external connections.",
            "parameters": {
                "type": "object",
                "properties": {
                    "scenario_id": {"type": "string", "description": "The scenario dataset ID to query."},
                    "source_ip": {"type": "string", "description": "Filter by source IP (exact)."},
                    "dest_ip": {"type": "string", "description": "Filter by destination IP (exact)."},
                    "dest_port": {"type": "integer", "description": "Filter by destination port number."},
                    "time_start": {"type": "string", "description": "ISO8601 start datetime."},
                    "time_end": {"type": "string", "description": "ISO8601 end datetime."},
                },
                "required": ["scenario_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "query_endpoint_logs",
            "description": "Query endpoint events including process creation, file writes, and registry changes. Use to detect malware execution, privilege escalation, and persistence.",
            "parameters": {
                "type": "object",
                "properties": {
                    "scenario_id": {"type": "string", "description": "The scenario dataset ID to query."},
                    "hostname": {"type": "string", "description": "Filter by hostname (partial match)."},
                    "username": {"type": "string", "description": "Filter by username (partial match)."},
                    "process_name": {"type": "string", "description": "Filter by process name (partial match)."},
                    "event_type": {"type": "string", "enum": ["process_creation", "file_write", "registry_change"], "description": "Filter by event type."},
                    "time_start": {"type": "string", "description": "ISO8601 start datetime."},
                    "time_end": {"type": "string", "description": "ISO8601 end datetime."},
                },
                "required": ["scenario_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_threat_intel",
            "description": "Look up an IP address, domain, or SHA256 file hash in the threat intelligence database to determine if it is known malicious.",
            "parameters": {
                "type": "object",
                "properties": {
                    "indicator": {"type": "string", "description": "The IP address, domain name, or SHA256 hash to look up."},
                },
                "required": ["indicator"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_user_context",
            "description": "Retrieve a user's profile, department, role, typical working hours, normal login locations, and privilege level to assess whether activity is anomalous.",
            "parameters": {
                "type": "object",
                "properties": {
                    "scenario_id": {"type": "string", "description": "The scenario dataset ID to query."},
                    "username": {"type": "string", "description": "The username to look up."},
                },
                "required": ["scenario_id", "username"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "online_search",
            "description": "Search the public web for OSINT context about an IP, domain, file hash, CVE, malware family, tool name, or suspicious process. Use this to add current external context and cite source URLs; do not treat snippets as proof without local evidence.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Search query, such as an IP address, domain, hash, CVE, malware family, or suspicious command plus security context.",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of search results to return, from 1 to 8.",
                        "minimum": 1,
                        "maximum": 8,
                    },
                },
                "required": ["query"],
            },
        },
    },
]
