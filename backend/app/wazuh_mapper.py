"""
WazuhAlertMapper — translates a raw Wazuh alert JSON payload
(as sent by the Wazuh Integrator) into a SocExplain AlertInput.

Wazuh alert envelope (from ossec-integratord):
{
  "id": "1711234567.12345",
  "timestamp": "2025-03-15T02:17:43.123+0000",
  "rule": {
    "level": 12,
    "description": "Multiple authentication failures",
    "id": "5551",
    "mitre": {"id": ["T1110"], "tactic": [...], "technique": [...]},
    "groups": ["authentication_failed", "sshd"]
  },
  "agent": {"id": "001", "name": "CORP-DC01", "ip": "10.10.0.5"},
  "manager": {"name": "wazuh.manager"},
  "data": {
    "srcip": "185.220.101.47",
    "srcuser": "j.morrison",
    "dstuser": "Administrator",
    ...
  },
  "location": "..."
}

The resulting AlertInput has scenario_id = "live-{alert_id}" so the
agent tools know to query Wazuh's OpenSearch instead of JSON files.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any

from app.schemas import AlertInput


# Wazuh rule level -> SocExplain severity
_LEVEL_MAP: list[tuple[int, str]] = [
    (12, "critical"),
    (8, "high"),
    (4, "medium"),
    (0, "low"),
]


def _level_to_severity(level: int) -> str:
    for threshold, sev in _LEVEL_MAP:
        if level >= threshold:
            return sev
    return "low"


# Keywords in rule description -> SocExplain alert type
_TYPE_PATTERNS: list[tuple[str, str]] = [
    (r"password.spray|multiple.*auth.*fail|brute.force", "Multiple Failed Logins Detected"),
    (r"rdp|remote.desktop|lateral.movement", "Lateral Movement via RDP"),
    (r"exfiltrat|large.*transfer|data.*transfer", "Suspicious Data Transfer Detected"),
    (r"privilege.*escal|scheduled.task|token.*manipulat", "Privilege Escalation Detected"),
    (r"phish|macro|powershell.*download|malware|payload|c2|command.*control", "Malware Execution Detected"),
    (r"sql.inject|web.*attack|xss|rfi|lfi", "Web Attack Detected"),
    (r"port.scan|nmap|reconnaissance", "Port Scan Detected"),
    (r"policy.violation|audit|compliance", "Policy Violation"),
]


def _rule_description_to_type(description: str) -> str:
    desc_lower = description.lower()
    for pattern, alert_type in _TYPE_PATTERNS:
        if re.search(pattern, desc_lower):
            return alert_type
    return description[:80] if description else "Unknown Alert"


def _extract_source_ip(alert: dict) -> str:
    """Try multiple field paths for source IP."""
    data = alert.get("data", {})
    candidates = [
        data.get("srcip"),
        data.get("src_ip"),
        _nested(alert, "data", "win", "eventdata", "ipAddress"),
        _nested(alert, "data", "win", "eventdata", "sourceAddress"),
        alert.get("agent", {}).get("ip"),
    ]
    for c in candidates:
        if c and c not in ("::1", "127.0.0.1", "0.0.0.0"):
            return str(c)
    return alert.get("agent", {}).get("ip", "unknown")


def _extract_target_user(alert: dict) -> str:
    """Try multiple field paths for target/source username."""
    data = alert.get("data", {})
    ev = _nested(alert, "data", "win", "eventdata") or {}
    candidates = [
        data.get("dstuser"),
        ev.get("targetUserName"),
        data.get("srcuser"),
        ev.get("subjectUserName"),
    ]
    for c in candidates:
        if c and c.lower() not in ("system", "-", "n/a", "anonymous", ""):
            return str(c)
    return "unknown"


def _extract_target_host(alert: dict) -> str:
    """Use agent name as target host."""
    return alert.get("agent", {}).get("name") or alert.get("manager", {}).get("name") or "unknown-host"


def _normalize_timestamp(ts: str) -> str:
    """Ensure timestamp is ISO8601 with Z suffix."""
    if not ts:
        return datetime.now(timezone.utc).isoformat()
    # Wazuh format: "2025-03-15T02:17:43.123+0000"
    try:
        ts = ts.replace("+0000", "Z").replace("+00:00", "Z")
        if "." in ts:
            # Trim microseconds to milliseconds
            parts = ts.split(".")
            ms = parts[1][:3]
            ts = f"{parts[0]}.{ms}Z" if not ts.endswith("Z") else ts
        return ts
    except Exception:
        return datetime.now(timezone.utc).isoformat()


def _nested(d: dict, *keys: str) -> Any:
    for k in keys:
        if not isinstance(d, dict):
            return None
        d = d.get(k)  # type: ignore[assignment]
        if d is None:
            return None
    return d


def _make_alert_id(alert: dict) -> str:
    """Generate a stable unique ID from Wazuh alert fields."""
    raw_id = alert.get("id") or alert.get("_id") or ""
    if raw_id:
        return f"live-{raw_id}"
    # Fallback: hash timestamp + rule id
    ts = alert.get("timestamp", "")
    rule_id = alert.get("rule", {}).get("id", "")
    h = hashlib.sha1(f"{ts}{rule_id}".encode()).hexdigest()[:8]
    return f"live-{h}"


class WazuhAlertMapper:
    """
    Stateless mapper: raw Wazuh alert dict -> SocExplain AlertInput.

    Usage:
        alert_input = WazuhAlertMapper.map(wazuh_payload)
    """

    @staticmethod
    def map(alert: dict) -> AlertInput:
        rule = alert.get("rule", {})
        level = int(rule.get("level", 6))
        description = rule.get("description", "")

        alert_id = _make_alert_id(alert)
        alert_type = _rule_description_to_type(description)
        severity = _level_to_severity(level)
        source_ip = _extract_source_ip(alert)
        target_user = _extract_target_user(alert)
        target_host = _extract_target_host(alert)
        timestamp = _normalize_timestamp(alert.get("timestamp", ""))

        # If the simulation script (or a real Wazuh rule) embeds a scenario hint,
        # encode it in the scenario_id as "live-{scenario_id}" so wazuh_tools can
        # fall back to the matching JSON scenario when OpenSearch is unavailable.
        demo_sid = alert.get("data", {}).get("_demo_scenario_id", "")
        if demo_sid:
            scenario_id = f"live-{demo_sid}"
        else:
            scenario_id = alert_id  # pure live — OpenSearch required

        return AlertInput(
            id=alert_id,
            type=alert_type,
            severity=severity,  # type: ignore[arg-type]
            source_ip=source_ip,
            target_user=target_user,
            target_host=target_host,
            timestamp=timestamp,
            scenario_id=scenario_id,
        )

    @staticmethod
    def to_queue_item(alert: AlertInput, raw: dict) -> dict:
        """
        Combine AlertInput with extra Wazuh metadata for the frontend queue.
        The frontend needs MITRE tags, rule ID, and rule level for display.
        """
        rule = raw.get("rule", {})
        mitre = rule.get("mitre", {})
        return {
            "alert": alert.model_dump(),
            "wazuh_meta": {
                "rule_id": rule.get("id", ""),
                "rule_level": rule.get("level", 0),
                "rule_description": rule.get("description", ""),
                "rule_groups": rule.get("groups", []),
                "mitre_ids": mitre.get("id", []),
                "mitre_tactics": mitre.get("tactic", []),
                "mitre_techniques": mitre.get("technique", []),
                "agent_name": raw.get("agent", {}).get("name", ""),
                "agent_id": raw.get("agent", {}).get("id", ""),
            },
        }
