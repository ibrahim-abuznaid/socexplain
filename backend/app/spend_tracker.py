"""
Hard USD spend cap for any LLM provider the app calls.

Why: the user controls a paid API key. A runaway bug, a stuck retry loop, or
a malicious request shouldn't be able to burn through the whole budget.

Design:
  - One JSON file (backend/data/spend.json) tracks cumulative spend
  - Cap is configurable via ANTHROPIC_SPEND_CAP_USD (default $5)
  - Before each investigation, check cumulative + worst-case-this-run < cap
  - After each investigation, record actual spend
  - File is atomic-replaced on write; lock guards concurrent writers

The cap covers ALL providers — not just Anthropic — so if you accidentally
fire 1000 OpenRouter requests it still trips.
"""
from __future__ import annotations

import json
import logging
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

SPEND_FILE = Path(__file__).parent.parent / "data" / "spend.json"
DEFAULT_CAP_USD = 5.0

# Worst-case headroom we assume for a single in-flight investigation before
# we know its actual cost. Tuned to be generous so we don't ever overshoot
# even if a single run burns 30k tokens of Opus.
WORST_CASE_RESERVATION_USD = 0.50

_lock = threading.Lock()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_cap() -> float:
    """Read the cap from env (allows runtime override)."""
    try:
        return float(os.getenv("ANTHROPIC_SPEND_CAP_USD", str(DEFAULT_CAP_USD)))
    except (TypeError, ValueError):
        return DEFAULT_CAP_USD


def _load_raw() -> dict[str, Any]:
    if not SPEND_FILE.exists():
        return {
            "total_usd": 0.0,
            "cap_usd": get_cap(),
            "created_at": _now_iso(),
            "last_updated": _now_iso(),
            "entries": [],
        }
    try:
        return json.loads(SPEND_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        log.warning("Spend file unreadable, starting fresh: %s", exc)
        return {
            "total_usd": 0.0,
            "cap_usd": get_cap(),
            "created_at": _now_iso(),
            "last_updated": _now_iso(),
            "entries": [],
        }


def _save_raw(data: dict[str, Any]) -> None:
    SPEND_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = SPEND_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    tmp.replace(SPEND_FILE)


def get_status() -> dict[str, Any]:
    """Return current spend state for /api/spend endpoint."""
    with _lock:
        data = _load_raw()
        cap = get_cap()
        total = float(data.get("total_usd", 0.0))
        return {
            "total_usd": round(total, 6),
            "cap_usd": cap,
            "remaining_usd": round(max(0.0, cap - total), 6),
            "exhausted": total >= cap,
            "last_updated": data.get("last_updated"),
            "entries_count": len(data.get("entries", [])),
        }


def can_spend(estimated_usd: float = WORST_CASE_RESERVATION_USD) -> tuple[bool, str]:
    """
    Pre-flight check before starting an investigation.

    Returns (allowed, reason). When `allowed` is False, `reason` is a
    human-readable explanation suitable for surfacing to the UI.
    """
    with _lock:
        data = _load_raw()
        cap = get_cap()
        total = float(data.get("total_usd", 0.0))
        if total >= cap:
            return False, (
                f"Spend cap reached: ${total:.4f} of ${cap:.2f} used. "
                f"Reset with POST /api/spend/reset or raise ANTHROPIC_SPEND_CAP_USD."
            )
        if total + estimated_usd > cap:
            return False, (
                f"Spend cap would be exceeded: ${total:.4f} used + "
                f"~${estimated_usd:.4f} reserved would pass ${cap:.2f}."
            )
        return True, ""


def record_spend(
    investigation_id: str,
    model: str,
    cost_usd: float,
    tokens: dict[str, int] | None = None,
) -> dict[str, Any]:
    """
    Persist a completed spend amount. Returns the updated status.
    Negative or zero costs are recorded as 0.0 (the entry still lands so the
    audit log is complete).
    """
    cost = max(0.0, float(cost_usd))
    with _lock:
        data = _load_raw()
        data["total_usd"] = round(float(data.get("total_usd", 0.0)) + cost, 6)
        data["last_updated"] = _now_iso()
        data["cap_usd"] = get_cap()
        entries = data.setdefault("entries", [])
        entries.append({
            "investigation_id": investigation_id,
            "model": model,
            "cost_usd": round(cost, 6),
            "tokens": tokens or {},
            "at": data["last_updated"],
        })
        # Keep the audit log bounded so the file doesn't grow forever
        if len(entries) > 500:
            data["entries"] = entries[-500:]
        _save_raw(data)
        return {
            "total_usd": data["total_usd"],
            "cap_usd": data["cap_usd"],
            "remaining_usd": round(max(0.0, data["cap_usd"] - data["total_usd"]), 6),
        }


def reset() -> dict[str, Any]:
    """Zero out the counter. Operator action via POST /api/spend/reset."""
    with _lock:
        data = {
            "total_usd": 0.0,
            "cap_usd": get_cap(),
            "created_at": _now_iso(),
            "last_updated": _now_iso(),
            "entries": [],
        }
        _save_raw(data)
        return get_status()
