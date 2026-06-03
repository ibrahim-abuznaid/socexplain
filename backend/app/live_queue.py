"""
In-memory live alert queue for the Wazuh integration.

Design:
- asyncio.Queue holds dicts with {alert, wazuh_meta} items
- Multiple SSE consumers are tracked as a broadcast list
- When a new alert arrives via webhook, it is broadcast to ALL connected
  SSE clients simultaneously (fan-out pattern)
- Max queue size is configurable via WAZUH_QUEUE_MAX env var to prevent
  memory growth if no consumer is connected
"""
from __future__ import annotations

import asyncio
import logging
import os
from typing import Any

log = logging.getLogger(__name__)

_MAX_QUEUE = int(os.getenv("WAZUH_QUEUE_MAX", "100"))

# Each connected SSE client gets its own asyncio.Queue so alerts are
# broadcast independently (one slow client doesn't block others).
_subscribers: list[asyncio.Queue] = []

# Also keep a bounded ring-buffer of recent alerts for new connections
# (so the frontend sees recent history on first load).
_recent_alerts: list[dict] = []
_RECENT_MAX = 20


def _add_recent(item: dict) -> None:
    _recent_alerts.append(item)
    if len(_recent_alerts) > _RECENT_MAX:
        _recent_alerts.pop(0)


def subscribe() -> asyncio.Queue:
    """
    Register a new SSE consumer. Returns a per-consumer queue.
    The caller is responsible for calling unsubscribe() on disconnect.
    """
    q: asyncio.Queue = asyncio.Queue(maxsize=_MAX_QUEUE)
    _subscribers.append(q)
    log.debug("Live queue: subscriber added (%d total)", len(_subscribers))
    return q


def unsubscribe(q: asyncio.Queue) -> None:
    """Remove a consumer queue (called when SSE connection closes)."""
    try:
        _subscribers.remove(q)
    except ValueError:
        pass
    log.debug("Live queue: subscriber removed (%d total)", len(_subscribers))


async def publish(item: dict) -> None:
    """
    Broadcast a new alert item to all connected SSE consumers.
    Items that cannot be placed (full queue) are dropped with a warning.
    """
    _add_recent(item)
    for q in list(_subscribers):
        try:
            q.put_nowait(item)
        except asyncio.QueueFull:
            log.warning("Live queue: subscriber queue full, dropping alert")


def get_recent() -> list[dict]:
    """Return a copy of the recent-alerts ring buffer."""
    return list(_recent_alerts)


def subscriber_count() -> int:
    return len(_subscribers)
