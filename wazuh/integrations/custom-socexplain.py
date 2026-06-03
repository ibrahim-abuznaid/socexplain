#!/usr/bin/env python3
"""
Wazuh custom integrator script for SocExplain.

Wazuh's integratord calls this script when an alert matches the
<integration> block in ossec.conf. The script receives:
  sys.argv[1] — path to a temp file containing the alert JSON
  sys.argv[2] — API key (hook_url is used instead, but arg is still passed)
  sys.argv[3] — alert level as string

The script POSTs the raw Wazuh alert JSON to SocExplain's webhook endpoint.

Installation:
  Copy to /var/ossec/integrations/ inside the Wazuh Manager container.
  The file must be named exactly "custom-socexplain" (no extension).
  Set execute permissions: chmod 750 /var/ossec/integrations/custom-socexplain
  Owner must be ossec:ossec.

Reference:
  https://documentation.wazuh.com/current/user-manual/manager/manual-integration.html
"""
import json
import logging
import os
import sys
import urllib.request
import urllib.error

# ── Logging ──────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [socexplain-integrator] %(levelname)s %(message)s",
    handlers=[logging.StreamHandler(sys.stderr)],
)
log = logging.getLogger("socexplain")

# ── Configuration ─────────────────────────────────────────────────────────────
# The hook_url from ossec.conf is passed to this script; we read it from argv
# or fall back to the env variable for flexibility.

SOCEXPLAIN_WEBHOOK = os.getenv(
    "SOCEXPLAIN_WEBHOOK_URL",
    "http://host.docker.internal:8000/api/webhook/wazuh",
)

# Minimum Wazuh rule level to forward (prevent flooding with low-severity noise)
MIN_LEVEL = int(os.getenv("SOCEXPLAIN_MIN_LEVEL", "6"))

# Request timeout in seconds
TIMEOUT = int(os.getenv("SOCEXPLAIN_TIMEOUT", "10"))


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    if len(sys.argv) < 2:
        log.error("Usage: custom-socexplain <alert_file> [api_key] [alert_level]")
        sys.exit(1)

    alert_file = sys.argv[1]
    # sys.argv[2] = API key (unused — we use hook_url directly)
    # sys.argv[3] = alert level from ossec.conf filter

    # ── Read alert JSON ────────────────────────────────────────────────────
    try:
        with open(alert_file, "r", encoding="utf-8") as f:
            alert_str = f.read().strip()
        alert = json.loads(alert_str)
    except (OSError, json.JSONDecodeError) as exc:
        log.error("Failed to read alert file %s: %s", alert_file, exc)
        sys.exit(1)

    # ── Apply level filter ─────────────────────────────────────────────────
    level = int(alert.get("rule", {}).get("level", 0))
    if level < MIN_LEVEL:
        log.debug("Alert level %d below minimum %d, skipping", level, MIN_LEVEL)
        sys.exit(0)

    rule_id = alert.get("rule", {}).get("id", "unknown")
    rule_desc = alert.get("rule", {}).get("description", "")
    log.info("Forwarding alert: rule=%s level=%d desc=%s", rule_id, level, rule_desc[:60])

    # ── POST to SocExplain ─────────────────────────────────────────────────
    payload = json.dumps(alert, ensure_ascii=False).encode("utf-8")

    req = urllib.request.Request(
        SOCEXPLAIN_WEBHOOK,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "WazuhIntegrator/4.7.5",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            status = resp.status
            body = resp.read().decode("utf-8", errors="replace")
            log.info("SocExplain responded: HTTP %d %s", status, body[:100])
    except urllib.error.HTTPError as exc:
        log.error(
            "HTTP error posting to SocExplain: %d %s",
            exc.code,
            exc.read().decode("utf-8", errors="replace")[:200],
        )
        sys.exit(1)
    except urllib.error.URLError as exc:
        log.error("Network error posting to SocExplain: %s", exc.reason)
        sys.exit(1)
    except Exception as exc:
        log.error("Unexpected error: %s", exc)
        sys.exit(1)


if __name__ == "__main__":
    main()
