"""
FastAPI route definitions.
All endpoints are under /api prefix (set in main.py).

Persistence:
- Each POST /investigate creates a DB row with status='investigating'
- On completion: row updated to status='done' with all tier data
- On stop/error: row updated to status='stopped'|'error' with partial data
- GET /investigations: list of all past investigations (sidebar history)
- GET /investigations/{id}: full data for loading a cached result
- DELETE /investigations/{id}: remove a record

Wazuh live integration:
- POST /api/webhook/wazuh   — receives Wazuh Integrator payloads
- GET  /api/live/stream     — SSE stream broadcasting new live alerts
- GET  /api/live/status     — Wazuh connection status + queue stats
- GET  /api/live/recent     — Last N alerts received (for reconnect)
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
import traceback
from typing import AsyncGenerator

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from app.agent import run_investigation, extract_findings_summary
from app.agent_config import AgentConfig
from app.anthropic_agent import is_anthropic_model, run_anthropic_investigation
from app import spend_tracker
from app.data.loader import get_scenario_list, load_scenario
from app.db import (
    create_investigation,
    delete_investigation,
    get_investigation,
    list_investigations,
    update_investigation_complete,
    update_investigation_partial,
)
from app.schemas import (
    AlertInput,
    CustomInvestigateRequest,
    InvestigateRequest,
    ThoughtStep,
)
from app.osint import (
    detect_indicator_type,
    extract_indicators,
    osint_links_for,
)
from app.wazuh_mapper import WazuhAlertMapper
from app.wazuh_client import wazuh_available, get_wazuh_client
from app.web_search import configured_providers, search_web
import app.live_queue as live_queue

log = logging.getLogger(__name__)

router = APIRouter()


# ---------------------------------------------------------------------------
# GET /api/scenarios
# ---------------------------------------------------------------------------

@router.get("/scenarios")
async def list_scenarios():
    return {"scenarios": get_scenario_list()}


# ---------------------------------------------------------------------------
# POST /api/search/web — manual public web OSINT search
# ---------------------------------------------------------------------------

class WebSearchRequest(BaseModel):
    query: str
    limit: int = 5


@router.post("/search/web")
async def web_search(body: WebSearchRequest):
    if not body.query.strip():
        raise HTTPException(status_code=422, detail="Search query cannot be empty.")
    return await search_web(body.query, body.limit)


@router.get("/search/providers")
async def search_providers():
    """List the providers that will be tried for a query, in priority order."""
    return {
        "providers": configured_providers(),
        "note": (
            "Order is paid → free scraped → free API. The first provider that "
            "returns results wins. Set BRAVE_SEARCH_API_KEY / TAVILY_API_KEY / "
            "SERPER_API_KEY to enable paid providers."
        ),
    }


# ---------------------------------------------------------------------------
# OSINT helpers — type detection + direct curated links + indicator extraction
# ---------------------------------------------------------------------------

class OsintLookupRequest(BaseModel):
    indicator: str
    include_search: bool = False
    search_limit: int = 5


@router.get("/osint/links")
async def osint_links(indicator: str):
    """Return curated OSINT pivot links for a single indicator (no network call)."""
    if not indicator.strip():
        raise HTTPException(status_code=422, detail="Indicator cannot be empty.")
    bundle = osint_links_for(indicator)
    if not bundle["links"]:
        raise HTTPException(
            status_code=422,
            detail=(
                f"Could not classify '{indicator}' as an IP, domain, URL, hash, "
                "CVE, MITRE technique, or email."
            ),
        )
    return bundle


@router.post("/osint/lookup")
async def osint_lookup(body: OsintLookupRequest):
    """
    One-stop OSINT lookup:
      - detect indicator type
      - return curated direct links
      - optionally bundle a web search result set
    """
    if not body.indicator.strip():
        raise HTTPException(status_code=422, detail="Indicator cannot be empty.")

    bundle = osint_links_for(body.indicator)
    response: dict = {
        "indicator": bundle["indicator"],
        "type": bundle["type"],
        "links": bundle["links"],
    }
    if body.include_search:
        response["search"] = await search_web(body.indicator, body.search_limit)
    return response


class OsintExtractRequest(BaseModel):
    text: str


@router.post("/osint/extract")
async def osint_extract(body: OsintExtractRequest):
    """Pull all recognisable IPs / domains / hashes / CVEs from free-form text."""
    indicators = extract_indicators(body.text)
    return {
        "count": len(indicators),
        "indicators": indicators,
    }


@router.get("/osint/detect")
async def osint_detect(indicator: str):
    """Quick indicator-type classifier exposed for the frontend."""
    return {"indicator": indicator, "type": detect_indicator_type(indicator)}


# ---------------------------------------------------------------------------
# GET /api/skills — list loaded skill playbooks
# ---------------------------------------------------------------------------

@router.get("/skills")
async def list_skills():
    from app.skills.skill import SkillRegistry
    skills = SkillRegistry.skills()
    return {
        "skills": [
            {
                "name": s.name,
                "description": s.description,
                "version": s.version,
                "match_keywords": s.match.alert_types,
                "severity_min": s.match.severity_min,
                "source_file": s.source_file,
            }
            for s in skills
        ]
    }


# ---------------------------------------------------------------------------
# GET /api/skills/{source_file} — full skill data including raw YAML
# ---------------------------------------------------------------------------

@router.get("/skills/{source_file}")
async def get_skill(source_file: str):
    from app.skills.skill import SkillRegistry
    skill = SkillRegistry.get(source_file)
    if not skill:
        raise HTTPException(status_code=404, detail=f"Skill '{source_file}' not found.")
    raw = SkillRegistry.get_raw_yaml(source_file) or ""
    return {
        "name": skill.name,
        "description": skill.description,
        "version": skill.version,
        "source_file": skill.source_file,
        "match": {
            "alert_types": skill.match.alert_types,
            "severity_min": skill.match.severity_min,
        },
        "playbook": {
            "objective": skill.playbook.objective,
            "key_steps": skill.playbook.key_steps,
            "indicators_to_check": skill.playbook.indicators_to_check,
            "expected_mitre": skill.playbook.expected_mitre,
            "stop_conditions": skill.playbook.stop_conditions,
        },
        "raw_yaml": raw,
    }


# ---------------------------------------------------------------------------
# PUT /api/skills/{source_file} — update (overwrite) a skill's YAML
# ---------------------------------------------------------------------------

class SkillUpdateRequest(BaseModel):
    yaml_text: str


@router.put("/skills/{source_file}")
async def update_skill(source_file: str, body: SkillUpdateRequest):
    from app.skills.skill import SkillRegistry
    try:
        skill = SkillRegistry.save_yaml(source_file, body.yaml_text)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to save skill: {exc}")
    return {"saved": True, "name": skill.name, "source_file": skill.source_file}


# ---------------------------------------------------------------------------
# POST /api/skills — create a new skill
# ---------------------------------------------------------------------------

class SkillCreateRequest(BaseModel):
    source_file: str   # e.g. "my_skill.yaml"
    yaml_text: str


@router.post("/skills")
async def create_skill(body: SkillCreateRequest):
    from app.skills.skill import SkillRegistry
    fname = body.source_file if body.source_file.endswith(".yaml") else body.source_file + ".yaml"
    # Prevent overwriting existing
    existing = SkillRegistry.get(fname)
    if existing:
        raise HTTPException(status_code=409, detail=f"Skill '{fname}' already exists. Use PUT to update.")
    try:
        skill = SkillRegistry.save_yaml(fname, body.yaml_text)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to create skill: {exc}")
    return {"created": True, "name": skill.name, "source_file": skill.source_file}


# ---------------------------------------------------------------------------
# DELETE /api/skills/{source_file} — delete a skill
# ---------------------------------------------------------------------------

@router.delete("/skills/{source_file}")
async def delete_skill(source_file: str):
    from app.skills.skill import SkillRegistry
    deleted = SkillRegistry.delete_yaml(source_file)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Skill '{source_file}' not found.")
    return {"deleted": True, "source_file": source_file}


# ---------------------------------------------------------------------------
# GET /api/investigations — history list
# ---------------------------------------------------------------------------

@router.get("/investigations")
async def get_investigations():
    return {"investigations": list_investigations()}


# ---------------------------------------------------------------------------
# GET /api/investigations/{inv_id} — full cached investigation
# ---------------------------------------------------------------------------

@router.get("/investigations/{inv_id}")
async def get_investigation_detail(inv_id: str):
    inv = get_investigation(inv_id)
    if not inv:
        raise HTTPException(status_code=404, detail=f"Investigation '{inv_id}' not found.")
    return inv


# ---------------------------------------------------------------------------
# DELETE /api/investigations/{inv_id}
# ---------------------------------------------------------------------------

@router.delete("/investigations/{inv_id}")
async def remove_investigation(inv_id: str):
    deleted = delete_investigation(inv_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Investigation '{inv_id}' not found.")
    return {"deleted": True, "id": inv_id}


# ---------------------------------------------------------------------------
# SSE helpers
# ---------------------------------------------------------------------------

def _sse_event(event_type: str, data: dict | str) -> str:
    if isinstance(data, dict):
        payload = json.dumps(data, ensure_ascii=False)
    else:
        payload = json.dumps({"message": data}, ensure_ascii=False)
    return f"event: {event_type}\ndata: {payload}\n\n"


def _make_inv_id() -> str:
    return f"inv-{int(time.time() * 1000)}"


# Approximate per-million-token pricing for the most-used providers, in USD.
# Used for a coarse live cost estimate in the UI — not billing-accurate.
_MODEL_PRICING_USD_PER_MTOK: dict[str, tuple[float, float]] = {
    # (prompt $/Mtok, completion $/Mtok)
    "z-ai/glm-5":              (0.50,  1.50),
    "z-ai/glm-4-plus":         (0.50,  1.50),
    "anthropic/claude-sonnet-4-6": (3.00, 15.00),
    "anthropic/claude-opus-4-7":   (15.00, 75.00),
    "anthropic/claude-haiku-4-5":  (1.00,  5.00),
    "openai/gpt-4o-mini":      (0.15,  0.60),
    # Direct Anthropic API path — billed to the configured ANTHROPIC_API_KEY.
    "anthropic:claude-sonnet-4-6":    (3.0,  15.0),
    "anthropic:claude-opus-4-7":      (15.0, 75.0),
    "anthropic:claude-haiku-4-5":     (1.0,  5.0),
}


def _estimate_cost_usd(model: str, usage: dict) -> float:
    """Best-effort USD cost from token counts. Unknown models return 0."""
    pricing = _MODEL_PRICING_USD_PER_MTOK.get(model)
    if not pricing:
        # Try suffix match for OpenRouter slugs like "z-ai/glm-5:nitro"
        for prefix, p in _MODEL_PRICING_USD_PER_MTOK.items():
            if model.startswith(prefix):
                pricing = p
                break
    if not pricing:
        return 0.0
    prompt_cost = pricing[0] * usage.get("prompt_tokens", 0) / 1_000_000
    completion_cost = pricing[1] * usage.get("completion_tokens", 0) / 1_000_000
    return round(prompt_cost + completion_cost, 6)


async def _investigation_stream(
    alert: AlertInput,
    model: str,
    inv_id: str,
    config: AgentConfig | None = None,
) -> AsyncGenerator[str, None]:
    """
    Core SSE generator. Saves progress to SQLite throughout.
    - Emits 'started' event first (carries inv_id so frontend can track it)
    - Saves steps + tiers to DB on completion
    - Marks status='stopped' if stream is aborted
    """
    steps: list[ThoughtStep] = []
    tier1_data: dict | None = None
    tier2_data: dict | None = None
    mitre_data: dict | None = None
    usage_totals: dict = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    aborted = False

    # Resolve the skill that will be used (for the started event)
    effective_config = config or AgentConfig.default().with_model(model)
    skill_name: str | None = None
    if effective_config.skills_enabled:
        try:
            from app.skills.skill import SkillMatcher
            matched = SkillMatcher.match(alert)
            skill_name = matched.name if matched else None
        except Exception:
            pass

    # First event tells the frontend the investigation ID and matched skill
    yield _sse_event("started", {
        "investigation_id": inv_id,
        "skill_name": skill_name,
    })
    await asyncio.sleep(0)

    try:
        # ── Agent reasoning loop ────────────────────────────────────────────
        # Route `anthropic:*` models to the direct Anthropic API adapter
        # (uses ANTHROPIC_API_KEY + enforces the $5 spend cap);
        # everything else goes through the OpenRouter-driven AgentSession.
        if is_anthropic_model(model):
            agent_stream = run_anthropic_investigation(alert, model, inv_id=inv_id)
        else:
            agent_stream = run_investigation(alert, model, config=effective_config, inv_id=inv_id)
        async for step in agent_stream:
            steps.append(step)
            # Capture cumulative token usage from the final 'complete' step
            if step.type == "complete" and step.metadata:
                for k in ("prompt", "completion", "total"):
                    v = step.metadata.get(k)
                    if isinstance(v, int):
                        usage_totals[f"{k}_tokens"] = v
            yield _sse_event(
                "thought",
                {
                    "type": step.type,
                    "content": step.content,
                    "tool_name": step.tool_name,
                    "tool_args": step.tool_args,
                    "metadata": step.metadata,
                },
            )
            await asyncio.sleep(0)

        # ── Tier generation ─────────────────────────────────────────────────
        from app.explainer import generate_tier1, generate_tier2, generate_mitre

        findings_parts = []
        for step in steps:
            if step.type == "reasoning" and step.content:
                findings_parts.append(f"[ANALYST REASONING]\n{step.content}")
            elif step.type == "observation" and step.content:
                label = f"[TOOL: {step.tool_name}]" if step.tool_name else "[TOOL RESULT]"
                obs = step.content[:2000] + ("..." if len(step.content) > 2000 else "")
                findings_parts.append(f"{label}\n{obs}")
            elif step.type == "complete":
                summary = extract_findings_summary([step])
                if summary:
                    findings_parts.append(f"[INVESTIGATION SUMMARY]\n{summary}")
        findings = "\n\n".join(findings_parts)

        tier_errors = []

        try:
            t1 = await generate_tier1(alert, findings, model)
            tier1_data = t1.model_dump()
            yield _sse_event("tier1", tier1_data)
            await asyncio.sleep(0)
        except Exception as exc:
            tier_errors.append(f"Tier1: {exc}")

        try:
            t2 = await generate_tier2(alert, findings, model)
            tier2_data = t2.model_dump()
            yield _sse_event("tier2", tier2_data)
            await asyncio.sleep(0)
        except Exception as exc:
            tier_errors.append(f"Tier2: {exc}")

        try:
            mt = await generate_mitre(alert, findings, model)
            mitre_data = mt.model_dump()
            yield _sse_event("mitre", mitre_data)
            await asyncio.sleep(0)
        except Exception as exc:
            tier_errors.append(f"MITRE: {exc}")

        if tier_errors:
            yield _sse_event("error", {
                "message": f"Some tiers failed: {'; '.join(tier_errors)}",
                "partial": True,
            })

        # ── Emit usage + cost stats ─────────────────────────────────────────
        cost_usd = _estimate_cost_usd(model, usage_totals)
        stats = {**usage_totals, "estimated_cost_usd": cost_usd, "model": model}
        yield _sse_event("stats", stats)
        await asyncio.sleep(0)

        # ── Save to DB ──────────────────────────────────────────────────────
        steps_dicts = [s.model_dump() for s in steps]
        all_failed = tier1_data is None and tier2_data is None and mitre_data is None
        if all_failed:
            update_investigation_partial(
                inv_id, steps_dicts, tier1_data, tier2_data, mitre_data, "error", usage=stats,
            )
            yield _sse_event("done", {
                "message": "Investigation finished but all tier generation failed.",
                "investigation_id": inv_id,
                "status": "error",
            })
        else:
            update_investigation_complete(
                inv_id, steps_dicts, tier1_data, tier2_data, mitre_data, usage=stats,
            )
            yield _sse_event("done", {
                "message": "Investigation complete.",
                "investigation_id": inv_id,
                "status": "done",
            })

    except asyncio.CancelledError:
        aborted = True
        steps_dicts = [s.model_dump() for s in steps]
        update_investigation_partial(
            inv_id, steps_dicts, tier1_data, tier2_data, mitre_data, "stopped", usage=usage_totals,
        )
        yield _sse_event("stopped", {"investigation_id": inv_id})

    except GeneratorExit:
        aborted = True
        steps_dicts = [s.model_dump() for s in steps]
        update_investigation_partial(
            inv_id, steps_dicts, tier1_data, tier2_data, mitre_data, "stopped", usage=usage_totals,
        )

    except Exception as exc:
        tb = traceback.format_exc()
        steps_dicts = [s.model_dump() for s in steps]
        update_investigation_partial(
            inv_id, steps_dicts, tier1_data, tier2_data, mitre_data, "error", usage=usage_totals,
        )
        yield _sse_event("error", {"message": str(exc), "traceback": tb})


# ---------------------------------------------------------------------------
# POST /api/investigate — scenario-based investigation
# ---------------------------------------------------------------------------

def _spend_cap_gate(model: str) -> None:
    """Raise 429 if a paid-API investigation would exceed the spend cap."""
    if is_anthropic_model(model):
        allowed, reason = spend_tracker.can_spend()
        if not allowed:
            raise HTTPException(status_code=429, detail=reason)


@router.post("/investigate")
async def investigate_scenario(body: InvestigateRequest):
    scenario = load_scenario(body.scenario_id)
    if not scenario:
        raise HTTPException(status_code=404, detail=f"Scenario '{body.scenario_id}' not found.")

    _spend_cap_gate(body.model)

    alert = AlertInput(**scenario["alert"])
    inv_id = _make_inv_id()
    cfg = AgentConfig.default().with_model(body.model)
    create_investigation(inv_id, body.scenario_id, alert.model_dump(), body.model)

    return StreamingResponse(
        _investigation_stream(alert, body.model, inv_id, config=cfg),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


# ---------------------------------------------------------------------------
# POST /api/investigate/custom — paste-JSON investigation
# ---------------------------------------------------------------------------

@router.post("/investigate/custom")
async def investigate_custom(body: CustomInvestigateRequest):
    _spend_cap_gate(body.model)
    alert = body.alert

    if alert.scenario_id:
        # Live alerts have scenario_id starting with "live-" — skip JSON file validation
        if not alert.scenario_id.startswith("live-"):
            scenario = load_scenario(alert.scenario_id)
            if not scenario:
                raise HTTPException(
                    status_code=404,
                    detail=f"Scenario '{alert.scenario_id}' not found.",
                )

    inv_id = _make_inv_id()
    cfg = AgentConfig.default().with_model(body.model)
    create_investigation(inv_id, alert.scenario_id, alert.model_dump(), body.model)

    return StreamingResponse(
        _investigation_stream(alert, body.model, inv_id, config=cfg),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


# ---------------------------------------------------------------------------
# POST /api/webhook/wazuh — receive alerts from the Wazuh Integrator
# ---------------------------------------------------------------------------

@router.post("/webhook/wazuh", status_code=202)
async def wazuh_webhook(request: Request):
    """
    Endpoint called by the Wazuh Integrator (custom-socexplain script).
    Accepts the raw Wazuh alert JSON, maps it to AlertInput, and
    broadcasts it to all connected SSE consumers on /api/live/stream.

    Returns 202 Accepted immediately — investigation is triggered by
    the user clicking the alert in the UI, not automatically.
    """
    try:
        payload = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    if not payload:
        raise HTTPException(status_code=400, detail="Empty payload")

    try:
        alert = WazuhAlertMapper.map(payload)
        queue_item = WazuhAlertMapper.to_queue_item(alert, payload)
    except Exception as exc:
        log.warning("Failed to map Wazuh alert: %s", exc)
        raise HTTPException(status_code=422, detail=f"Could not parse Wazuh alert: {exc}")

    await live_queue.publish(queue_item)
    log.info(
        "Wazuh alert received: id=%s type=%s severity=%s host=%s",
        alert.id, alert.type, alert.severity, alert.target_host,
    )
    return {
        "accepted": True,
        "alert_id": alert.id,
        "subscribers": live_queue.subscriber_count(),
    }


# ---------------------------------------------------------------------------
# GET /api/live/stream — SSE broadcast of incoming live alerts
# ---------------------------------------------------------------------------

async def _live_alert_stream(request: Request) -> AsyncGenerator[str, None]:
    """
    Server-Sent Events generator for the live alert queue.
    Each connected frontend tab gets its own subscriber queue.
    Broadcasts a 'connected' event on open, then 'alert' events as they arrive.
    Sends a heartbeat ':ping' comment every 30 s to keep the connection alive.
    """
    q = live_queue.subscribe()
    try:
        # Send recent alerts so the frontend populates on first connect
        recent = live_queue.get_recent()
        if recent:
            for item in recent:
                yield f"event: alert\ndata: {json.dumps(item, ensure_ascii=False)}\n\n"

        yield f"event: connected\ndata: {json.dumps({'status': 'live', 'recent_count': len(recent)})}\n\n"

        while True:
            # Check if client disconnected
            if await request.is_disconnected():
                break

            try:
                item = await asyncio.wait_for(q.get(), timeout=30.0)
                yield f"event: alert\ndata: {json.dumps(item, ensure_ascii=False)}\n\n"
            except asyncio.TimeoutError:
                # Heartbeat to keep connection open
                yield ": ping\n\n"

    except asyncio.CancelledError:
        pass
    finally:
        live_queue.unsubscribe(q)


@router.get("/live/stream")
async def live_stream(request: Request):
    """SSE endpoint — the frontend Live tab connects here to receive Wazuh alerts."""
    return StreamingResponse(
        _live_alert_stream(request),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


# ---------------------------------------------------------------------------
# GET /api/live/status — Wazuh connection health + queue stats
# ---------------------------------------------------------------------------

@router.get("/live/status")
async def live_status():
    """
    Returns Wazuh integration status for the frontend status indicator.
    Used by the Live tab to show whether Wazuh is connected.
    """
    if not wazuh_available():
        return {
            "wazuh_configured": False,
            "status": "not_configured",
            "message": "Set WAZUH_* environment variables to enable live mode.",
            "subscribers": live_queue.subscriber_count(),
            "recent_count": len(live_queue.get_recent()),
        }

    client = get_wazuh_client()
    health = await client.health_check()
    return {
        "wazuh_configured": True,
        "status": health.get("status"),
        "wazuh_info": health.get("wazuh"),
        "subscribers": live_queue.subscriber_count(),
        "recent_count": len(live_queue.get_recent()),
    }


# ---------------------------------------------------------------------------
# GET /api/live/recent — last N received alerts (for reconnect)
# ---------------------------------------------------------------------------

@router.get("/live/recent")
async def live_recent():
    """Return the ring-buffer of recent live alerts."""
    return {"alerts": live_queue.get_recent()}


# ---------------------------------------------------------------------------
# POST /api/investigate/live — investigate a live Wazuh alert
# ---------------------------------------------------------------------------

class LiveInvestigateRequest(BaseModel):
    alert: AlertInput
    model: str = "z-ai/glm-5"


@router.post("/investigate/live")
async def investigate_live(body: LiveInvestigateRequest):
    _spend_cap_gate(body.model)
    """
    Start an investigation for a live Wazuh alert.
    The alert.scenario_id must start with 'live-' so wazuh_tools routes
    to OpenSearch instead of the JSON scenario files.

    Works in two modes:
    - Real Wazuh:  queries OpenSearch for actual log data
    - Demo mode:   falls back to the matching scenario JSON if the scenario
                   ID is embedded as 'live-{scenario_id}' (set by simulate.py)
    """
    alert = body.alert

    if not (alert.scenario_id and alert.scenario_id.startswith("live-")):
        raise HTTPException(
            status_code=400,
            detail="Live investigations require scenario_id starting with 'live-'.",
        )

    inv_id = _make_inv_id()
    cfg = AgentConfig.default().with_model(body.model)
    create_investigation(inv_id, alert.scenario_id, alert.model_dump(), body.model)

    return StreamingResponse(
        _investigation_stream(alert, body.model, inv_id, config=cfg),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


# ---------------------------------------------------------------------------
# Spend cap endpoints — visible to the UI so users can see budget & reset it
# ---------------------------------------------------------------------------

@router.get("/spend")
async def get_spend():
    """Return current spend / cap / remaining USD."""
    return spend_tracker.get_status()


@router.post("/spend/reset")
async def reset_spend():
    """Reset the spend counter to zero. Operator action."""
    return spend_tracker.reset()
