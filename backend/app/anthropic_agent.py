"""
Anthropic API adapter — runs an investigation directly against the Anthropic
Messages API (the official, ToS-clean path) instead of routing through
OpenRouter.

Triggered when the user picks a model id starting with `anthropic:`, e.g.
`anthropic:claude-sonnet-4-6`. Authentication uses ANTHROPIC_API_KEY from
environment — never accept the key in source or in a request body.

The agent runs the same ReAct loop as the OpenRouter path, but speaks the
native Anthropic tool-use protocol (different from OpenAI function calling):
  - Tools are declared with `input_schema` (not `parameters`)
  - Assistant returns content blocks (text, tool_use)
  - Tool results go back as `user` messages with `tool_result` blocks
  - `stop_reason == "end_turn"` means we're done

Spend cap (spend_tracker) is checked before every Anthropic call. The cap is
a hard ceiling — if it trips mid-investigation, the loop exits cleanly and
emits a final complete step explaining what happened.
"""
from __future__ import annotations

import json
import logging
import os
from collections.abc import AsyncGenerator
from typing import Any

from app import spend_tracker
from app.schemas import AlertInput, ThoughtStep
from app.tools import TOOL_FUNCTIONS

log = logging.getLogger(__name__)

ANTHROPIC_PREFIX = "anthropic:"

# Per-million-token pricing for cost estimation and cap enforcement.
# Numbers as of 2026-05; will drift over time.
_PRICING_PER_MTOK: dict[str, tuple[float, float]] = {
    "claude-sonnet-4-6": (3.0, 15.0),
    "claude-opus-4-7":   (15.0, 75.0),
    "claude-haiku-4-5":  (1.0, 5.0),
}

SYSTEM_PROMPT = """You are a senior SOC analyst with 15 years of experience investigating security incidents.

You have been given a security alert and access to investigation tools. Your job is to:
1. Systematically investigate the alert by calling the appropriate tools.
2. Correlate findings across authentication, network, and endpoint telemetry.
3. Check threat intelligence for any external indicators you discover.
4. Understand the full attack chain from initial access to current state.
5. When you have gathered sufficient evidence, write a concise investigation summary.

Investigation principles:
- Always check threat intel for any external IP addresses you find.
- Use online_search to add public OSINT context whenever you encounter
  external IPs/domains, file hashes, CVE IDs, malware family names, named
  threat actors, suspicious binaries, or unusual command-line patterns.
  Pick a focused query — vague queries waste turns.
- Treat online search snippets as supporting context, not proof. Local telemetry
  is the source of truth for what happened in this environment.
- When you cite an external source in your final summary, include the URL in
  parentheses so analysts can pivot to it.
- Always retrieve user context for the primary target user.
- Look for the full kill chain: initial access → execution → persistence →
  lateral movement → exfiltration.
- Do not guess — only assert what the evidence supports.

When you have enough evidence to write a complete picture, stop and write your
final summary. Your final message MUST begin with "INVESTIGATION COMPLETE:"
followed by a detailed summary covering the full attack chain, key evidence,
affected systems, threat severity, and actor intent. If you used online_search,
append a "External references:" section listing each cited URL with a
one-line description.
"""


# ---------------------------------------------------------------------------
# Routing helpers
# ---------------------------------------------------------------------------

def is_anthropic_model(model: str) -> bool:
    return isinstance(model, str) and model.startswith(ANTHROPIC_PREFIX)


def resolve_anthropic_model(model: str) -> str:
    """Strip the `anthropic:` prefix; default to Sonnet 4.6."""
    if not is_anthropic_model(model):
        return "claude-sonnet-4-6"
    suffix = model[len(ANTHROPIC_PREFIX):].strip()
    return suffix or "claude-sonnet-4-6"


def estimate_cost(model_short: str, usage: dict[str, int]) -> float:
    pricing = _PRICING_PER_MTOK.get(model_short)
    if not pricing:
        return 0.0
    in_cost = pricing[0] * usage.get("input_tokens", 0) / 1_000_000
    out_cost = pricing[1] * usage.get("output_tokens", 0) / 1_000_000
    return round(in_cost + out_cost, 6)


# ---------------------------------------------------------------------------
# Non-tool-using completion — used by the Tier 1/2/MITRE explainers when the
# user has picked an `anthropic:*` model. Returns the same dict shape as
# llm.chat_completion so explainer.py can stay provider-agnostic.
# ---------------------------------------------------------------------------

async def chat_completion_anthropic(
    messages: list[dict],
    model: str,
    temperature: float = 0.2,
    max_tokens: int = 4096,
) -> dict[str, Any]:
    """
    Single non-streaming Anthropic Messages call. Mirrors the OpenRouter
    response shape (`result["choices"][0]["message"]["content"]`) so the
    explainer.py code path doesn't need to know which provider it hit.
    """
    api_key = os.getenv("ANTHROPIC_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("ANTHROPIC_API_KEY is not set.")

    allowed, reason = spend_tracker.can_spend()
    if not allowed:
        raise RuntimeError(reason)

    from anthropic import AsyncAnthropic

    short_model = resolve_anthropic_model(model)
    client = AsyncAnthropic(api_key=api_key)

    # Anthropic separates `system` from `messages`; pull any system role out.
    system_text = ""
    plain_messages: list[dict[str, Any]] = []
    for m in messages:
        if m.get("role") == "system":
            system_text += m.get("content", "")
        else:
            plain_messages.append({"role": m["role"], "content": m["content"]})

    kwargs: dict[str, Any] = {
        "model": short_model,
        "messages": plain_messages,
        "max_tokens": max_tokens,
        "temperature": temperature,
    }
    if system_text:
        kwargs["system"] = system_text

    response = await client.messages.create(**kwargs)

    # Record spend
    usage = getattr(response, "usage", None)
    if usage is not None:
        in_t = getattr(usage, "input_tokens", 0) or 0
        out_t = getattr(usage, "output_tokens", 0) or 0
        cost = estimate_cost(short_model, {"input_tokens": in_t, "output_tokens": out_t})
        if cost > 0:
            spend_tracker.record_spend(
                investigation_id="tier-gen",
                model=short_model,
                cost_usd=cost,
                tokens={"input_tokens": in_t, "output_tokens": out_t},
            )

    # Concatenate text blocks
    text_parts = []
    for block in getattr(response, "content", []) or []:
        if getattr(block, "type", "") == "text":
            text_parts.append(getattr(block, "text", "") or "")
    full_text = "".join(text_parts)

    return {
        "choices": [{"message": {"role": "assistant", "content": full_text}}],
        "usage": {
            "prompt_tokens": getattr(usage, "input_tokens", 0) if usage else 0,
            "completion_tokens": getattr(usage, "output_tokens", 0) if usage else 0,
            "total_tokens": (getattr(usage, "input_tokens", 0) if usage else 0)
                           + (getattr(usage, "output_tokens", 0) if usage else 0),
        },
    }


# ---------------------------------------------------------------------------
# Tool schema — native Anthropic format (NOT OpenAI function-calling)
# ---------------------------------------------------------------------------

ANTHROPIC_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "query_auth_logs",
        "description": "Query authentication logs for login events. Use to detect brute force, password spray, account takeover, and suspicious logon patterns.",
        "input_schema": {
            "type": "object",
            "properties": {
                "scenario_id": {"type": "string", "description": "The scenario dataset ID to query."},
                "username": {"type": "string", "description": "Filter by username (partial match)."},
                "source_ip": {"type": "string", "description": "Filter by source IP address (exact)."},
                "time_start": {"type": "string", "description": "ISO8601 start datetime."},
                "time_end": {"type": "string", "description": "ISO8601 end datetime."},
                "event_type": {"type": "string", "enum": ["success", "failure", "all"]},
            },
            "required": ["scenario_id"],
        },
    },
    {
        "name": "query_network_logs",
        "description": "Query network connection logs. Detect lateral movement, C2 beaconing, data exfiltration, and suspicious external connections.",
        "input_schema": {
            "type": "object",
            "properties": {
                "scenario_id": {"type": "string"},
                "source_ip": {"type": "string"},
                "dest_ip": {"type": "string"},
                "dest_port": {"type": "integer"},
                "time_start": {"type": "string"},
                "time_end": {"type": "string"},
            },
            "required": ["scenario_id"],
        },
    },
    {
        "name": "query_endpoint_logs",
        "description": "Query endpoint events (process creation, file writes, registry changes). Use to detect malware, privilege escalation, persistence.",
        "input_schema": {
            "type": "object",
            "properties": {
                "scenario_id": {"type": "string"},
                "hostname": {"type": "string"},
                "username": {"type": "string"},
                "process_name": {"type": "string"},
                "event_type": {"type": "string", "enum": ["process_creation", "file_write", "registry_change"]},
                "time_start": {"type": "string"},
                "time_end": {"type": "string"},
            },
            "required": ["scenario_id"],
        },
    },
    {
        "name": "check_threat_intel",
        "description": "Look up an IP, domain, or SHA256 hash in the threat intelligence database.",
        "input_schema": {
            "type": "object",
            "properties": {
                "indicator": {"type": "string"},
            },
            "required": ["indicator"],
        },
    },
    {
        "name": "get_user_context",
        "description": "Retrieve a user's profile, role, working hours, and privilege level for anomaly assessment.",
        "input_schema": {
            "type": "object",
            "properties": {
                "scenario_id": {"type": "string"},
                "username": {"type": "string"},
            },
            "required": ["scenario_id", "username"],
        },
    },
    {
        "name": "online_search",
        "description": "Search the public web for OSINT context about IPs, domains, hashes, CVEs, or malware families. Cite source URLs in your final summary.",
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 8},
            },
            "required": ["query"],
        },
    },
]


# ---------------------------------------------------------------------------
# Run loop
# ---------------------------------------------------------------------------

async def run_anthropic_investigation(
    alert: AlertInput,
    model: str,
    inv_id: str = "",
    max_iterations: int = 15,
) -> AsyncGenerator[ThoughtStep, None]:
    """
    Run the investigation against the Anthropic Messages API. Yields
    ThoughtStep events shaped exactly like the OpenRouter path so the SSE
    handler in routes.py and the frontend don't need any branching.
    """
    api_key = os.getenv("ANTHROPIC_API_KEY", "").strip()
    if not api_key:
        yield ThoughtStep(
            type="complete",
            content=(
                "INVESTIGATION COMPLETE: ANTHROPIC_API_KEY is not set. Add it to "
                "backend/.env (or your shell environment) and restart uvicorn. "
                "Or pick a different model (e.g. z-ai/glm-5) from the selector."
            ),
            metadata={"error": "missing_api_key", "provider": "anthropic"},
        )
        return

    # Lazy import so the package only needs to be present when this path runs
    try:
        from anthropic import AsyncAnthropic
    except ImportError as exc:
        yield ThoughtStep(
            type="complete",
            content=(
                f"INVESTIGATION COMPLETE: anthropic SDK not installed: {exc}. "
                "Run `pip install -r requirements.txt` to install it."
            ),
            metadata={"error": "missing_dep", "provider": "anthropic"},
        )
        return

    short_model = resolve_anthropic_model(model)
    client = AsyncAnthropic(api_key=api_key)

    # --- Initial spend-cap check ---------------------------------------------
    allowed, reason = spend_tracker.can_spend()
    if not allowed:
        yield ThoughtStep(
            type="complete",
            content=f"INVESTIGATION COMPLETE: {reason}",
            metadata={"error": "spend_cap", "provider": "anthropic"},
        )
        return

    # --- Build initial messages ----------------------------------------------
    user_prompt = (
        f"New security alert received:\n\n"
        f"Alert Type: {alert.type}\n"
        f"Severity: {alert.severity.upper()}\n"
        f"Timestamp: {alert.timestamp}\n"
        f"Source IP: {alert.source_ip}\n"
        f"Target User: {alert.target_user}\n"
        f"Target Host: {alert.target_host}\n"
        f"Scenario Dataset: {alert.scenario_id}\n\n"
        f"Begin your investigation. Use the available tools to understand what happened."
    )
    messages: list[dict[str, Any]] = [{"role": "user", "content": user_prompt}]

    iteration = 0
    total_tool_calls = 0
    usage_totals = {"input_tokens": 0, "output_tokens": 0}
    final_text = ""

    while iteration < max_iterations:
        iteration += 1

        # Re-check spend cap before each API call (handles cap-changed-at-runtime)
        allowed, reason = spend_tracker.can_spend()
        if not allowed:
            yield ThoughtStep(
                type="complete",
                content=f"INVESTIGATION COMPLETE: Stopped mid-run — {reason}",
                metadata={
                    "error": "spend_cap_mid_run",
                    "total_iterations": iteration - 1,
                    "total_tool_calls": total_tool_calls,
                    "provider": "anthropic",
                },
            )
            return

        yield ThoughtStep(
            type="progress",
            content=f"Iteration {iteration}/{max_iterations}",
            metadata={
                "iteration": iteration,
                "max_iterations": max_iterations,
                "tool_calls_so_far": total_tool_calls,
                "prompt_tokens": usage_totals["input_tokens"],
                "completion_tokens": usage_totals["output_tokens"],
                "provider": "anthropic",
            },
        )

        # --- Call Anthropic --------------------------------------------------
        try:
            response = await client.messages.create(
                model=short_model,
                system=SYSTEM_PROMPT,
                messages=messages,
                tools=ANTHROPIC_TOOL_SCHEMAS,
                max_tokens=4096,
            )
        except Exception as exc:
            log.exception("Anthropic API call failed")
            yield ThoughtStep(
                type="complete",
                content=f"INVESTIGATION COMPLETE: Anthropic API error: {exc}",
                metadata={
                    "error": str(exc),
                    "total_iterations": iteration,
                    "total_tool_calls": total_tool_calls,
                    "provider": "anthropic",
                },
            )
            return

        # --- Record usage + spend -------------------------------------------
        usage = getattr(response, "usage", None)
        if usage is not None:
            in_t = getattr(usage, "input_tokens", 0) or 0
            out_t = getattr(usage, "output_tokens", 0) or 0
            usage_totals["input_tokens"] += in_t
            usage_totals["output_tokens"] += out_t
            this_call_cost = estimate_cost(short_model, {"input_tokens": in_t, "output_tokens": out_t})
            if this_call_cost > 0:
                spend_tracker.record_spend(
                    investigation_id=inv_id,
                    model=short_model,
                    cost_usd=this_call_cost,
                    tokens={"input_tokens": in_t, "output_tokens": out_t},
                )

        # --- Process response content ---------------------------------------
        content_blocks = getattr(response, "content", []) or []
        # Re-encode assistant message for the next turn
        assistant_blocks: list[dict[str, Any]] = []
        tool_uses: list[tuple[str, str, dict]] = []

        for block in content_blocks:
            btype = getattr(block, "type", "")
            if btype == "text":
                text = getattr(block, "text", "") or ""
                if text.strip():
                    yield ThoughtStep(
                        type="reasoning",
                        content=text,
                        metadata={"iteration": iteration},
                    )
                    final_text = text  # latest text is the candidate final answer
                assistant_blocks.append({"type": "text", "text": text})
            elif btype == "tool_use":
                tu_id = getattr(block, "id", "")
                tu_name = getattr(block, "name", "")
                tu_input = getattr(block, "input", {}) or {}
                tool_uses.append((tu_id, tu_name, tu_input))
                assistant_blocks.append({
                    "type": "tool_use",
                    "id": tu_id,
                    "name": tu_name,
                    "input": tu_input,
                })
                yield ThoughtStep(
                    type="tool_call",
                    content=f"Calling `{tu_name}`",
                    tool_name=tu_name,
                    tool_args=tu_input if isinstance(tu_input, dict) else {},
                    metadata={"iteration": iteration, "call_id": tu_id},
                )

        # Persist assistant turn so we can send tool_results back
        if assistant_blocks:
            messages.append({"role": "assistant", "content": assistant_blocks})

        # --- Execute tools and append results -------------------------------
        stop_reason = getattr(response, "stop_reason", "")

        if tool_uses:
            tool_result_blocks: list[dict[str, Any]] = []
            for tu_id, tu_name, tu_input in tool_uses:
                fn = TOOL_FUNCTIONS.get(tu_name)
                if fn is None:
                    obs = {"error": f"Unknown tool: {tu_name!r}"}
                    is_error = True
                else:
                    try:
                        import asyncio
                        obs = await asyncio.to_thread(fn, **tu_input)
                        is_error = False
                    except TypeError as exc:
                        obs = {"error": f"Invalid arguments: {exc}"}
                        is_error = True
                    except Exception as exc:
                        log.exception("Tool %r raised", tu_name)
                        obs = {"error": f"{type(exc).__name__}: {exc}"}
                        is_error = True

                obs_str = json.dumps(obs, default=str)
                # Truncate to keep context lean — matches ToolExecutor's 3000-char cap
                if len(obs_str) > 3000:
                    if isinstance(obs, dict) and "summary" in obs:
                        obs_str = json.dumps({"summary": obs["summary"], "_truncated": True}, default=str)
                    else:
                        obs_str = obs_str[:3000] + "... [truncated]"

                yield ThoughtStep(
                    type="observation",
                    content=obs_str,
                    tool_name=tu_name,
                    tool_args=tu_input,
                    metadata={"call_id": tu_id, "is_error": is_error},
                )
                tool_result_blocks.append({
                    "type": "tool_result",
                    "tool_use_id": tu_id,
                    "content": obs_str,
                    "is_error": is_error,
                })
                total_tool_calls += 1

            messages.append({"role": "user", "content": tool_result_blocks})
            # Loop again to get the next assistant turn
            continue

        # --- No tool calls — check for final answer -------------------------
        if stop_reason in ("end_turn", "stop_sequence") or "INVESTIGATION COMPLETE" in final_text:
            content = final_text
            if "INVESTIGATION COMPLETE" not in content:
                content = "INVESTIGATION COMPLETE: " + content
            yield ThoughtStep(
                type="complete",
                content=content,
                metadata={
                    "total_iterations": iteration,
                    "total_tool_calls": total_tool_calls,
                    "provider": "anthropic",
                    "model": short_model,
                    "prompt": usage_totals["input_tokens"],
                    "completion": usage_totals["output_tokens"],
                    "total": usage_totals["input_tokens"] + usage_totals["output_tokens"],
                },
            )
            return

        # Unexpected stop reason without tool calls and without final marker —
        # break to avoid an infinite loop
        log.warning("Anthropic stopped with reason=%r and no tool calls; ending", stop_reason)
        break

    # Exhausted max iterations or weird stop state
    yield ThoughtStep(
        type="complete",
        content="INVESTIGATION COMPLETE: Maximum investigation steps reached. Summary based on gathered evidence.",
        metadata={
            "total_iterations": iteration,
            "total_tool_calls": total_tool_calls,
            "provider": "anthropic",
            "model": short_model,
            "prompt": usage_totals["input_tokens"],
            "completion": usage_totals["output_tokens"],
            "total": usage_totals["input_tokens"] + usage_totals["output_tokens"],
        },
    )
