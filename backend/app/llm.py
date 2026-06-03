"""
Async OpenRouter API client.

Features:
- Non-streaming and streaming-capable chat completions
- Retry with exponential backoff for transient errors
- Token usage surfaced from every response
- Model resolved lazily from env var so hot-reload works
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
from typing import Any

import httpx

from app.agent_config import RETRYABLE_STATUS_CODES

log = logging.getLogger(__name__)

OPENROUTER_API_BASE = "https://openrouter.ai/api/v1"


def _default_model() -> str:
    return os.getenv("SOCEXPLAIN_MODEL", "z-ai/glm-5")


# ---------------------------------------------------------------------------
# HTTP client — single shared async client, re-created if closed
# ---------------------------------------------------------------------------

_HTTP_CLIENT: httpx.AsyncClient | None = None


def get_http_client() -> httpx.AsyncClient:
    global _HTTP_CLIENT
    if _HTTP_CLIENT is None or _HTTP_CLIENT.is_closed:
        _HTTP_CLIENT = httpx.AsyncClient(timeout=120.0)
    return _HTTP_CLIENT


async def close_http_client() -> None:
    global _HTTP_CLIENT
    if _HTTP_CLIENT and not _HTTP_CLIENT.is_closed:
        await _HTTP_CLIENT.aclose()


def _auth_headers() -> dict[str, str]:
    api_key = os.getenv("OPENROUTER_API_KEY", "")
    if not api_key:
        raise RuntimeError("OPENROUTER_API_KEY environment variable is not set.")
    return {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": os.getenv("OPENROUTER_REFERER", "https://socexplain.app"),
        "X-Title": "SOC-Explain",
    }


# ---------------------------------------------------------------------------
# Core completion — with retry
# ---------------------------------------------------------------------------

async def chat_completion(
    messages: list[dict],
    model: str | None = None,
    tools: list[dict] | None = None,
    tool_choice: str | dict = "auto",
    temperature: float = 0.2,
    max_tokens: int = 4096,
    max_retries: int = 3,
    retry_base_delay: float = 1.0,
) -> dict[str, Any]:
    """
    Chat completion with automatic retry on transient errors.
    Returns the full OpenRouter response dict (includes usage stats).

    Models prefixed `anthropic:` are routed to the direct Anthropic API
    via anthropic_agent.chat_completion_anthropic so the same code path
    works for both providers (used by explainer.py for tier generation).
    """
    resolved_model = model or _default_model()

    if isinstance(resolved_model, str) and resolved_model.startswith("anthropic:"):
        # Lazy import to avoid a hard dep when only OpenRouter is in use
        from app.anthropic_agent import chat_completion_anthropic
        # tool calls aren't used for tier generation — ignore if passed
        return await chat_completion_anthropic(
            messages=messages,
            model=resolved_model,
            temperature=temperature,
            max_tokens=max_tokens,
        )

    client = get_http_client()

    payload: dict[str, Any] = {
        "model": resolved_model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    if tools:
        payload["tools"] = tools
        payload["tool_choice"] = tool_choice

    last_exc: Exception | None = None
    for attempt in range(max_retries + 1):
        if attempt > 0:
            delay = retry_base_delay * (2 ** (attempt - 1))
            log.warning("LLM retry %d/%d after %.1fs (last error: %s)", attempt, max_retries, delay, last_exc)
            await asyncio.sleep(delay)

        try:
            response = await client.post(
                f"{OPENROUTER_API_BASE}/chat/completions",
                headers=_auth_headers(),
                json=payload,
            )

            if response.status_code == 200:
                return response.json()

            body = response.text
            if response.status_code in RETRYABLE_STATUS_CODES and attempt < max_retries:
                last_exc = RuntimeError(f"HTTP {response.status_code}: {body[:200]}")
                continue

            # Non-retryable or exhausted retries
            raise RuntimeError(f"OpenRouter returned {response.status_code}: {body}")

        except httpx.TimeoutException as exc:
            last_exc = exc
            if attempt >= max_retries:
                raise RuntimeError(f"OpenRouter timed out after {max_retries + 1} attempts") from exc

        except RuntimeError:
            raise

        except Exception as exc:
            last_exc = exc
            if attempt >= max_retries:
                raise

    raise RuntimeError(f"LLM call failed after {max_retries + 1} attempts: {last_exc}")


async def chat_completion_with_tools(
    messages: list[dict],
    model: str | None = None,
    tools: list[dict] | None = None,
    temperature: float = 0.2,
    max_tokens: int = 2048,
    max_retries: int = 3,
    retry_base_delay: float = 1.0,
) -> tuple[dict[str, Any], dict[str, int]]:
    """
    Single-turn completion that may return tool_calls.
    Returns (assistant_message_dict, usage_dict).
    usage_dict has keys: prompt_tokens, completion_tokens, total_tokens.
    """
    result = await chat_completion(
        messages=messages,
        model=model,
        tools=tools,
        tool_choice="auto",
        temperature=temperature,
        max_tokens=max_tokens,
        max_retries=max_retries,
        retry_base_delay=retry_base_delay,
    )
    choices = result.get("choices", [])
    if not choices:
        raise RuntimeError(f"Empty choices from LLM: {result}")

    usage = result.get("usage") or {}
    usage_stats = {
        "prompt_tokens": usage.get("prompt_tokens", 0),
        "completion_tokens": usage.get("completion_tokens", 0),
        "total_tokens": usage.get("total_tokens", 0),
    }

    return choices[0]["message"], usage_stats


# ---------------------------------------------------------------------------
# JSON extraction — robust against LLM formatting quirks
# ---------------------------------------------------------------------------

async def extract_json_from_response(response_text: str) -> Any:
    """
    Robustly extract JSON from LLM response text.
    Handles: markdown fences, leading/trailing prose, truncated strings,
    trailing commas, and unescaped control characters.
    """
    import re

    text = response_text.strip()

    # Strip markdown code fences
    fence_match = re.search(r"```(?:json)?\s*\n([\s\S]*?)```", text)
    if fence_match:
        text = fence_match.group(1).strip()
    elif text.startswith("```"):
        lines = text.split("\n")
        text = "\n".join(lines[1:]).rstrip("`").strip()

    # Find the first { or [
    first_brace = text.find("{")
    first_bracket = text.find("[")
    starts = [i for i in [first_brace, first_bracket] if i >= 0]
    if starts:
        text = text[min(starts):]

    # Trim after last matching } or ]
    for end_char, open_char in [("}", "{"), ("]", "[")]:
        if text.startswith(open_char):
            last = text.rfind(end_char)
            if last >= 0:
                text = text[: last + 1]
            break

    # Fix common LLM JSON issues: trailing commas
    text = re.sub(r",\s*([}\]])", r"\1", text)
    text = text.replace("\n", "\\n").replace("\r", "")

    # Attempt 1: direct parse
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    # Attempt 2: restore newlines
    text2 = text.replace("\\n", "\n")
    try:
        return json.loads(text2)
    except json.JSONDecodeError:
        pass

    # Attempt 3: repair truncated JSON
    repaired = _repair_truncated_json(text2)
    return json.loads(repaired)


def _repair_truncated_json(text: str) -> str:
    """Best-effort repair of JSON truncated by token limit."""
    in_string = False
    escaped = False
    for ch in text:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == '"':
            in_string = not in_string

    if in_string:
        text += '"'

    opens = []
    in_str = False
    esc = False
    for ch in text:
        if esc:
            esc = False
            continue
        if ch == "\\":
            esc = True
            continue
        if ch == '"':
            in_str = not in_str
            continue
        if in_str:
            continue
        if ch in "{[":
            opens.append(ch)
        elif ch == "}" and opens and opens[-1] == "{":
            opens.pop()
        elif ch == "]" and opens and opens[-1] == "[":
            opens.pop()

    text = text.rstrip().rstrip(",")
    for bracket in reversed(opens):
        text += "}" if bracket == "{" else "]"

    return text
