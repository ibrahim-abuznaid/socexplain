"""
ReAct Agent — AgentSession class wrapping the investigation loop.

Improvements over the previous flat while-loop:
  - AgentConfig injects all tunable parameters
  - Progress events emitted each iteration
  - Deduped reasoning: assistant content emitted once per LLM turn (not per tool_call)
  - Parallel tool execution via ToolExecutor
  - LLM retry via chat_completion_with_tools (now has built-in retry)
  - Context compaction: when the message history grows too large, old tool
    observations are summarised so the context window stays healthy
"""
from __future__ import annotations

import json
import logging
from collections.abc import AsyncGenerator
from typing import TYPE_CHECKING, Any

from app.agent_config import AgentConfig
from app.llm import chat_completion, chat_completion_with_tools
from app.schemas import AlertInput, ThoughtStep
from app.tools import TOOL_SCHEMAS, ToolExecutor

if TYPE_CHECKING:
    from app.skills.skill import Skill

log = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are a senior SOC analyst with 15 years of experience investigating security incidents.

You have been given a security alert and access to investigation tools. Your job is to:
1. Systematically investigate the alert by calling the appropriate tools.
2. Correlate findings across authentication, network, and endpoint telemetry.
3. Check threat intelligence for any external indicators you discover.
4. Understand the full attack chain from initial access to current state.
5. When you have gathered sufficient evidence, write a concise investigation summary.

Investigation principles:
- Always check threat intel for any external IP addresses you find.
- Use `online_search` to add public OSINT context whenever you encounter:
  external IPs/domains, file hashes, CVE IDs, malware family names, named
  threat actors, suspicious binaries, or unusual command-line patterns.
  Pick a focused query (e.g. `"185.220.101.7" abuseipdb` or
  `"CVE-2024-3094" exploitation`) — vague queries waste turns.
- Treat online search snippets as supporting context, not proof. Local telemetry
  is the source of truth for what happened in this environment.
- When you cite an external source in your final summary, include the URL in
  parentheses so analysts can pivot to it.
- Always retrieve user context for the primary target user.
- Look for the full kill chain: initial access → execution → persistence →
  lateral movement → exfiltration.
- Do not guess — only assert what the evidence supports.
- When you have enough evidence to write a complete picture, stop and provide
  your final summary.

Your final message (when investigation is complete) must begin with
"INVESTIGATION COMPLETE:" followed by a detailed summary of all findings,
including the full attack chain, key evidence points, affected systems, and
your assessment of the threat severity and actor intent. If you used
`online_search`, append a "External references:" section listing each cited URL
with a one-line description.
"""


def _estimate_chars(messages: list[dict]) -> int:
    """Rough character count of the message list (4 chars ≈ 1 token)."""
    return sum(len(json.dumps(m, default=str)) for m in messages)


class AgentSession:
    """
    Encapsulates one investigation run against a single alert.

    Usage:
        session = AgentSession(alert, config, skill=matched_skill)
        async for step in session.run():
            yield step   # ThoughtStep
    """

    def __init__(
        self,
        alert: AlertInput,
        config: AgentConfig,
        inv_id: str = "",
        skill: "Skill | None" = None,
    ):
        self.alert = alert
        self.config = config
        self.inv_id = inv_id
        self.skill = skill
        self.messages: list[dict] = []
        self.iteration = 0
        self.tool_calls_made = 0
        self.token_usage = {"prompt": 0, "completion": 0, "total": 0}
        self.executor = ToolExecutor(
            max_observation_chars=config.max_observation_chars,
            parallel=config.parallel_tool_calls,
            timeout=config.tool_timeout_seconds,
        )

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    async def run(self) -> AsyncGenerator[ThoughtStep, None]:
        self.messages = self._build_initial_messages()

        while self.iteration < self.config.max_iterations:
            self.iteration += 1

            # ── Progress event ──────────────────────────────────────
            est_chars = _estimate_chars(self.messages)
            yield ThoughtStep(
                type="progress",
                content=f"Iteration {self.iteration}/{self.config.max_iterations}",
                metadata={
                    "iteration": self.iteration,
                    "max_iterations": self.config.max_iterations,
                    "tool_calls_so_far": self.tool_calls_made,
                    "est_chars": est_chars,
                    "prompt_tokens": self.token_usage["prompt"],
                    "completion_tokens": self.token_usage["completion"],
                },
            )

            # ── Context compaction ──────────────────────────────────
            if est_chars > self.config.compaction_threshold_chars:
                async for step in self._compact_context():
                    yield step

            # ── LLM call ───────────────────────────────────────────
            try:
                assistant_msg, usage = await chat_completion_with_tools(
                    messages=self.messages,
                    model=self.config.model,
                    tools=TOOL_SCHEMAS,
                    temperature=self.config.temperature,
                    max_tokens=self.config.max_tokens_per_turn,
                    max_retries=self.config.llm_max_retries,
                    retry_base_delay=self.config.llm_retry_base_delay,
                )
            except Exception as exc:
                log.exception("LLM call failed on iteration %d", self.iteration)
                yield ThoughtStep(
                    type="reasoning",
                    content=f"[LLM error on iteration {self.iteration}: {exc}]",
                    metadata={"error": str(exc)},
                )
                break

            self.messages.append(assistant_msg)
            self._accumulate_usage(usage)

            tool_calls = assistant_msg.get("tool_calls")

            # ── Emit reasoning once per turn ─────────────────────────
            reasoning = (assistant_msg.get("content") or "").strip()
            if reasoning:
                yield ThoughtStep(
                    type="reasoning",
                    content=reasoning,
                    metadata={"iteration": self.iteration},
                )

            # ── Case A: tool calls ────────────────────────────────────
            if tool_calls:
                # Emit all tool_call events first
                for tc in tool_calls:
                    fn_name = tc["function"]["name"]
                    try:
                        fn_args = json.loads(tc["function"]["arguments"])
                    except json.JSONDecodeError:
                        fn_args = {}
                    yield ThoughtStep(
                        type="tool_call",
                        content=f"Calling `{fn_name}`",
                        tool_name=fn_name,
                        tool_args=fn_args,
                        metadata={"iteration": self.iteration, "call_id": tc.get("id")},
                    )

                # Execute in parallel (or serial, depending on config)
                results = await self.executor.execute_batch(tool_calls)
                self.tool_calls_made += len(results)

                for res in results:
                    yield ThoughtStep(
                        type="observation",
                        content=res["observation_str"],
                        tool_name=res["name"],
                        tool_args=res["args"],
                        metadata={
                            "elapsed_ms": res["elapsed_ms"],
                            "truncated": res["truncated"],
                            "error": res["error"],
                            "call_id": res["id"],
                        },
                    )
                    # Append tool result to conversation
                    self.messages.append({
                        "role": "tool",
                        "tool_call_id": res["id"],
                        "content": res["observation_str"],
                    })

            # ── Case B: final text answer ─────────────────────────────
            else:
                content = assistant_msg.get("content", "")
                if "INVESTIGATION COMPLETE:" in content or self.iteration >= self.config.max_iterations:
                    yield ThoughtStep(
                        type="complete",
                        content=content,
                        metadata={
                            "total_iterations": self.iteration,
                            "total_tool_calls": self.tool_calls_made,
                            "skill_name": self.skill.name if self.skill else None,
                            **self.token_usage,
                        },
                    )
                    return

        # Exhausted max iterations
        yield ThoughtStep(
            type="complete",
            content="INVESTIGATION COMPLETE: Maximum investigation steps reached. Summary based on gathered evidence.",
            metadata={
                "total_iterations": self.iteration,
                "total_tool_calls": self.tool_calls_made,
                "skill_name": self.skill.name if self.skill else None,
                **self.token_usage,
            },
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _build_initial_messages(self) -> list[dict]:
        a = self.alert

        # Build system prompt — append skill playbook block if a skill matched
        system_content = SYSTEM_PROMPT
        if self.skill and self.config.skills_enabled:
            system_content = SYSTEM_PROMPT + "\n\n" + self.skill.to_prompt_block()
            log.info("AgentSession: injecting skill '%s' into system prompt", self.skill.name)

        alert_context = (
            f"New security alert received:\n\n"
            f"Alert Type: {a.type}\n"
            f"Severity: {a.severity.upper()}\n"
            f"Timestamp: {a.timestamp}\n"
            f"Source IP: {a.source_ip}\n"
            f"Target User: {a.target_user}\n"
            f"Target Host: {a.target_host}\n"
            f"Scenario Dataset: {a.scenario_id}\n\n"
            f"Begin your investigation. Use the available tools to understand what happened.\n"
            f"Follow the investigation playbook steps above if one is provided."
        )
        return [
            {"role": "system", "content": system_content},
            {"role": "user", "content": alert_context},
        ]

    def _accumulate_usage(self, usage: dict[str, int]) -> None:
        self.token_usage["prompt"] += usage.get("prompt_tokens", 0)
        self.token_usage["completion"] += usage.get("completion_tokens", 0)
        self.token_usage["total"] += usage.get("total_tokens", 0)

    async def _compact_context(self) -> AsyncGenerator[ThoughtStep, None]:
        """
        Summarize old tool observations to reclaim context space.
        We replace verbose tool messages with a compact bullet summary,
        keeping the system prompt and the last 4 messages intact.
        """
        log.info("Context compaction triggered at iteration %d (~%d chars)", self.iteration, _estimate_chars(self.messages))

        # Separate messages into head (system) + keep-tail + middle (to compact)
        system_msgs = [m for m in self.messages if m["role"] == "system"]
        non_system = [m for m in self.messages if m["role"] != "system"]

        # Keep the last 4 messages verbatim to preserve recent context
        keep_tail = non_system[-4:] if len(non_system) > 4 else non_system
        to_compact = non_system[:-4] if len(non_system) > 4 else []

        if not to_compact:
            return

        # Build a compact summary of observations in to_compact
        obs_texts = [
            f"[{m.get('tool_call_id', 'msg')}] {m['content'][:400]}"
            for m in to_compact
            if m["role"] == "tool"
        ]
        if not obs_texts:
            return

        combined_obs = "\n".join(obs_texts)
        compaction_prompt = [
            {
                "role": "user",
                "content": (
                    "Summarise these tool results from an ongoing security investigation into 5 concise bullet points "
                    "(max 50 words each). Focus on facts: IPs, usernames, hashes, counts, severity indicators.\n\n"
                    + combined_obs
                ),
            }
        ]
        try:
            result = await chat_completion(
                messages=compaction_prompt,
                model=self.config.model,
                temperature=0.0,
                max_tokens=512,
                max_retries=1,
            )
            summary_text = result["choices"][0]["message"]["content"]
        except Exception as exc:
            log.warning("Compaction LLM call failed: %s", exc)
            summary_text = "[Compaction failed — some earlier context omitted]"

        # Replace compacted region with a single assistant summary message
        compacted_msg = {
            "role": "assistant",
            "content": f"[Earlier observations summarized to save context]\n{summary_text}",
        }
        self.messages = system_msgs + [compacted_msg] + keep_tail

        yield ThoughtStep(
            type="progress",
            content="Context compacted to stay within token limits",
            metadata={
                "event": "compaction",
                "messages_before": len(system_msgs) + len(non_system),
                "messages_after": len(self.messages),
            },
        )


# ---------------------------------------------------------------------------
# Backwards-compatible async generator wrapper
# ---------------------------------------------------------------------------

async def run_investigation(
    alert: AlertInput,
    model: str,
    config: AgentConfig | None = None,
    inv_id: str = "",
) -> AsyncGenerator[ThoughtStep, None]:
    """
    Thin wrapper kept for backwards compatibility with routes.py.
    Handles skill matching automatically when skills_enabled=True.
    """
    if config is None:
        config = AgentConfig.default().with_model(model)

    # Auto-match a skill playbook if the feature is enabled
    skill = None
    if config.skills_enabled:
        try:
            from app.skills.skill import SkillMatcher
            skill = SkillMatcher.match(alert)
        except Exception as exc:
            log.warning("Skill matching failed (non-fatal): %s", exc)

    session = AgentSession(alert=alert, config=config, inv_id=inv_id, skill=skill)
    async for step in session.run():
        yield step


def extract_findings_summary(steps: list[ThoughtStep]) -> str:
    """
    Extract the final INVESTIGATION COMPLETE message from the step list,
    falling back to combining all reasoning steps.
    """
    for step in reversed(steps):
        if step.type == "complete" and "INVESTIGATION COMPLETE:" in step.content:
            return step.content.split("INVESTIGATION COMPLETE:", 1)[1].strip()

    reasoning = [s.content for s in steps if s.type == "reasoning"]
    return "\n\n".join(reasoning[-3:]) if reasoning else "No findings available."
