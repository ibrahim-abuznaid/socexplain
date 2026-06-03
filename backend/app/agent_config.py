"""
Centralized, serializable agent configuration.

All tunable parameters live here — no more hard-coded constants scattered
across agent.py and llm.py. This dataclass can be:
  - Constructed from defaults (production)
  - Overridden per-request via the InvestigateRequest payload
  - Serialized to JSON for storage alongside investigation results
"""
from __future__ import annotations

from dataclasses import dataclass, asdict, field
from typing import Any


@dataclass
class AgentConfig:
    # ── LLM settings ──────────────────────────────────────────────────────
    model: str = "z-ai/glm-5"
    temperature: float = 0.2
    max_tokens_per_turn: int = 2048

    # ── Loop control ──────────────────────────────────────────────────────
    max_iterations: int = 15

    # ── Context window management ─────────────────────────────────────────
    # Approximate character budget (chars ÷ 4 ≈ tokens).
    # compaction_threshold: when estimated chars exceed this, compact old obs.
    context_limit_chars: int = 240_000       # ~60K tokens
    compaction_threshold_chars: int = 160_000  # ~40K tokens — trigger compaction
    max_observation_chars: int = 3000        # per tool result stored in context

    # ── Retry / resilience ────────────────────────────────────────────────
    llm_max_retries: int = 3
    llm_retry_base_delay: float = 1.0       # seconds; doubles each attempt

    # ── Execution ─────────────────────────────────────────────────────────
    parallel_tool_calls: bool = True
    tool_timeout_seconds: float = 30.0

    # ── Skills / Playbooks ────────────────────────────────────────────────
    # When True, the best-matching skill playbook is injected into the system
    # prompt before every investigation.  Set to False to run the generic
    # agent for A/B comparison or debugging.
    skills_enabled: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "AgentConfig":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in d.items() if k in known})

    @classmethod
    def default(cls) -> "AgentConfig":
        return cls()

    def with_model(self, model: str) -> "AgentConfig":
        """Return a copy with a different model."""
        import copy
        cfg = copy.copy(self)
        cfg.model = model
        return cfg


# Transient errors that are safe to retry
RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 500, 502, 503, 504})
