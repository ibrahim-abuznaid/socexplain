"""
Explainability engine — takes the agent's investigation findings and generates
three structured output tiers via focused LLM calls.
"""
from __future__ import annotations

import logging

from app.llm import chat_completion, extract_json_from_response
from app.schemas import (
    AlertInput,
    MitreEntry,
    MitreMap,
    Tier1Verdict,
    Tier2Narrative,
    Tier2Step,
    ThoughtStep,
)

log = logging.getLogger(__name__)

MAX_TIER_ATTEMPTS = 3  # initial attempt + 2 retries

# ---------------------------------------------------------------------------
# Tier 1 — Verdict (for managers)
# ---------------------------------------------------------------------------

TIER1_PROMPT = """You are a security analyst writing an executive summary of a security incident investigation.

Based on the investigation findings below, write a Tier 1 verdict for a non-technical manager audience.

Return ONLY valid JSON in this exact structure:
{{
  "severity": "Critical" | "High" | "Medium" | "Low",
  "summary": "3-sentence plain English summary of what happened. No jargon. Decisive and clear.",
  "recommended_action": "Single concrete action the manager should authorize right now."
}}

Investigation findings:
{findings}

Alert context:
{alert_context}
"""


async def generate_tier1(alert: AlertInput, findings: str, model: str) -> Tier1Verdict:
    alert_context = f"Type: {alert.type} | Severity: {alert.severity} | Target: {alert.target_user} on {alert.target_host} | Source IP: {alert.source_ip}"
    prompt = TIER1_PROMPT.format(findings=findings, alert_context=alert_context)

    for attempt in range(MAX_TIER_ATTEMPTS):
        try:
            result = await chat_completion(
                messages=[{"role": "user", "content": prompt}],
                model=model,
                temperature=0.1,
                max_tokens=1024,
            )
            raw = result["choices"][0]["message"]["content"]
            data = await extract_json_from_response(raw)
            return Tier1Verdict(**data)
        except Exception as exc:
            log.warning("Tier1 attempt %d failed: %s", attempt + 1, exc)
            if attempt == MAX_TIER_ATTEMPTS - 1:
                raise


# ---------------------------------------------------------------------------
# Tier 2 — Investigation Narrative (for junior analysts)
# ---------------------------------------------------------------------------

TIER2_PROMPT = """You are a senior SOC analyst writing a training-quality investigation narrative for a junior analyst.

Based on the investigation findings below, reconstruct the attack step by step. Each step must teach — not just describe.

Return ONLY valid JSON in this exact structure:
{{
  "steps": [
    {{
      "step_number": 1,
      "timestamp": "ISO8601 timestamp from the evidence",
      "what_happened": "Factual description of the event.",
      "evidence": "Specific log entry, IP, username, process, or tool output that proves this step. If supporting OSINT was found via online_search, include the source URL in parentheses.",
      "why_it_matters": "Why this step is significant. What does the attacker gain? What is the defensive implication? Explain as if teaching a junior analyst."
    }}
  ]
}}

Write 4–8 steps covering the full attack chain from initial access through the most advanced stage observed.
Be specific — use exact IPs, usernames, process names, timestamps, and command lines from the evidence.
When the findings contain TOOL: online_search results, treat the URL/title/snippet as external context and cite the URL inline (do not invent URLs that do not appear in the findings).

Investigation findings:
{findings}

Alert context:
{alert_context}
"""


async def generate_tier2(alert: AlertInput, findings: str, model: str) -> Tier2Narrative:
    alert_context = f"Type: {alert.type} | Target: {alert.target_user} on {alert.target_host} | Source IP: {alert.source_ip} | Timestamp: {alert.timestamp}"
    prompt = TIER2_PROMPT.format(findings=findings, alert_context=alert_context)

    for attempt in range(MAX_TIER_ATTEMPTS):
        try:
            result = await chat_completion(
                messages=[{"role": "user", "content": prompt}],
                model=model,
                temperature=0.3,
                max_tokens=4096,
            )
            raw = result["choices"][0]["message"]["content"]
            data = await extract_json_from_response(raw)
            steps = [Tier2Step(**s) for s in data["steps"]]
            return Tier2Narrative(steps=steps)
        except Exception as exc:
            log.warning("Tier2 attempt %d failed: %s", attempt + 1, exc)
            if attempt == MAX_TIER_ATTEMPTS - 1:
                raise


# ---------------------------------------------------------------------------
# MITRE ATT&CK Map (for security engineers)
# ---------------------------------------------------------------------------

MITRE_PROMPT = """You are a threat intelligence analyst mapping security findings to the MITRE ATT&CK framework.

Based on the investigation findings below, identify every MITRE ATT&CK technique observed.

Return ONLY valid JSON in this exact structure:
{{
  "techniques": [
    {{
      "technique_id": "T1110.003",
      "technique_name": "Brute Force: Password Spraying",
      "rationale": "Exact explanation of why this finding maps to this technique — cite specific evidence.",
      "confidence": 0.95
    }}
  ],
  "overall_confidence": 0.92,
  "attack_summary": "2-3 sentence summary of the attack from a MITRE ATT&CK perspective — which tactics were used and in what order."
}}

Rules:
- Use sub-technique IDs where applicable (e.g. T1059.001 not just T1059).
- Confidence scores: 0.9+ = direct evidence, 0.7-0.9 = strong circumstantial, below 0.7 = inferred.
- Only include techniques with actual evidence from the investigation.
- Overall confidence is the weighted average across all technique confidences.
- If TOOL: online_search snippets corroborate a technique attribution (e.g. naming a known threat actor, malware family, or campaign), mention the source title/URL in the rationale — but do not assign confidence higher than 0.85 based on web context alone.

Investigation findings:
{findings}

Alert context:
{alert_context}
"""


async def generate_mitre(alert: AlertInput, findings: str, model: str) -> MitreMap:
    alert_context = f"Type: {alert.type} | Target: {alert.target_user} on {alert.target_host} | Source IP: {alert.source_ip}"
    prompt = MITRE_PROMPT.format(findings=findings, alert_context=alert_context)

    for attempt in range(MAX_TIER_ATTEMPTS):
        try:
            result = await chat_completion(
                messages=[{"role": "user", "content": prompt}],
                model=model,
                temperature=0.1,
                max_tokens=3000,
            )
            raw = result["choices"][0]["message"]["content"]
            data = await extract_json_from_response(raw)
            techniques = [MitreEntry(**t) for t in data["techniques"]]
            return MitreMap(
                techniques=techniques,
                overall_confidence=data["overall_confidence"],
                attack_summary=data["attack_summary"],
            )
        except Exception as exc:
            log.warning("MITRE attempt %d failed: %s", attempt + 1, exc)
            if attempt == MAX_TIER_ATTEMPTS - 1:
                raise


# ---------------------------------------------------------------------------
# Orchestrator — generate all three tiers
# ---------------------------------------------------------------------------

async def generate_all_tiers(
    alert: AlertInput,
    steps: list[ThoughtStep],
    model: str,
) -> tuple[Tier1Verdict, Tier2Narrative, MitreMap]:
    """
    Build the full findings context from agent steps, then generate all 3 tiers.
    Returns (tier1, tier2, mitre).
    """
    from app.agent import extract_findings_summary

    # Build a rich findings document from all agent steps
    findings_parts = []
    for step in steps:
        if step.type == "reasoning" and step.content:
            findings_parts.append(f"[ANALYST REASONING]\n{step.content}")
        elif step.type == "observation" and step.content:
            tool_label = f"[TOOL: {step.tool_name}]" if step.tool_name else "[TOOL RESULT]"
            # Truncate very long observations to keep prompt manageable
            obs = step.content[:2000] + ("..." if len(step.content) > 2000 else "")
            findings_parts.append(f"{tool_label}\n{obs}")
        elif step.type == "complete":
            summary = extract_findings_summary([step])
            if summary:
                findings_parts.append(f"[INVESTIGATION SUMMARY]\n{summary}")

    findings = "\n\n".join(findings_parts)

    # Generate tiers in sequence (each depends on the same findings)
    tier1 = await generate_tier1(alert, findings, model)
    tier2 = await generate_tier2(alert, findings, model)
    mitre = await generate_mitre(alert, findings, model)

    return tier1, tier2, mitre
