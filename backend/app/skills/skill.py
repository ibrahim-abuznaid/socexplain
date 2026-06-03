"""
Skills / Playbook system for the SOC-Explain agent.

A "skill" is a YAML file that encodes expert SOC analyst knowledge for a
specific alert type.  When an alert arrives, SkillMatcher finds the best
matching skill and injects its playbook into the agent's system prompt so
the LLM starts with targeted, expert guidance instead of exploring blindly.

Design goals:
  - Zero new runtime dependencies (uses Python stdlib `tomllib`-style approach
    but with `yaml` which is already available via PyYAML / falls back to a
    tiny built-in parser for simple structures if PyYAML is absent)
  - Skills are purely advisory -- the LLM can deviate if evidence warrants
  - Skills are loaded once at startup and cached
  - New skills can be added by dropping a .yaml file in the playbooks/ dir
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.schemas import AlertInput

log = logging.getLogger(__name__)

PLAYBOOKS_DIR = Path(__file__).parent / "playbooks"

# Severity ordering for minimum-severity matching
_SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class SkillPlaybook:
    objective: str = ""
    key_steps: list[str] = field(default_factory=list)
    indicators_to_check: list[str] = field(default_factory=list)
    expected_mitre: list[str] = field(default_factory=list)
    stop_conditions: list[str] = field(default_factory=list)


@dataclass
class SkillMatch:
    alert_types: list[str] = field(default_factory=list)  # substring keywords
    severity_min: str = "low"                              # minimum alert severity


@dataclass
class Skill:
    name: str
    description: str
    version: int
    match: SkillMatch
    playbook: SkillPlaybook
    source_file: str = ""

    def score(self, alert: "AlertInput") -> int:
        """
        Return a match score >= 0.  Higher = better match.
        Returns 0 if the skill does not match at all.

        Scoring:
          +1 per keyword that appears in alert.type (case-insensitive)
          -100 if alert severity is below severity_min (hard disqualifier)
        """
        alert_type_lower = (alert.type or "").lower()
        alert_severity = (alert.severity or "low").lower()

        # Hard minimum-severity gate
        min_rank = _SEVERITY_ORDER.get(self.match.severity_min, 0)
        alert_rank = _SEVERITY_ORDER.get(alert_severity, 0)
        if alert_rank < min_rank:
            return 0

        # Keyword match score
        hits = sum(
            1 for kw in self.match.alert_types
            if kw.lower() in alert_type_lower
        )
        return hits

    def to_prompt_block(self) -> str:
        """Render the playbook as a concise text block for the system prompt."""
        pb = self.playbook
        lines: list[str] = [
            f"--- INVESTIGATION PLAYBOOK: {self.name} ---",
            f"Objective: {pb.objective}",
        ]

        if pb.key_steps:
            lines.append("\nRecommended investigation steps (follow this order):")
            for i, step in enumerate(pb.key_steps, 1):
                lines.append(f"  {i}. {step}")

        if pb.indicators_to_check:
            lines.append("\nKey indicators to look for:")
            for ind in pb.indicators_to_check:
                lines.append(f"  - {ind}")

        if pb.expected_mitre:
            lines.append("\nExpected MITRE ATT&CK techniques:")
            for t in pb.expected_mitre:
                lines.append(f"  - {t}")

        if pb.stop_conditions:
            lines.append("\nStop investigating and write your summary when:")
            for sc in pb.stop_conditions:
                lines.append(f"  - {sc}")

        lines.append("--- END PLAYBOOK ---")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# YAML loader (uses PyYAML if available, lightweight fallback otherwise)
# ---------------------------------------------------------------------------

def _load_yaml(path: Path) -> dict:
    try:
        import yaml  # type: ignore
        with path.open("r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except ImportError:
        # Minimal fallback: enough to parse the simple skill YAML structure
        log.warning("PyYAML not available; using minimal YAML parser for skills")
        return _minimal_yaml_parse(path.read_text(encoding="utf-8"))


def _minimal_yaml_parse(text: str) -> dict:
    """
    Extremely minimal YAML parser for flat key: value and list items.
    Handles the exact structure used by skill playbooks.
    Only used when PyYAML is not installed.
    """
    result: dict = {}
    current_key: list[str] = []
    current_list: list[str] | None = None
    current_obj: dict = result

    def _set_nested(obj: dict, keys: list[str], val: object) -> None:
        for k in keys[:-1]:
            obj = obj.setdefault(k, {})
        obj[keys[-1]] = val

    for line in text.splitlines():
        stripped = line.rstrip()
        if not stripped or stripped.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        content = stripped.lstrip()

        if content.startswith("- "):
            item = content[2:].strip().strip('"')
            if current_list is not None:
                current_list.append(item)
            continue

        if ":" in content:
            key, _, val = content.partition(":")
            key = key.strip()
            val = val.strip().strip('"')

            depth = indent // 2
            current_key = current_key[:depth] + [key]

            if val:
                _set_nested(result, current_key, val)
                current_list = None
            else:
                # Nested dict or list follows
                node: dict = result
                for k in current_key[:-1]:
                    node = node.setdefault(k, {})
                lst: list[str] = []
                node[key] = lst
                current_list = lst

    return result


# ---------------------------------------------------------------------------
# Registry & Matcher
# ---------------------------------------------------------------------------

class SkillRegistry:
    """Singleton-style registry loaded once at startup."""

    _skills: list[Skill] = []
    _loaded: bool = False

    @classmethod
    def load(cls, directory: Path = PLAYBOOKS_DIR) -> None:
        """Load all .yaml skill files from directory."""
        cls._skills = []
        if not directory.exists():
            log.warning("Skills playbooks directory not found: %s", directory)
            cls._loaded = True
            return

        for yaml_path in sorted(directory.glob("*.yaml")):
            try:
                data = _load_yaml(yaml_path)
                skill = _parse_skill(data, source_file=yaml_path.name)
                cls._skills.append(skill)
                log.info("Loaded skill: %s (from %s)", skill.name, yaml_path.name)
            except Exception as exc:
                log.error("Failed to load skill %s: %s", yaml_path.name, exc)

        cls._loaded = True
        log.info("SkillRegistry: %d skills loaded", len(cls._skills))

    @classmethod
    def skills(cls) -> list[Skill]:
        if not cls._loaded:
            cls.load()
        return cls._skills

    @classmethod
    def all_names(cls) -> list[str]:
        return [s.name for s in cls.skills()]

    @classmethod
    def get(cls, source_file: str) -> "Skill | None":
        """Return a skill by its source filename (without .yaml extension is also accepted)."""
        fname = source_file if source_file.endswith(".yaml") else source_file + ".yaml"
        for s in cls.skills():
            if s.source_file == fname:
                return s
        return None

    @classmethod
    def get_raw_yaml(cls, source_file: str) -> str | None:
        """Return the raw YAML text of a skill file, or None if not found."""
        fname = source_file if source_file.endswith(".yaml") else source_file + ".yaml"
        path = PLAYBOOKS_DIR / fname
        if not path.exists():
            return None
        return path.read_text(encoding="utf-8")

    @classmethod
    def save_yaml(cls, source_file: str, yaml_text: str) -> "Skill":
        """
        Write (create or overwrite) a skill YAML file and reload the registry.
        Returns the parsed Skill object.
        """
        fname = source_file if source_file.endswith(".yaml") else source_file + ".yaml"
        path = PLAYBOOKS_DIR / fname
        PLAYBOOKS_DIR.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml_text, encoding="utf-8")
        cls.load()  # Reload to pick up changes
        skill = cls.get(fname)
        if skill is None:
            raise ValueError(f"Skill file saved but could not be parsed: {fname}")
        return skill

    @classmethod
    def delete_yaml(cls, source_file: str) -> bool:
        """Delete a skill YAML file and reload. Returns True if deleted."""
        fname = source_file if source_file.endswith(".yaml") else source_file + ".yaml"
        path = PLAYBOOKS_DIR / fname
        if not path.exists():
            return False
        path.unlink()
        cls.load()
        return True


class SkillMatcher:
    """Match an incoming alert to the best skill in the registry."""

    @staticmethod
    def match(alert: "AlertInput") -> Skill | None:
        """
        Score all registered skills against the alert.
        Returns the highest-scoring skill, or None if nothing matches.
        """
        best: Skill | None = None
        best_score = 0

        for skill in SkillRegistry.skills():
            score = skill.score(alert)
            if score > best_score:
                best_score = score
                best = skill

        if best:
            log.info(
                "SkillMatcher: matched '%s' (score=%d) for alert type '%s'",
                best.name, best_score, alert.type,
            )
        else:
            log.info(
                "SkillMatcher: no skill matched alert type '%s' (severity=%s)",
                alert.type, alert.severity,
            )

        return best


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

def _parse_skill(data: dict, source_file: str = "") -> Skill:
    match_data = data.get("match", {})
    match_obj = SkillMatch(
        alert_types=match_data.get("alert_types", []),
        severity_min=match_data.get("severity_min", "low"),
    )

    pb_data = data.get("playbook", {})
    playbook = SkillPlaybook(
        objective=pb_data.get("objective", ""),
        key_steps=_ensure_list(pb_data.get("key_steps", [])),
        indicators_to_check=_ensure_list(pb_data.get("indicators_to_check", [])),
        expected_mitre=_ensure_list(pb_data.get("expected_mitre", [])),
        stop_conditions=_ensure_list(pb_data.get("stop_conditions", [])),
    )

    return Skill(
        name=data.get("name", source_file),
        description=data.get("description", ""),
        version=int(data.get("version", 1)),
        match=match_obj,
        playbook=playbook,
        source_file=source_file,
    )


def _ensure_list(val: object) -> list[str]:
    if isinstance(val, list):
        return [str(v) for v in val]
    if isinstance(val, str):
        return [val]
    return []
