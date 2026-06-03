import json
from pathlib import Path
from typing import Any

_DATA_DIR = Path(__file__).parent
_SCENARIOS_DIR = _DATA_DIR / "scenarios"
_THREAT_INTEL_PATH = _DATA_DIR / "threat_intel.json"

_scenarios_cache: dict[str, dict] = {}
_threat_intel_cache: dict | None = None


def load_all_scenarios() -> dict[str, dict]:
    global _scenarios_cache
    if _scenarios_cache:
        return _scenarios_cache
    for path in sorted(_SCENARIOS_DIR.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        _scenarios_cache[data["meta"]["id"]] = data
    return _scenarios_cache


def load_scenario(scenario_id: str) -> dict | None:
    scenarios = load_all_scenarios()
    return scenarios.get(scenario_id)


def load_threat_intel() -> dict:
    global _threat_intel_cache
    if _threat_intel_cache is None:
        _threat_intel_cache = json.loads(_THREAT_INTEL_PATH.read_text(encoding="utf-8"))
    return _threat_intel_cache


def get_scenario_list() -> list[dict[str, Any]]:
    """Return lightweight metadata list for the scenarios endpoint."""
    return [
        {
            "id": s["meta"]["id"],
            "name": s["meta"]["name"],
            "description": s["meta"]["description"],
            "severity": s["meta"]["severity"],
            "mitre_techniques": s["meta"]["mitre_techniques"],
            "alert": s["alert"],
        }
        for s in load_all_scenarios().values()
    ]
