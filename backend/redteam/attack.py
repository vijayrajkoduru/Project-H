"""
MITRE ATT&CK loader — serves the canonical Enterprise matrix (14 tactics,
~203 techniques) from the shipped attack_techniques.json.
"""
from __future__ import annotations

import functools
import json
from pathlib import Path

_DATA = Path(__file__).resolve().parent / "attack_techniques.json"


@functools.lru_cache(maxsize=1)
def _load() -> dict:
    return json.loads(_DATA.read_text(encoding="utf-8"))


def tactics() -> list[dict]:
    return _load()["tactics"]


def techniques() -> list[dict]:
    return _load()["techniques"]


def technique_index() -> dict:
    return {t["id"]: t for t in _load()["techniques"]}


def matrix() -> list[dict]:
    """Techniques grouped under each tactic, in kill-chain order."""
    data = _load()
    by_tac: dict[str, list] = {t["shortname"]: [] for t in data["tactics"]}
    for tech in data["techniques"]:
        for sn in tech["tactics"]:
            if sn in by_tac:
                by_tac[sn].append({"id": tech["id"], "name": tech["name"], "url": tech["url"]})
    return [
        {"tactic": t, "techniques": by_tac[t["shortname"]]}
        for t in data["tactics"]
    ]


def counts() -> dict:
    data = _load()
    return {"tactics": len(data["tactics"]), "techniques": len(data["techniques"])}
