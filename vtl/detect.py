"""Run detection rules over a SIEM event feed and compare the baseline and tuned rule sets.

Rules live in detections/rules.toml. A rule matches an event when every field in its
`match` table equals the event's value, or is one of the listed values. This mirrors a
SIEM analytics rule (a Sentinel or Splunk query) closely enough to test tuning offline:
`compare` reports alert volume per rule and checks that tuning dropped no event that
must alert (every open P1 finding).
"""

import json
import tomllib
from collections import Counter
from pathlib import Path


def load_rules(path: Path, version: str) -> list[dict]:
    rules = tomllib.loads(path.read_text())["rule"]
    chosen: dict[str, dict] = {}
    for r in rules:
        # A tuned rule replaces the baseline rule with the same id; rules with only one
        # version apply to both sets.
        if r["version"] == version or r["id"] not in chosen:
            chosen[r["id"]] = r
    return list(chosen.values())


def matches(rule: dict, event: dict) -> bool:
    for field, want in rule["match"].items():
        have = event.get(field)
        if isinstance(want, list):
            if have not in want:
                return False
        elif have != want:
            return False
    return True


def run(rules: list[dict], events: list[dict]) -> list[dict]:
    # One alert per event: rules are ordered most severe first, and the first match wins,
    # so that a KEV finding raises one critical alert instead of a critical and a high.
    alerts = []
    for e in events:
        for r in rules:
            if matches(r, e):
                alerts.append({"RuleId": r["id"], "AlertSeverity": r["severity"], "Title": r["title"],
                               "Asset": e.get("Asset"), "Finding": e.get("RuleId"), "Priority": e.get("Priority")})
                break
    return alerts


def must_alert(event: dict) -> bool:
    """Ground truth for tuning: an open P1 finding without an exception must raise an alert."""
    return event.get("Priority") == "P1" and event.get("Status") in ("new", "open") and not event.get("Exception")


def compare(rules_path: Path, events: list[dict]) -> dict:
    out = {}
    for version in ("baseline", "tuned"):
        alerts = run(load_rules(rules_path, version), events)
        alerted = {(a["Asset"], a["Finding"]) for a in alerts}
        required = [(e["Asset"], e["RuleId"]) for e in events if must_alert(e)]
        out[version] = {
            "alerts": len(alerts),
            "by_rule": dict(Counter(a["RuleId"] for a in alerts)),
            "required": len(required),
            "missed": [k for k in required if k not in alerted],
        }
    return out


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
