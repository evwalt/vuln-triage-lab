"""Risk-based prioritization: which findings to fix first, and why.

Raw scanner severity alone buries the few findings that matter. Priority combines:
- CISA Known Exploited Vulnerabilities (KEV): exploited in the wild, fix first.
- Exposure: the asset is reachable by users or other networks.
- Fix availability: a fix that exists can be scheduled; one that doesn't needs a
  compensating control or a time-limited exception.
"""

import json
import urllib.request
from pathlib import Path

from .models import SEVERITY_RANK, Finding

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def load_kev(cache: Path) -> dict[str, dict]:
    if not cache.exists():
        cache.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(KEV_URL, timeout=60) as r:
            cache.write_bytes(r.read())
    data = json.loads(cache.read_text())
    return {v["cveID"]: v for v in data["vulnerabilities"]}


def prioritize(f: Finding, exposed: bool, kev: dict[str, dict]) -> tuple[str, str]:
    """Returns (P1..P4, reason)."""
    sev = SEVERITY_RANK.get(f.severity, 0)
    if f.rule_id in kev:
        return "P1", "in CISA KEV (exploited in the wild)"
    if f.source == "ports" and f.rule_id == "unapproved-open-port":
        return ("P1", "unapproved service exposing a cleartext protocol") if sev >= 3 \
            else ("P2", "unapproved open port")
    if sev == 4 and exposed:
        return ("P1", "critical on an exposed asset, fix available") if f.fixable \
            else ("P2", "critical on an exposed asset, no fix: needs a compensating control")
    if sev >= 3 and f.fixable:
        return "P2", "high or critical, fix available"
    if sev >= 3:
        return "P3", "high or critical, no fix yet: track and apply compensating control"
    if f.source in ("baseline", "image-config", "windows-baseline") and sev >= 2:
        return "P3", "configuration deviation from baseline"
    return "P4", "low risk or no fix: fix in routine patch cycle"
