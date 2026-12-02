"""Export a run's vulnerability state to a SIEM as newline-delimited JSON events.

One event per finding that is open as of the run (status "new" or "open") or that the
run closed (status "closed"). Export right after each scan or import, so that the SIEM
can correlate exposures with security events and track remediation. Events go to a .jsonl file and, optionally, to an HTTP collector
(for example a Logstash, Splunk HEC, or Azure Monitor ingestion endpoint behind a proxy)
with a bearer token read from the VTL_SIEM_TOKEN environment variable.
"""

import json
import os
import sqlite3
import urllib.request
from pathlib import Path


def events(db: sqlite3.Connection, run_label: str) -> list[dict]:
    run = db.execute("SELECT id, started_at FROM runs WHERE label = ?", (run_label,)).fetchone()
    if run is None:
        raise ValueError(f"no run named {run_label!r}")
    rows = db.execute("""SELECT f.*, e.key IS NOT NULL AS excepted FROM findings f
                         LEFT JOIN exceptions e ON e.key = f.key
                         WHERE (f.fixed_run IS NULL AND f.first_run <= ?) OR f.fixed_run = ?""",
                      (run["id"], run["id"])).fetchall()
    out = []
    for r in rows:
        if r["fixed_run"] == run["id"]:
            status = "closed"
        elif r["first_run"] == run["id"]:
            status = "new"
        else:
            status = "open"
        out.append({
            "TimeGenerated": run["started_at"],
            "EventType": "VulnerabilityFinding",
            "Run": run_label,
            "Status": status,
            "Asset": r["asset"],
            "Source": r["source"],
            "RuleId": r["rule_id"],
            "Severity": r["severity"],
            "Priority": r["priority"],
            "PriorityReason": r["priority_reason"],
            "KnownExploited": "CISA KEV" in (r["priority_reason"] or ""),
            "FixAvailable": bool(r["fixed"]),
            "Exception": bool(r["excepted"]),
            "Component": r["package"],
            "Title": r["title"],
        })
    return out


def write_jsonl(evts: list[dict], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(e) + "\n" for e in evts))


def post(evts: list[dict], url: str, timeout: int = 30) -> int:
    """POST all events as NDJSON. Returns the HTTP status; raises on a non-2xx reply."""
    body = "".join(json.dumps(e) + "\n" for e in evts).encode()
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/x-ndjson"})
    token = os.environ.get("VTL_SIEM_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status
