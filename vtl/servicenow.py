"""ServiceNow ticketing: one incident per P1 finding or coverage gap, closed on verified fix.

Uses the ServiceNow Table API (POST/PATCH /api/now/table/incident) with basic auth from
SN_USER and SN_PASSWORD. The incident is assigned to the asset owner's group, carries
the finding key as its correlation_id, and is resolved only when a later run shows the
finding gone, with the run named in the close notes. Ticket numbers are kept in the
store's tickets table, so reruns never open duplicates.
"""

import base64
import json
import os
import sqlite3
import urllib.request

URGENCY = {"P1": "1", "P2": "2", "P3": "3", "P4": "3"}
SCHEMA = "CREATE TABLE IF NOT EXISTS tickets (key TEXT PRIMARY KEY, sys_id TEXT, number TEXT, state TEXT)"


def _call(method: str, url: str, body: dict) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method=method,
                                 headers={"Content-Type": "application/json", "Accept": "application/json"})
    user, pw = os.environ.get("SN_USER"), os.environ.get("SN_PASSWORD")
    if user and pw:
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode())
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())["result"]


def sync(db: sqlite3.Connection, run_label: str, instance: str, owners: dict[str, str]) -> dict:
    """Open incidents for new P1s and coverage gaps; resolve incidents whose finding closed."""
    db.execute(SCHEMA)
    run = db.execute("SELECT id FROM runs WHERE label = ?", (run_label,)).fetchone()["id"]
    base = instance.rstrip("/") + "/api/now/table/incident"
    opened = resolved = 0
    rows = db.execute("""SELECT f.* FROM findings f LEFT JOIN tickets t ON t.key = f.key
                         WHERE t.key IS NULL AND f.fixed_run IS NULL
                         AND (f.priority = 'P1' OR f.source = 'coverage')""").fetchall()
    for r in rows:
        res = _call("POST", base, {
            "short_description": f"[{r['priority']}] {r['rule_id']} on {r['asset']}: {r['title']}"[:160],
            "description": f"{r['priority_reason']}\nComponent: {r['package']}\nRemediation: {r['detail'] or 'see advisory'}",
            "assignment_group": owners.get(r["asset"], "Vulnerability Management"),
            "urgency": URGENCY.get(r["priority"], "2"), "impact": URGENCY.get(r["priority"], "2"),
            "correlation_id": r["key"], "category": "security",
        })
        db.execute("INSERT INTO tickets VALUES (?,?,?,?)", (r["key"], res["sys_id"], res.get("number", ""), "open"))
        opened += 1
    closed = db.execute("""SELECT t.* FROM tickets t JOIN findings f ON f.key = t.key
                           WHERE t.state = 'open' AND f.fixed_run = ?""", (run,)).fetchall()
    for t in closed:
        _call("PATCH", f"{base}/{t['sys_id']}", {
            "state": "6", "close_code": "Solved (Permanently)",
            "close_notes": f"Verified fixed: finding absent from rescan run '{run_label}'.",
        })
        db.execute("UPDATE tickets SET state = 'resolved' WHERE key = ?", (t["key"],))
        resolved += 1
    db.commit()
    return {"opened": opened, "resolved": resolved}
