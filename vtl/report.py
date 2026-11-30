"""Leadership report: where risk is, what changed, and what needs a decision."""

import json
import sqlite3
from collections import Counter

SEVS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]


def metrics(db: sqlite3.Connection) -> dict:
    runs = db.execute("SELECT id, label FROM runs ORDER BY id").fetchall()
    out = {"runs": [dict(r) for r in runs], "per_run": {}}
    for r in runs:
        rid = r["id"]
        open_rows = db.execute("""SELECT * FROM findings WHERE first_run <= ?
                                  AND (fixed_run IS NULL OR fixed_run > ?)
                                  AND last_run >= ?""", (rid, rid, rid)).fetchall()
        sev = Counter(x["severity"] for x in open_rows)
        prio = Counter(x["priority"] for x in open_rows)
        base = db.execute("SELECT status, COUNT(*) n FROM baseline_results WHERE run = ? GROUP BY status",
                          (rid,)).fetchall()
        b = {x["status"]: x["n"] for x in base}
        applicable = b.get("pass", 0) + b.get("fail", 0)
        out["per_run"][r["label"]] = {
            "open": len(open_rows),
            "by_severity": {s: sev.get(s, 0) for s in SEVS},
            "by_priority": {p: prio.get(p, 0) for p in ("P1", "P2", "P3", "P4")},
            "fixable": sum(1 for x in open_rows if x["fixed"]),
            "kev": sum(1 for x in open_rows if x["priority_reason"].startswith("in CISA KEV")),
            "baseline_compliance_pct": round(100 * b.get("pass", 0) / applicable, 1) if applicable else None,
            "fixed_this_run": db.execute("SELECT COUNT(*) FROM findings WHERE fixed_run = ?", (rid,)).fetchone()[0],
            "new_this_run": db.execute("SELECT COUNT(*) FROM findings WHERE first_run = ?", (rid,)).fetchone()[0],
        }
    return out


def render(db: sqlite3.Connection) -> str:
    m = metrics(db)
    labels = [r["label"] for r in m["runs"]]
    L = ["# Vulnerability management report", ""]
    L += ["## Summary by scan run", "",
          "| Metric | " + " | ".join(labels) + " |", "|---|" + "---|" * len(labels)]
    rows = [
        ("Open findings", lambda d: d["open"]),
        ("Critical / High", lambda d: f'{d["by_severity"]["CRITICAL"]} / {d["by_severity"]["HIGH"]}'),
        ("P1 (fix now)", lambda d: d["by_priority"]["P1"]),
        ("P2 (this patch cycle)", lambda d: d["by_priority"]["P2"]),
        ("P3 / P4 (track)", lambda d: f'{d["by_priority"]["P3"]} / {d["by_priority"]["P4"]}'),
        ("In CISA KEV", lambda d: d["kev"]),
        ("Fixable now", lambda d: d["fixable"]),
        ("Baseline compliance", lambda d: f'{d["baseline_compliance_pct"]}%'),
        ("Closed since previous run", lambda d: d["fixed_this_run"]),
        ("New since previous run", lambda d: d["new_this_run"]),
    ]
    for name, fn in rows:
        L.append(f"| {name} | " + " | ".join(str(fn(m["per_run"][l])) for l in labels) + " |")

    last = m["runs"][-1]["id"] if m["runs"] else 0
    L += ["", "## Open by asset (latest run)", "", "| Asset | Owner | Open | P1 | P2 | Fixable |", "|---|---|---|---|---|---|"]
    for r in db.execute("""SELECT asset, COUNT(*) n, SUM(priority='P1') p1, SUM(priority='P2') p2,
                                  SUM(fixed != '') fx FROM findings
                           WHERE fixed_run IS NULL AND last_run = ? GROUP BY asset ORDER BY p1 DESC, n DESC""", (last,)):
        L.append(f"| {r['asset']} | {OWNERS.get(r['asset'], '')} | {r['n']} | {r['p1']} | {r['p2']} | {r['fx']} |")

    L += ["", "## P1 findings (latest run)", "", "| Asset | Finding | Component | Fix | Why P1 |", "|---|---|---|---|---|"]
    for r in db.execute("""SELECT * FROM findings WHERE fixed_run IS NULL AND last_run = ? AND priority = 'P1'
                           ORDER BY asset, rule_id LIMIT 40""", (last,)):
        comp = f"{r['package']} {r['installed']}".strip()
        L.append(f"| {r['asset']} | {r['rule_id']} | {comp} | {r['fixed'] or 'none'} | {r['priority_reason']} |")

    L += ["", "## Configuration baseline (latest run)", "", "| Asset | Rule | NIST 800-53 | Status | Evidence |", "|---|---|---|---|---|"]
    for r in db.execute("SELECT * FROM baseline_results WHERE run = ? ORDER BY asset, rule", (last,)):
        L.append(f"| {r['asset']} | {r['rule']} {r['title']} | {r['control']} | {r['status']} | {r['evidence']} |")

    tri = db.execute("""SELECT f.asset, f.rule_id, f.package, t.payload, t.model FROM triage t
                        JOIN findings f ON f.key = t.key WHERE f.fixed_run IS NULL""").fetchall()
    L += ["", "## Draft triage for findings with no fix (AI-assisted, analyst approval required)", ""]
    if not tri:
        L.append("None yet. Run `python -m vtl triage` with an Anthropic API key configured.")
    for r in tri:
        p = json.loads(r["payload"])
        L += [f"- **{r['asset']} {r['rule_id']}** ({r['package']}): {p['risk_summary']} "
              f"Precondition: {p['exploit_precondition']} Compensating control: {p['compensating_control']} "
              f"Recommended: {p['recommended_action']} (confidence {p['confidence']}, {r['model']})."]

    exc = db.execute("SELECT * FROM exceptions").fetchall()
    L += ["", "## Exceptions requiring approval", ""]
    L += [f"- {e['key']}: {e['reason']}; control: {e['compensating_control']}; approver {e['approver']}, expires {e['expires']}"
          for e in exc] or ["None recorded."]
    return "\n".join(L) + "\n"


OWNERS: dict[str, str] = {}
