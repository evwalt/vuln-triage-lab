"""Aging and SLA report for open findings, by asset owner group.

SIMM 5345-A asks for aging reports of open vulnerabilities and risk state by asset
group. Days open count from the run that first found each finding. SLA targets by
priority are this lab's policy (not set by SIMM 5345-A) and can be overridden.
"""

import sqlite3
from collections import defaultdict
from datetime import datetime, timezone

SLA_DAYS = {"P1": 15, "P2": 30, "P3": 90, "P4": 180}


def rows(db: sqlite3.Connection, owners: dict[str, str], as_of: datetime | None = None,
         sla: dict[str, int] = SLA_DAYS) -> list[dict]:
    as_of = as_of or datetime.now(timezone.utc)
    out = []
    for r in db.execute("""SELECT f.asset, f.rule_id, f.priority, r.started_at FROM findings f
                           JOIN runs r ON r.id = f.first_run WHERE f.fixed_run IS NULL"""):
        days = (as_of - datetime.fromisoformat(r["started_at"])).days
        out.append({"group": owners.get(r["asset"], "Unassigned"), "asset": r["asset"], "rule": r["rule_id"],
                    "priority": r["priority"], "days_open": days, "overdue": days > sla.get(r["priority"], 180)})
    return out


def render(items: list[dict]) -> str:
    by = defaultdict(list)
    for i in items:
        by[i["group"]].append(i)
    L = ["# Aging and SLA report", "",
         "SLA: P1 15 days, P2 30, P3 90, P4 180 (lab policy).", "",
         "| Group | Open | P1 | P2 | Overdue | Oldest (days) |", "|---|---|---|---|---|---|"]
    for g in sorted(by):
        xs = by[g]
        L.append(f"| {g} | {len(xs)} | {sum(x['priority'] == 'P1' for x in xs)} | "
                 f"{sum(x['priority'] == 'P2' for x in xs)} | {sum(x['overdue'] for x in xs)} | "
                 f"{max(x['days_open'] for x in xs)} |")
    over = sorted((x for x in items if x["overdue"]), key=lambda x: -x["days_open"])
    L += ["", f"## Overdue ({len(over)})", ""]
    L += [f"- {x['priority']} {x['rule']} on {x['asset']} ({x['group']}): {x['days_open']} days" for x in over[:25]]
    return "\n".join(L) + "\n"
