"""SQLite store: findings tracked across scan runs, so remediation can be measured.

A finding is identified by Finding.key. When a later run no longer reports it, it is
marked fixed in that run. Exceptions (risk acceptances) are recorded with a reason,
an approver, and an expiry date.
"""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .models import Finding

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY, label TEXT UNIQUE NOT NULL, started_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS findings (
  key TEXT PRIMARY KEY, asset TEXT NOT NULL, source TEXT NOT NULL, rule_id TEXT NOT NULL,
  severity TEXT NOT NULL, title TEXT, package TEXT, installed TEXT, fixed TEXT, detail TEXT,
  refs TEXT, priority TEXT, priority_reason TEXT,
  first_run INTEGER NOT NULL REFERENCES runs(id),
  last_run INTEGER NOT NULL REFERENCES runs(id),
  fixed_run INTEGER REFERENCES runs(id));
CREATE TABLE IF NOT EXISTS baseline_results (
  run INTEGER NOT NULL REFERENCES runs(id), asset TEXT, rule TEXT, control TEXT,
  title TEXT, status TEXT, evidence TEXT);
CREATE TABLE IF NOT EXISTS exceptions (
  key TEXT PRIMARY KEY REFERENCES findings(key), reason TEXT NOT NULL,
  compensating_control TEXT NOT NULL, approver TEXT NOT NULL, expires TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS triage (
  key TEXT PRIMARY KEY REFERENCES findings(key), model TEXT, payload TEXT NOT NULL);
"""


def connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    return db


def start_run(db: sqlite3.Connection, label: str) -> int:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    db.execute("INSERT OR IGNORE INTO runs(label, started_at) VALUES (?, ?)", (label, now))
    return db.execute("SELECT id FROM runs WHERE label = ?", (label,)).fetchone()["id"]


def record(db: sqlite3.Connection, run_id: int, assets: set[str], findings: list[Finding],
           priorities: dict[str, tuple[str, str]], sources: set[str] | None = None) -> None:
    """Upsert this run's findings; close open findings on scanned assets that disappeared.

    With sources, only findings from those scanners can be closed, so that one import
    (for example Nessus) never closes another scanner's findings on the same host."""
    seen = set()
    for f in findings:
        seen.add(f.key)
        prio, reason = priorities[f.key]
        db.execute("""
            INSERT INTO findings(key, asset, source, rule_id, severity, title, package, installed,
                                 fixed, detail, refs, priority, priority_reason, first_run, last_run)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(key) DO UPDATE SET last_run=excluded.last_run, severity=excluded.severity,
              installed=excluded.installed, fixed=excluded.fixed, detail=excluded.detail,
              priority=excluded.priority, priority_reason=excluded.priority_reason, fixed_run=NULL
        """, (f.key, f.asset, f.source, f.rule_id, f.severity, f.title, f.package, f.installed,
              f.fixed, f.detail, json.dumps(list(f.refs)), prio, reason, run_id, run_id))
    for row in db.execute("SELECT key, asset, source FROM findings WHERE fixed_run IS NULL").fetchall():
        if sources is not None and row["source"] not in sources:
            continue
        if row["asset"] in assets and row["key"] not in seen:
            db.execute("UPDATE findings SET fixed_run = ? WHERE key = ?", (run_id, row["key"]))
    db.commit()


def record_baseline(db: sqlite3.Connection, run_id: int, results: list[dict]) -> None:
    db.execute("DELETE FROM baseline_results WHERE run = ?", (run_id,))
    db.executemany("""INSERT INTO baseline_results(run, asset, rule, control, title, status, evidence)
                      VALUES (:run, :asset, :rule, :control, :title, :status, :evidence)""",
                   [{**r, "run": run_id} for r in results])
    db.commit()
