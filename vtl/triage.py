"""AI-assisted triage for findings a patch cannot close.

For P1-P3 findings with no fixed version, Claude drafts a risk summary, the likely
exploit precondition, and a compensating control. The response is constrained to a JSON
schema by the API, then validated again here with Pydantic before it is stored. Output
is a draft for an analyst to approve, never an automatic exception.
"""

import json
import os
import shutil
import sqlite3
import subprocess
import sys

from pydantic import BaseModel, Field, ValidationError

MODEL = os.environ.get("VTL_MODEL", "claude-opus-5-5")


class Triage(BaseModel):
    risk_summary: str = Field(max_length=400)
    exploit_precondition: str = Field(max_length=300)
    compensating_control: str = Field(max_length=400)
    recommended_action: str  # validated against ACTIONS below
    confidence: str  # low | medium | high


ACTIONS = {"apply-compensating-control", "replace-component", "accept-risk-with-expiry", "needs-analyst"}
SCHEMA = {
    "type": "object",
    "properties": {
        "risk_summary": {"type": "string"},
        "exploit_precondition": {"type": "string"},
        "compensating_control": {"type": "string"},
        "recommended_action": {"type": "string", "enum": sorted(ACTIONS)},
        "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
    },
    "required": ["risk_summary", "exploit_precondition", "compensating_control",
                 "recommended_action", "confidence"],
    "additionalProperties": False,
}
SYSTEM = (
    "You help a vulnerability management analyst triage scanner findings that have no "
    "vendor fix yet. Use only the finding data given. If the data is not enough to judge "
    "exploitability, say so and choose needs-analyst. Keep each field to one or two sentences."
)


def validate(raw: str) -> Triage:
    t = Triage.model_validate_json(raw)
    if t.recommended_action not in ACTIONS or t.confidence not in {"low", "medium", "high"}:
        raise ValueError(f"out-of-schema value: {t.recommended_action!r}, {t.confidence!r}")
    return t


def candidates(db: sqlite3.Connection, limit: int) -> list[sqlite3.Row]:
    return db.execute("""
        SELECT f.* FROM findings f LEFT JOIN triage t ON t.key = f.key
        WHERE f.fixed_run IS NULL AND f.fixed = '' AND f.priority IN ('P1','P2','P3')
          AND f.source IN ('trivy-os','trivy-lang') AND t.key IS NULL
        ORDER BY f.priority, f.severity LIMIT ?""", (limit,)).fetchall()


def _ask_api(client, finding: dict) -> tuple[str, str] | None:
    response = client.messages.create(
        model=MODEL,
        max_tokens=2000,
        system=SYSTEM,
        output_config={"effort": "low", "format": {"type": "json_schema", "schema": SCHEMA}},
        messages=[{"role": "user", "content": json.dumps(finding)}],
    )
    if response.stop_reason != "end_turn":
        return None
    return response.model, next((b.text for b in response.content if b.type == "text"), "")


def _ask_cli(finding: dict) -> tuple[str, str] | None:
    # Fallback when no API key is configured: the Claude Code CLI in print mode, which
    # enforces the same JSON schema and runs with no tools.
    proc = subprocess.run(
        ["claude", "-p", "--output-format", "json", "--json-schema", json.dumps(SCHEMA),
         "--model", MODEL, "--system-prompt", SYSTEM, "--tools", "", "--no-session-persistence",
         json.dumps(finding)],
        capture_output=True, text=True, timeout=300,
    )
    try:
        out = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None
    if out.get("is_error") or out.get("structured_output") is None:
        return None
    return MODEL + " (claude-cli)", json.dumps(out["structured_output"])


def run(db: sqlite3.Connection, limit: int = 10) -> dict:
    if os.environ.get("ANTHROPIC_API_KEY"):
        import anthropic  # imported here so scans and tests run without the SDK configured

        client = anthropic.Anthropic()
        ask = lambda finding: _ask_api(client, finding)  # noqa: E731
    elif shutil.which("claude"):
        ask = _ask_cli
    else:
        raise SystemExit("AI triage needs ANTHROPIC_API_KEY or the claude CLI on PATH.")

    done, rejected = 0, 0
    for row in candidates(db, limit):
        finding = {k: row[k] for k in ("asset", "rule_id", "severity", "title", "package",
                                         "installed", "detail", "priority_reason")}
        answer = ask(finding)
        if answer is None:
            print(f"rejected {row['key']}: no structured answer", file=sys.stderr)
            rejected += 1
            continue
        model, text = answer
        try:
            t = validate(text)
        except (ValidationError, ValueError) as e:
            print(f"rejected {row['key']}: {str(e).splitlines()[0:3]}", file=sys.stderr)
            rejected += 1
            continue
        db.execute("INSERT OR REPLACE INTO triage(key, model, payload) VALUES (?,?,?)",
                   (row["key"], model, t.model_dump_json()))
        db.commit()
        done += 1
    return {"triaged": done, "rejected": rejected}
