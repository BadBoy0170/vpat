"""Tester annotations per finding and per-project report details."""
import json
from datetime import datetime
from typing import Any, Dict

from ..connection import get_conn

STATUSES = ["Open", "Confirmed", "False Positive", "Accepted Risk", "Fixed"]
MAX_STEPS = 5000
MAX_NOTES = 3000

META_FIELDS = {
    "client_name": 200,
    "tester_name": 200,
    "report_version": 40,
    "classification": 80,
    "test_start": 40,
    "test_end": 40,
    "in_scope": 2000,
    "out_of_scope": 2000,
    "methodology_notes": 3000,
    "limitations": 3000,
}


def _ensure_tables(conn) -> None:
    conn.execute(
        """CREATE TABLE IF NOT EXISTS finding_annotations (
               project_id  TEXT NOT NULL,
               finding_key TEXT NOT NULL,
               status      TEXT NOT NULL DEFAULT 'Open',
               steps       TEXT DEFAULT '',
               notes       TEXT DEFAULT '',
               updated_at  TEXT,
               PRIMARY KEY (project_id, finding_key)
           )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS report_meta (
               project_id TEXT PRIMARY KEY,
               data       TEXT NOT NULL,
               updated_at TEXT
           )"""
    )


def save_annotation(project_id: str, key: str, status: str, steps: str, notes: str) -> Dict[str, Any]:
    if status not in STATUSES:
        raise ValueError(f"Status must be one of: {', '.join(STATUSES)}")
    record = {
        "status": status,
        "steps": (steps or "")[:MAX_STEPS],
        "notes": (notes or "")[:MAX_NOTES],
    }
    with get_conn() as c:
        _ensure_tables(c)
        c.execute(
            """INSERT INTO finding_annotations (project_id, finding_key, status, steps, notes, updated_at)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(project_id, finding_key) DO UPDATE SET
                   status = excluded.status, steps = excluded.steps,
                   notes = excluded.notes, updated_at = excluded.updated_at""",
            (project_id, key, record["status"], record["steps"], record["notes"],
             datetime.utcnow().isoformat()),
        )
    return record


def get_annotations(project_id: str) -> Dict[str, Dict[str, str]]:
    with get_conn() as c:
        _ensure_tables(c)
        rows = c.execute(
            "SELECT finding_key, status, steps, notes FROM finding_annotations WHERE project_id = ?",
            (project_id,),
        ).fetchall()
    return {r["finding_key"]: {"status": r["status"], "steps": r["steps"] or "", "notes": r["notes"] or ""}
            for r in rows}


def save_report_meta(project_id: str, data: Dict[str, Any]) -> Dict[str, str]:
    clean = {k: str(data.get(k) or "").strip()[:limit] for k, limit in META_FIELDS.items()}
    with get_conn() as c:
        _ensure_tables(c)
        c.execute(
            """INSERT INTO report_meta (project_id, data, updated_at) VALUES (?, ?, ?)
               ON CONFLICT(project_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at""",
            (project_id, json.dumps(clean), datetime.utcnow().isoformat()),
        )
    return clean


def get_report_meta(project_id: str) -> Dict[str, str]:
    with get_conn() as c:
        _ensure_tables(c)
        row = c.execute("SELECT data FROM report_meta WHERE project_id = ?", (project_id,)).fetchone()
    stored = json.loads(row["data"]) if row else {}
    return {k: stored.get(k, "") for k in META_FIELDS}


def delete_project_annotations(project_id: str) -> None:
    with get_conn() as c:
        _ensure_tables(c)
        c.execute("DELETE FROM finding_annotations WHERE project_id = ?", (project_id,))
        c.execute("DELETE FROM report_meta WHERE project_id = ?", (project_id,))
