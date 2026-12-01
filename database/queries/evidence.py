"""Tester-supplied screenshot evidence attached to individual findings."""
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from ..connection import get_conn

MAX_IMAGE_BYTES = 5 * 1024 * 1024
ALLOWED_MIME = {"image/png", "image/jpeg"}


def finding_key(finding: Dict[str, Any]) -> str:
    """Stable identifier for a finding. Must match findingKey() in the frontend."""
    location = finding.get("location") or finding.get("endpoint") or finding.get("url") or ""
    parameter = finding.get("parameter") or finding.get("parameter_name") or finding.get("param") or finding.get("field") or ""
    return "|".join(str(v or "") for v in (finding.get("type"), location, parameter, finding.get("header")))


def _ensure_table(conn) -> None:
    conn.execute(
        """CREATE TABLE IF NOT EXISTS finding_evidence (
               id          TEXT PRIMARY KEY,
               project_id  TEXT NOT NULL,
               finding_key TEXT NOT NULL,
               caption     TEXT,
               mime        TEXT NOT NULL,
               data        BLOB NOT NULL,
               created_at  TEXT
           )"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_finding_evidence_project ON finding_evidence(project_id)")


def add_evidence(project_id: str, key: str, caption: str, mime: str, data: bytes) -> Dict[str, Any]:
    evidence_id = uuid.uuid4().hex
    now = datetime.utcnow().isoformat()
    with get_conn() as c:
        _ensure_table(c)
        c.execute(
            "INSERT INTO finding_evidence (id, project_id, finding_key, caption, mime, data, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (evidence_id, project_id, key, caption, mime, data, now),
        )
    return {"id": evidence_id, "finding_key": key, "caption": caption, "mime": mime, "created_at": now}


def list_evidence(project_id: str) -> List[Dict[str, Any]]:
    with get_conn() as c:
        _ensure_table(c)
        rows = c.execute(
            "SELECT id, finding_key, caption, mime, created_at FROM finding_evidence "
            "WHERE project_id = ? ORDER BY created_at",
            (project_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_evidence_files(project_id: str) -> Dict[str, List[Dict[str, Any]]]:
    """Return image bytes grouped by finding key (used when building the PDF)."""
    with get_conn() as c:
        _ensure_table(c)
        rows = c.execute(
            "SELECT finding_key, caption, mime, data FROM finding_evidence "
            "WHERE project_id = ? ORDER BY created_at",
            (project_id,),
        ).fetchall()
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for r in rows:
        grouped.setdefault(r["finding_key"], []).append(
            {"caption": r["caption"], "mime": r["mime"], "data": bytes(r["data"])}
        )
    return grouped


def get_evidence_image(project_id: str, evidence_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as c:
        _ensure_table(c)
        row = c.execute(
            "SELECT mime, data FROM finding_evidence WHERE id = ? AND project_id = ?",
            (evidence_id, project_id),
        ).fetchone()
    return {"mime": row["mime"], "data": bytes(row["data"])} if row else None


def delete_evidence(project_id: str, evidence_id: str) -> bool:
    with get_conn() as c:
        _ensure_table(c)
        cur = c.execute(
            "DELETE FROM finding_evidence WHERE id = ? AND project_id = ?", (evidence_id, project_id)
        )
        return cur.rowcount > 0


def delete_project_evidence(project_id: str) -> None:
    with get_conn() as c:
        _ensure_table(c)
        c.execute("DELETE FROM finding_evidence WHERE project_id = ?", (project_id,))
