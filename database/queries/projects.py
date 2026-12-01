"""Queries for projects table."""
import json
import uuid
from datetime import datetime
from typing import List, Dict, Optional, Any

from ..connection import get_conn


def save_project(*args, **kwargs) -> str:
    """Save or update project.
    
    Supports:
      1. save_project(name, target, config, results, status="completed")  [used by scan_service]
      2. save_project(project_dict)                                      [used by unit tests]
      3. save_project(target, name, scans=None)                          [legacy query signature]
    """
    now = datetime.utcnow().isoformat()
    
    # Pattern 2: Single dict passed (e.g. from unit tests)
    if len(args) == 1 and isinstance(args[0], dict):
        proj = args[0]
        pid = proj.get("id") or str(uuid.uuid4())
        target = proj.get("target", "")
        name = proj.get("name", "")
        status = proj.get("status", "completed")
        scans = proj.get("scans", [])
        with get_conn() as c:
            existing = c.execute("SELECT id FROM projects WHERE id=?", (pid,)).fetchone()
            if existing:
                c.execute(
                    "UPDATE projects SET target=?, name=?, status=?, scans=?, updated_at=? WHERE id=?",
                    (target, name, status, json.dumps(scans, default=str), now, pid)
                )
            else:
                c.execute(
                    "INSERT INTO projects (id, target, name, status, scans, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (pid, target, name, status, json.dumps(scans, default=str), now, now)
                )
        return pid

    # Pattern 1: save_project(name, target, config, results, status="completed")
    if len(args) >= 4 or ("config" in kwargs and "results" in kwargs):
        if len(args) >= 4:
            name = args[0]
            target = args[1]
            config = args[2]
            results = args[3]
            status = args[4] if len(args) > 4 else kwargs.get("status", "completed")
        else:
            name = kwargs.get("name", args[0] if len(args) > 0 else "")
            target = kwargs.get("target", args[1] if len(args) > 1 else "")
            config = kwargs.get("config", {})
            results = kwargs.get("results", {})
            status = kwargs.get("status", "completed")

        scan_record = {
            "scan_id": str(uuid.uuid4()),
            "scan_type": config.get("scan_classification", "active") if isinstance(config, dict) else "active",
            "config": config,
            "results": results,
            "timestamp": now,
        }

        with get_conn() as c:
            existing = c.execute("SELECT id, scans FROM projects WHERE target=?", (target,)).fetchone()
            if existing:
                pid = existing["id"]
                scans = json.loads(existing["scans"] or "[]")
                scans.append(scan_record)
                c.execute(
                    "UPDATE projects SET scans=?, status=?, updated_at=? WHERE id=?",
                    (json.dumps(scans, default=str), status, now, pid)
                )
            else:
                pid = str(uuid.uuid4())
                scans = [scan_record]
                c.execute(
                    "INSERT INTO projects (id, target, name, status, scans, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (pid, target, name, status, json.dumps(scans, default=str), now, now)
                )
        return pid

    # Pattern 3: save_project(target, name, scans=None)
    target = kwargs.get("target", args[0] if len(args) > 0 else "")
    name = kwargs.get("name", args[1] if len(args) > 1 else "")
    scans = kwargs.get("scans", args[2] if len(args) > 2 else [])
    project_id = kwargs.get("project_id") or str(uuid.uuid4())
    
    with get_conn() as c:
        existing = c.execute("SELECT id FROM projects WHERE target=?", (target,)).fetchone()
        if existing:
            pid = existing["id"]
            c.execute(
                "UPDATE projects SET name=?, scans=?, updated_at=? WHERE id=?",
                (name, json.dumps(scans or [], default=str), now, pid)
            )
            return pid
        else:
            c.execute(
                """INSERT INTO projects (id, target, name, status, scans, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    project_id,
                    target,
                    name,
                    "completed",
                    json.dumps(scans or [], default=str),
                    now,
                    now
                )
            )
            return project_id


def get_projects() -> List[Dict[str, Any]]:
    """Get all projects with parsed scans."""
    with get_conn() as c:
        rows = c.execute("SELECT * FROM projects ORDER BY created_at DESC").fetchall()
        result = []
        for row in rows:
            d = dict(row)
            scans_raw = d.get("scans")
            if isinstance(scans_raw, str):
                try:
                    scans = json.loads(scans_raw or "[]")
                except Exception:
                    scans = []
            elif isinstance(scans_raw, list):
                scans = scans_raw
            else:
                scans = []
            d["scans"] = scans
            result.append(d)
        return result


def get_project(project_id: str) -> Optional[Dict[str, Any]]:
    """Get project by ID with parsed scan history, config, and results."""
    with get_conn() as c:
        row = c.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        scans_raw = d.get("scans")
        if isinstance(scans_raw, str):
            try:
                scans = json.loads(scans_raw or "[]")
            except Exception:
                scans = []
        elif isinstance(scans_raw, list):
            scans = scans_raw
        else:
            scans = []
        latest_scan = scans[-1] if scans else {}
        d["scans"] = scans
        d["config"] = latest_scan.get("config", {})
        d["results"] = latest_scan.get("results", {})
        return d


def delete_project(project_id: str) -> bool:
    """Delete project."""
    with get_conn() as c:
        c.execute("DELETE FROM projects WHERE id = ?", (project_id,))
    return True


def update_project(project_id: str, **kwargs) -> bool:
    """Update project fields."""
    now = datetime.utcnow().isoformat()
    
    with get_conn() as c:
        # Build update statement dynamically
        allowed_fields = {"name", "status"}
        fields_to_update = {k: v for k, v in kwargs.items() if k in allowed_fields}
        
        if not fields_to_update:
            return False
        
        fields_to_update["updated_at"] = now
        
        set_clause = ", ".join([f"{k} = ?" for k in fields_to_update.keys()])
        values = list(fields_to_update.values()) + [project_id]
        
        c.execute(
            f"UPDATE projects SET {set_clause} WHERE id = ?",
            values
        )
    return True


def add_scan_to_project(project_id: str, scan_data: Dict[str, Any]) -> bool:
    """Add scan result to project."""
    project = get_project(project_id)
    if not project:
        return False
    
    scans = json.loads(project.get("scans") or "[]")
    scans.append(scan_data)
    
    now = datetime.utcnow().isoformat()
    
    with get_conn() as c:
        c.execute(
            "UPDATE projects SET scans = ?, updated_at = ? WHERE id = ?",
            (json.dumps(scans, default=str), now, project_id)
        )
    return True


def get_project_scans(project_id: str) -> List[Dict[str, Any]]:
    """Get all scans for a project."""
    project = get_project(project_id)
    if not project:
        return []
    
    return json.loads(project.get("scans") or "[]")
