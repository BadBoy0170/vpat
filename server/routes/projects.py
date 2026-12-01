"""Project management endpoints."""

import asyncio
import logging
import base64
import binascii
import re
from fastapi import APIRouter, HTTPException

from database import (list_projects, get_project, rename_project, delete_project, 
                      dashboard_stats, save_project)
from database.queries.evidence import (
    ALLOWED_MIME, MAX_IMAGE_BYTES, add_evidence, delete_evidence,
    delete_project_evidence, get_evidence_files, get_evidence_image, list_evidence,
)
from database.queries.annotations import (
    STATUSES, delete_project_annotations, get_annotations, get_report_meta,
    save_annotation, save_report_meta,
)
from reporter.pdf_reporter import generate_pdf
from reporter.report_data import (
    build_retest, has_web_data, index_findings, location_of, merged_web_findings, normalize_severity,
)
from typing import Optional
from fastapi.responses import Response
from pydantic import BaseModel

logger = logging.getLogger(__name__)

router = APIRouter()

# Get reference to ACTIVE_SCANS from main app
ACTIVE_SCANS = {}


class RenameBody(BaseModel):
    name: str


@router.get("/projects")
async def api_list_projects():
    """List all projects."""
    try:
        loop = asyncio.get_event_loop()
        logger.info("Projects: Starting to fetch list...")
        projects = await asyncio.wait_for(
            loop.run_in_executor(None, list_projects),
            timeout=5.0
        )
        logger.info(f"Projects: Returning {len(projects)} projects")
        return projects
    except asyncio.TimeoutError:
        logger.warning("Projects: list_projects() timed out after 5s")
        raise HTTPException(status_code=503, detail="Database query timeout. Please try again.")
    except Exception as e:
        logger.exception(f"Projects endpoint error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/dashboard")
async def api_dashboard():
    """Get dashboard statistics."""
    try:
        loop = asyncio.get_event_loop()
        logger.info("Dashboard: Starting to fetch stats...")
        
        # Fetch dashboard stats with timeout
        try:
            stats = await asyncio.wait_for(
                loop.run_in_executor(None, dashboard_stats),
                timeout=5.0
            )
        except asyncio.TimeoutError:
            logger.warning("Dashboard: dashboard_stats() timed out after 5s")
            stats = {"projects": 0, "ports": 0, "cves": 0, "subdomains": 0, "web": 0}
        
        # Get active scans count
        active = sum(1 for s in ACTIVE_SCANS.values() if s.status == "running")
        
        # Fetch recent projects with timeout
        try:
            recent = await asyncio.wait_for(
                loop.run_in_executor(None, list_projects),
                timeout=5.0
            )
        except asyncio.TimeoutError:
            logger.warning("Dashboard: list_projects() timed out after 5s")
            recent = []
        
        logger.info(f"Dashboard: Returning stats with {len(recent)} recent projects")
        return {**stats, "active_scans": active, "recent_projects": recent[:5]}
    except Exception as e:
        logger.exception(f"Dashboard endpoint error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/projects/{pid}")
async def api_get_project(pid: str):
    """Get a specific project."""
    p = get_project(pid)
    if not p:
        raise HTTPException(status_code=404, detail="Project not found")
    return p


@router.put("/projects/{pid}")
async def api_rename_project(pid: str, body: RenameBody):
    """Rename a project."""
    if not get_project(pid):
        raise HTTPException(status_code=404, detail="Project not found")
    rename_project(pid, body.name.strip())
    return {"ok": True}


@router.delete("/projects/{pid}")
async def api_delete_project(pid: str):
    """Delete a project."""
    if not get_project(pid):
        raise HTTPException(status_code=404, detail="Project not found")
    delete_project(pid)
    delete_project_evidence(pid)
    delete_project_annotations(pid)
    return {"ok": True}


@router.get("/projects/{pid}/pdf")
async def api_export_pdf(pid: str, baseline: Optional[str] = None):
    """Export project as PDF."""
    p = get_project(pid)
    if not p:
        raise HTTPException(status_code=404, detail="Project not found")
    p["evidence_files"] = get_evidence_files(pid)
    p["annotations"] = get_annotations(pid)
    p["report_meta"] = get_report_meta(pid)
    p["baseline_scan_id"] = baseline
    loop = asyncio.get_event_loop()
    pdf_bytes = await loop.run_in_executor(None, generate_pdf, p)
    slug = "".join(c if c.isalnum() or c in "-_." else "-" for c in p["target"])
    filename = f"vapt-{slug}-{pid[:8]}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


class EvidenceBody(BaseModel):
    finding_key: str
    caption: str = ""
    image: str  # data URL, e.g. data:image/png;base64,...


_DATA_URL = re.compile(r"^data:(image/(?:png|jpeg));base64,(.+)$", re.DOTALL)
_MAGIC = {"image/png": b"\x89PNG\r\n\x1a\n", "image/jpeg": b"\xff\xd8\xff"}


@router.get("/projects/{pid}/evidence")
async def api_list_evidence(pid: str):
    if not get_project(pid):
        raise HTTPException(status_code=404, detail="Project not found")
    return list_evidence(pid)


@router.post("/projects/{pid}/evidence")
async def api_add_evidence(pid: str, body: EvidenceBody):
    if not get_project(pid):
        raise HTTPException(status_code=404, detail="Project not found")
    match = _DATA_URL.match(body.image)
    if not match or match.group(1) not in ALLOWED_MIME:
        raise HTTPException(status_code=400, detail="Only PNG or JPEG screenshots are supported")
    try:
        data = base64.b64decode(match.group(2), validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(status_code=400, detail="Invalid image data")
    if len(data) > MAX_IMAGE_BYTES:
        raise HTTPException(status_code=413, detail="Screenshot must be 5 MB or smaller")
    if not data.startswith(_MAGIC[match.group(1)]):
        raise HTTPException(status_code=400, detail="File content does not match its image type")
    return add_evidence(pid, body.finding_key, body.caption.strip()[:300], match.group(1), data)


@router.get("/projects/{pid}/evidence/{evidence_id}/image")
async def api_evidence_image(pid: str, evidence_id: str):
    img = get_evidence_image(pid, evidence_id)
    if not img:
        raise HTTPException(status_code=404, detail="Evidence not found")
    return Response(content=img["data"], media_type=img["mime"])


@router.delete("/projects/{pid}/evidence/{evidence_id}")
async def api_delete_evidence(pid: str, evidence_id: str):
    if not delete_evidence(pid, evidence_id):
        raise HTTPException(status_code=404, detail="Evidence not found")
    return {"ok": True}


class AnnotationBody(BaseModel):
    finding_key: str
    status: str = "Open"
    steps: str = ""
    notes: str = ""


def _require_project(pid: str):
    p = get_project(pid)
    if not p:
        raise HTTPException(status_code=404, detail="Project not found")
    return p


def _scan_label(scan: dict) -> dict:
    return {"scan_id": scan.get("scan_id"), "timestamp": scan.get("timestamp")}


@router.get("/projects/{pid}/annotations")
async def api_get_annotations(pid: str):
    """Every finding in the latest scan with its report ID and tester annotations."""
    p = _require_project(pid)
    saved = get_annotations(pid)
    entries, _ = index_findings(merged_web_findings(p.get("results") or {}))
    return {
        "statuses": STATUSES,
        "findings": [
            {
                "key": e["key"], "finding_id": e["id"],
                "type": e["finding"].get("type"),
                "severity": normalize_severity(e["finding"].get("severity")),
                "location": location_of(e["finding"]),
                **(saved.get(e["key"]) or {"status": "Open", "steps": "", "notes": ""}),
            }
            for e in entries
        ],
    }


@router.put("/projects/{pid}/annotations")
async def api_save_annotation(pid: str, body: AnnotationBody):
    _require_project(pid)
    try:
        return save_annotation(pid, body.finding_key, body.status, body.steps, body.notes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/projects/{pid}/report-meta")
async def api_get_report_meta(pid: str):
    _require_project(pid)
    return get_report_meta(pid)


@router.put("/projects/{pid}/report-meta")
async def api_save_report_meta(pid: str, body: dict):
    _require_project(pid)
    return save_report_meta(pid, body)


@router.get("/projects/{pid}/retest")
async def api_retest(pid: str, baseline: Optional[str] = None, current: Optional[str] = None):
    """Compare the latest scan with an earlier baseline: new, still open and fixed findings."""
    p = _require_project(pid)
    scans = p.get("scans") or []
    if current:
        index = next((i for i, s in enumerate(scans) if s.get("scan_id") == current), None)
        if index is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        scans = scans[:index + 1]
    latest_results = scans[-1].get("results") if scans else {}
    _, ids = index_findings(merged_web_findings(latest_results or {}))
    from database.queries.evidence import finding_key

    def brief(f):
        return {
            "key": finding_key(f),
            "finding_id": ids.get(finding_key(f)),
            "type": f.get("type"),
            "severity": normalize_severity(f.get("severity")),
            "location": location_of(f),
        }

    comparable = [_scan_label(s) | {"has_web": has_web_data(s.get("results"))} for s in scans[:-1]]
    retest = build_retest(scans, baseline, get_annotations(pid))
    if not retest:
        return {"available": False, "scan_count": len(scans), "scans": [c for c in comparable if c["has_web"]]}
    return {
        "available": True,
        "scans": [c for c in comparable if c["has_web"]],
        "baseline": _scan_label(retest["baseline"]),
        "current": _scan_label(retest["current"]),
        "new": [brief(f) for f in retest["new"]],
        "persisting": [brief(f) for f in retest["persisting"]],
        "fixed": [brief(f) for f in retest["fixed"]],
    }
