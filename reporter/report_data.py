"""Pure report logic: finding IDs, risk rating, remediation roadmap and retest comparison."""
from typing import Any, Dict, List, Optional, Tuple

from database.queries.evidence import finding_key

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "N/A"]

PRIORITY_BANDS = [
    ("Immediate", "0-7 days", {"Critical", "High"}),
    ("Short term", "within 30 days", {"Medium"}),
    ("Planned", "within 90 days", {"Low", "N/A"}),
]

# Used when the scanner did not supply remediation text for a finding type.
DEFAULT_REMEDIATION = [
    ("security header", "Add the missing HTTP security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options) at the web server or CDN."),
    ("directory listing", "Disable directory indexing (autoindex off / Options -Indexes) and restrict access to non-public paths."),
    ("csrf", "Add anti-CSRF tokens to state-changing requests and set SameSite on session cookies."),
    ("rate limiting", "Enforce rate limiting, account lockout and CAPTCHA/MFA on authentication endpoints."),
    ("credentials found", "Reset the exposed credentials immediately, enforce a strong password policy and enable MFA."),
    ("sql injection", "Use parameterised queries / prepared statements and validate input server-side."),
    ("cross-site scripting", "Encode output contextually, validate input and deploy a restrictive Content-Security-Policy."),
    ("xss", "Encode output contextually, validate input and deploy a restrictive Content-Security-Policy."),
]


# Scanner placeholder text that is less useful than the type-specific defaults below.
GENERIC_REMEDIATION = ("consult security team",)


def normalize_severity(sev: Any) -> str:
    value = str(sev or "N/A").strip().upper()
    return {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}.get(value, "N/A")


def _severity_rank(sev: Any) -> int:
    return SEVERITY_ORDER.index(normalize_severity(sev))


def merged_web_findings(results: Dict[str, Any]) -> List[Dict[str, Any]]:
    results = results or {}
    raw = list((results.get("web") or {}).get("findings") or []) + \
        list((results.get("web_vulnerabilities") or {}).get("findings") or [])
    findings = []
    for item in raw:
        item = item[0] if isinstance(item, list) and item else item
        if isinstance(item, dict):
            findings.append(item)
    return findings


def has_web_data(results: Optional[Dict[str, Any]]) -> bool:
    return bool(results) and bool(results.get("web") or results.get("web_vulnerabilities"))


def _score(f: Dict[str, Any]) -> float:
    try:
        return float(f.get("cvss_score") or 0)
    except (TypeError, ValueError):
        return 0.0


def index_findings(findings: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
    """Assign stable VAPT-### IDs: most severe first, one ID per unique finding key."""
    unique: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        unique.setdefault(finding_key(f), f)
    ordered = sorted(
        enumerate(unique.items()),
        key=lambda e: (_severity_rank(e[1][1].get("severity")), -_score(e[1][1]), e[0]),
    )
    ids: Dict[str, str] = {}
    for n, (_, (key, _f)) in enumerate(ordered, start=1):
        ids[key] = f"VAPT-{n:03d}"
    return [{"key": key, "id": ids[key], "finding": f} for _, (key, f) in ordered], ids


def split_by_status(findings, annotations):
    """Return (reportable findings, false positives)."""
    reportable, false_positives = [], []
    for f in findings:
        status = (annotations.get(finding_key(f)) or {}).get("status", "Open")
        (false_positives if status == "False Positive" else reportable).append(f)
    return reportable, false_positives


def overall_risk(findings: List[Dict[str, Any]]) -> str:
    present = {normalize_severity(f.get("severity")) for f in findings}
    for level in ("Critical", "High", "Medium", "Low"):
        if level in present:
            return level
    return "Informational" if findings else "None identified"


def location_of(f: Dict[str, Any], default: str = "") -> str:
    return f.get("location") or f.get("endpoint") or f.get("url") or default


def remediation_for(f: Dict[str, Any]) -> str:
    tips = f.get("remediation_tips") or f.get("remediation")
    if isinstance(tips, list):
        tips = "; ".join(str(t) for t in tips[:3])
    if tips and not str(tips).lower().startswith(GENERIC_REMEDIATION):
        return str(tips)
    haystack = f"{f.get('type', '')} {f.get('header', '')}".lower()
    for needle, text in DEFAULT_REMEDIATION:
        if needle in haystack:
            return text
    return str(tips) if tips else "Review the evidence for this finding and apply the vendor or OWASP recommended fix."


def remediation_roadmap(findings: List[Dict[str, Any]], ids: Dict[str, str]) -> List[Dict[str, Any]]:
    """Group findings of one type into a single action, placed in a priority band by worst severity."""
    groups: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        group = groups.setdefault(f.get("type") or "Unknown", {"type": f.get("type") or "Unknown", "items": []})
        group["items"].append(f)
    roadmap = []
    for group in groups.values():
        worst = min((normalize_severity(f.get("severity")) for f in group["items"]), key=SEVERITY_ORDER.index)
        band = next(b for b in PRIORITY_BANDS if worst in b[2])
        group_ids = sorted({ids[finding_key(f)] for f in group["items"] if finding_key(f) in ids})
        roadmap.append({
            "priority": band[0], "timeline": band[1], "type": group["type"], "severity": worst,
            "ids": group_ids, "count": len({finding_key(f) for f in group["items"]}),
            "action": remediation_for(group["items"][0]),
        })
    band_order = [b[0] for b in PRIORITY_BANDS]
    roadmap.sort(key=lambda r: (band_order.index(r["priority"]), SEVERITY_ORDER.index(r["severity"]), r["type"]))
    return roadmap


def default_baseline(scans: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Most recent scan before the latest one that actually ran web testing."""
    for scan in reversed(scans[:-1]):
        if has_web_data(scan.get("results")):
            return scan
    return None


def compare_findings(baseline: List[Dict[str, Any]], current: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    base = {finding_key(f): f for f in baseline}
    cur = {finding_key(f): f for f in current}
    return {
        "new": [f for k, f in cur.items() if k not in base],
        "persisting": [f for k, f in cur.items() if k in base],
        "fixed": [f for k, f in base.items() if k not in cur],
    }


def build_retest(scans: List[Dict[str, Any]], baseline_id: Optional[str] = None,
                 annotations: Optional[Dict[str, Dict[str, str]]] = None) -> Optional[Dict[str, Any]]:
    """Compare the latest scan against a baseline. Returns None when no comparison is possible.

    Findings the tester marked as false positive are left out of every list.
    """
    if len(scans) < 2 or not has_web_data(scans[-1].get("results")):
        return None
    baseline = next((s for s in scans[:-1] if s.get("scan_id") == baseline_id), None) \
        if baseline_id else default_baseline(scans)
    if not baseline or not has_web_data(baseline.get("results")):
        return None
    annotations = annotations or {}
    keep = lambda items: split_by_status(items, annotations)[0]  # noqa: E731
    diff = compare_findings(keep(merged_web_findings(baseline["results"])),
                            keep(merged_web_findings(scans[-1]["results"])))
    return {"baseline": baseline, "current": scans[-1], **diff}
