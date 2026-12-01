import base64
import re
import zlib
from datetime import datetime

from reporter.pdf_reporter import generate_pdf


def _pdf_content(pdf):
    decoded_streams = []
    for stream in re.findall(rb"stream\n(.*?)endstream", pdf, re.S):
        content = stream.strip()
        try:
            content = base64.a85decode(content, adobe=True)
        except ValueError:
            pass
        try:
            content = zlib.decompress(content)
        except zlib.error:
            pass
        decoded_streams.append(content)
    return b"\n".join(decoded_streams)


def _project(results):
    return {
        "id": "project-test",
        "target": "example.test",
        "name": "Example",
        "created_at": datetime.now().isoformat(),
        "config": {},
        "results": results,
    }


def test_pdf_generates_with_web_findings_and_osint_cves():
    pdf = generate_pdf(_project({
        "web": {
            "findings": [{
                "type": "XSS",
                "severity": "High",
                "parameter": "q",
                "payload": "<script>",
                "evidence": "Reflected input",
            }],
            "total": 1,
        },
        "cve": {
            "sources_used": ["NVD"],
            "correlations": [{
                "source": "osint_domain",
                "keyword": "example.test",
                "cves": [{
                    "cve_id": "CVE-2024-0001",
                    "severity": "HIGH",
                    "score": 8.0,
                    "description": "Example vulnerability",
                }],
            }],
        },
    }))

    assert pdf.startswith(b"%PDF-")
    assert len(pdf) > 1000


def test_pdf_supports_legacy_cve_ids():
    pdf = generate_pdf(_project({
        "cve": {
            "correlations": [{
                "port": 443,
                "service": "https",
                "cves": [{
                    "id": "CVE-2020-1234",
                    "description": "Legacy CVE record",
                }],
            }],
        },
    }))

    assert pdf.startswith(b"%PDF-")
    assert len(pdf) > 1000


def test_pdf_shows_finding_location_header_and_evidence():
    pdf = generate_pdf(_project({
        "web_vulnerabilities": {
            "findings": [{
                "type": "Missing Security Header",
                "severity": "Medium",
                "url": "https://example.test/account",
                "header": "Strict-Transport-Security",
                "evidence": "Header not present",
            }]
        }
    }))
    content = _pdf_content(pdf)

    assert b"Location:" in content
    assert b"https://example.test/account" in content
    assert b"Strict-Transport-Security" in content
    assert b"Header not present" in content


def test_pdf_embeds_tester_screenshot_for_matching_finding():
    from io import BytesIO
    from PIL import Image
    from database.queries.evidence import finding_key

    finding = {
        "type": "Missing Security Header",
        "severity": "Medium",
        "url": "https://example.test/account",
        "header": "Strict-Transport-Security",
    }
    image = BytesIO()
    Image.new("RGB", (400, 200), "red").save(image, format="PNG")
    project = _project({"web_vulnerabilities": {"findings": [finding]}})
    project["evidence_files"] = {
        finding_key(finding): [{"caption": "No HSTS header", "mime": "image/png", "data": image.getvalue()}]
    }

    pdf = generate_pdf(project)

    assert b"/Subtype /Image" in pdf
    assert b"No HSTS header" in _pdf_content(pdf)


def test_pdf_full_report_features():
    from database.queries.evidence import finding_key

    sqli = {"type": "SQL Injection", "severity": "Critical", "url": "https://example.test/item",
            "parameter": "id", "payload": "' OR 1=1--", "evidence": "SQL syntax error"}
    header = {"type": "Missing Security Header", "severity": "Medium", "url": "https://example.test/",
              "evidence": "Header 'Strict-Transport-Security' not present"}
    noise = {"type": "Directory Listing Enabled", "severity": "Low", "url": "https://example.test/files"}
    old = {"type": "Missing CSRF Protection", "severity": "Medium", "url": "https://example.test/form"}
    project = _project({"web_vulnerabilities": {"findings": [sqli, header, noise]}})
    project["scans"] = [
        {"scan_id": "a", "timestamp": "2026-10-01T10:00:00", "results": {"web_vulnerabilities": {"findings": [header, old]}}},
        {"scan_id": "b", "timestamp": "2026-10-20T10:00:00", "results": project["results"]},
    ]
    project["baseline_scan_id"] = None
    project["report_meta"] = {"client_name": "Acme Corp", "tester_name": "A. Tester", "in_scope": "example.test"}
    project["annotations"] = {
        finding_key(sqli): {"status": "Confirmed", "steps": "1. Open /item?id=1\n2. Add a quote", "notes": "Reproduced twice"},
        finding_key(noise): {"status": "False Positive", "steps": "", "notes": "Intentional public folder"},
    }

    content = _pdf_content(generate_pdf(project))

    for expected in (b"Acme Corp", b"Table of Contents", b"Executive Summary", b"Scope", b"VAPT-001",
                     b"Steps to reproduce", b"Add a quote", b"Reproduced twice", b"Confirmed",
                     b"Retest Summary", b"Remediation Roadmap", b"Excluded as False Positives",
                     b"Intentional public folder"):
        assert expected in content, expected
    # the false positive is excluded from the main findings but listed only in the appendix
    assert content.count(b"Directory Listing Enabled") == 1
