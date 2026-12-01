from reporter.report_data import (
    build_retest, index_findings, overall_risk, remediation_for, remediation_roadmap, split_by_status,
)
from database.queries.evidence import finding_key

HEADER = {"type": "Missing Security Header", "severity": "Medium", "url": "https://t.test/", "header": "HSTS"}
LISTING = {"type": "Directory Listing Enabled", "severity": "Low", "url": "https://t.test/files"}
SQLI = {"type": "SQL Injection", "severity": "Critical", "url": "https://t.test/a", "parameter": "id", "cvss_score": 9.8}


def test_ids_follow_severity_and_are_unique_per_finding():
    entries, ids = index_findings([LISTING, HEADER, SQLI, dict(LISTING)])
    assert [e["id"] for e in entries] == ["VAPT-001", "VAPT-002", "VAPT-003"]
    assert ids[finding_key(SQLI)] == "VAPT-001"
    assert ids[finding_key(LISTING)] == "VAPT-003"


def test_false_positives_are_split_out():
    annotations = {finding_key(HEADER): {"status": "False Positive"}}
    reportable, false_positives = split_by_status([HEADER, LISTING], annotations)
    assert reportable == [LISTING] and false_positives == [HEADER]


def test_overall_risk_uses_worst_severity():
    assert overall_risk([LISTING, SQLI]) == "Critical"
    assert overall_risk([LISTING]) == "Low"
    assert overall_risk([]) == "None identified"


def test_roadmap_groups_by_type_and_priority():
    _, ids = index_findings([SQLI, HEADER, LISTING, dict(LISTING, url="https://t.test/images")])
    roadmap = remediation_roadmap([SQLI, HEADER, LISTING, dict(LISTING, url="https://t.test/images")], ids)
    assert [r["priority"] for r in roadmap] == ["Immediate", "Short term", "Planned"]
    assert roadmap[2]["count"] == 2
    assert "directory" in roadmap[2]["action"].lower()


def test_remediation_prefers_scanner_text():
    assert remediation_for({"type": "X", "remediation_tips": ["Do A", "Do B"]}) == "Do A; Do B"


def test_retest_reports_new_persisting_and_fixed():
    scans = [
        {"scan_id": "1", "results": {"web_vulnerabilities": {"findings": [HEADER, LISTING]}}},
        {"scan_id": "2", "results": {"ports": {}}},
        {"scan_id": "3", "results": {"web_vulnerabilities": {"findings": [LISTING, SQLI]}}},
    ]
    retest = build_retest(scans)
    assert retest["baseline"]["scan_id"] == "1"  # skips the scan that had no web data
    assert retest["fixed"] == [HEADER]
    assert retest["persisting"] == [LISTING]
    assert retest["new"] == [SQLI]


def test_retest_unavailable_without_web_data_in_latest_scan():
    scans = [{"scan_id": "1", "results": {"web": {"findings": [HEADER]}}}, {"scan_id": "2", "results": {}}]
    assert build_retest(scans) is None
