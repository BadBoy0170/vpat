import { Fragment, useCallback, useEffect, useState } from "react";
import EvidencePanel from "./EvidencePanel";
import FindingWorkflowPanel from "./FindingWorkflowPanel";
import { findingKey } from "../utils/findingKey";
import SeverityBadge from "./SeverityBadge";
import { WebCharts } from "./ScanCharts";
import CollapsibleTable from "./CollapsibleTable";

const displayValue = (value, fallback = "—") => {
  if (value === null || value === undefined || value === "") return fallback;
  if (typeof value === "string" || typeof value === "number") return String(value);
  return JSON.stringify(value);
};

const truncate = (value, limit, fallback) => {
  const text = displayValue(value, fallback);
  return text.length > limit ? `${text.slice(0, limit)}…` : text;
};

export default function WebResults({ data, collapsibleTables = false, projectId = null, newKeys = null }) {
  const [expandedRows, setExpandedRows] = useState(new Set());
  const [screenshots, setScreenshots] = useState([]);
  const [annotations, setAnnotations] = useState({});
  const [statuses, setStatuses] = useState(["Open", "Confirmed", "False Positive", "Accepted Risk", "Fixed"]);

  const loadEvidence = useCallback(async () => {
    if (!projectId) return;
    const response = await fetch(`/api/projects/${projectId}/evidence`);
    if (response.ok) setScreenshots(await response.json());
  }, [projectId]);

  useEffect(() => {
    if (!projectId) return;
    fetch(`/api/projects/${projectId}/evidence`)
      .then((response) => (response.ok ? response.json() : []))
      .then(setScreenshots)
      .catch(() => {});
    fetch(`/api/projects/${projectId}/annotations`)
      .then((response) => (response.ok ? response.json() : null))
      .then((body) => {
        if (!body) return;
        setStatuses(body.statuses);
        setAnnotations(Object.fromEntries(body.findings.map((item) => [item.key, item])));
      })
      .catch(() => {});
  }, [projectId]);

  const saveAnnotation = async (key, patch) => {
    const response = await fetch(`/api/projects/${projectId}/annotations`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ finding_key: key, ...patch }),
    });
    if (!response.ok) {
      const body = await response.json().catch(() => ({}));
      throw new Error(body.detail || "Could not save");
    }
    setAnnotations((prev) => ({ ...prev, [key]: { ...prev[key], ...patch } }));
  };

  const addEvidence = async (key, caption, image) => {
    const response = await fetch(`/api/projects/${projectId}/evidence`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ finding_key: key, caption, image }),
    });
    if (!response.ok) {
      const body = await response.json().catch(() => ({}));
      throw new Error(body.detail || "Upload failed");
    }
    await loadEvidence();
  };

  const removeEvidence = async (evidenceId) => {
    await fetch(`/api/projects/${projectId}/evidence/${evidenceId}`, { method: "DELETE" });
    await loadEvidence();
  };

  if (!data) return null;
  const findings = Array.isArray(data.findings) ? data.findings.filter(Boolean) : [];

  const toggleRow = (idx) => {
    const newSet = new Set(expandedRows);
    if (newSet.has(idx)) newSet.delete(idx);
    else newSet.add(idx);
    setExpandedRows(newSet);
  };

  const FindingRow = ({ f, idx, isExpanded }) => {
    const parameter = f.parameter || f.parameter_name || f.param || f.field;
    const payload = f.payload || f.test_payload || f.payload_used || f.request_payload;
    const location = f.location || f.endpoint || f.url;
    const evidence = f.evidence || f.response_snippet || f.description;
    const cvssScore = Number(f.cvss_score);
    const complianceImpact = Array.isArray(f.compliance_impact)
      ? f.compliance_impact
      : f.compliance_impact ? [f.compliance_impact] : [];
    const remediationTips = Array.isArray(f.remediation_tips) ? f.remediation_tips : [];
    const annotation = annotations[findingKey(f)];
    const isFalsePositive = annotation?.status === "False Positive";

    return <>
      <tr
        key={`row-${idx}`}
        onClick={() => toggleRow(idx)}
        className={`finding-row${isExpanded ? " expanded" : ""}${isFalsePositive ? " false-positive" : ""}`}
        aria-expanded={isExpanded}
      >
        <td>
          {newKeys?.has(findingKey(f)) && <span className="new-badge">NEW</span>}
          {annotation?.finding_id && <span className="finding-id">{annotation.finding_id}</span>}
          {displayValue(f.type)}
          {annotation && annotation.status !== "Open" && (
            <span className={`status-chip status-${annotation.status.toLowerCase().replace(/\s+/g, "-")}`}>
              {annotation.status}
            </span>
          )}
        </td>
        <td><SeverityBadge severity={f.severity} /></td>
        <td><code>{displayValue(parameter, "Not captured")}</code></td>
        <td><code title={displayValue(payload, "Not captured")}>{truncate(payload, 30, "Not captured")}</code></td>
        <td title={displayValue(evidence)}>{truncate(evidence, 40)}</td>
        <td style={{ maxWidth: 260, wordBreak: "break-all", fontSize: ".8rem" }}>
          {displayValue(location)}
          <div style={{ fontSize: "0.7rem", color: "var(--muted)", marginTop: "0.25rem" }}>
            {f.cwe_id && `${f.cwe_id} • `}
            {Number.isFinite(cvssScore) && cvssScore > 0 && `CVSS: ${cvssScore.toFixed(1)}/10`}
          </div>
        </td>
      </tr>
      {isExpanded && (
        <tr key={`details-${idx}`} className="finding-details-row">
          <td colSpan="6" style={{ padding: "1rem" }}>
            <div className="finding-detail-grid">
              <div className="finding-detail-field">
                <strong>Parameter</strong>
                <div className="finding-detail-value">{displayValue(parameter, "Not captured")}</div>
              </div>
              <div className="finding-detail-field">
                <strong>Payload</strong>
                <pre className="finding-detail-value">{displayValue(payload, "Not captured")}</pre>
              </div>
              <div className="finding-detail-field">
                <strong>Location</strong>
                <div className="finding-detail-value">{displayValue(location)}</div>
              </div>
              {f.method && (
                <div className="finding-detail-field">
                  <strong>Method</strong>
                  <div className="finding-detail-value">{f.method}</div>
                </div>
              )}
              {evidence && (
                <div className="finding-detail-field">
                  <strong>Evidence</strong>
                  <div className="finding-detail-value">{displayValue(evidence)}</div>
                </div>
              )}
              {projectId && (
                <div className="finding-detail-field finding-detail-wide">
                  <FindingWorkflowPanel
                    key={findingKey(f)}
                    annotation={annotation}
                    statuses={statuses}
                    onSave={(patch) => saveAnnotation(findingKey(f), patch)}
                  />
                </div>
              )}
              {projectId && (
                <div className="finding-detail-field finding-detail-wide">
                  <EvidencePanel
                    projectId={projectId}
                    items={screenshots.filter((e) => e.finding_key === findingKey(f))}
                    onAdd={(caption, image) => addEvidence(findingKey(f), caption, image)}
                    onDelete={removeEvidence}
                  />
                </div>
              )}
              {f.owasp_category && (
                <div className="finding-detail-field">
                  <strong>OWASP:</strong> {f.owasp_category}
                </div>
              )}
              {f.cwe_id && (
                <div className="finding-detail-field">
                  <strong>CWE-ID:</strong> {f.cwe_id}
                </div>
              )}
              {Number.isFinite(cvssScore) && cvssScore > 0 && (
                <div className="finding-detail-field">
                  <strong>CVSS v3.1:</strong> {cvssScore.toFixed(1)}/10.0
                </div>
              )}
              {complianceImpact.length > 0 && (
                <div className="finding-detail-field">
                  <strong>Compliance Impact:</strong> {complianceImpact.join(", ")}
                </div>
              )}
              {remediationTips.length > 0 && (
                <div className="finding-detail-field">
                  <strong>Remediation:</strong>
                  <ul>
                    {remediationTips.slice(0, 3).map((tip, i) => (
                      <li key={i}>{tip}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </td>
        </tr>
      )}
    </>;
  };

  return (
    <div className="section">
      <div className="section-header">
        <span>🕸️</span>
        <h2>Web Vulnerabilities</h2>
        <span className="badge-count">{findings.length} finding{findings.length !== 1 ? "s" : ""}</span>
      </div>

      {/* Charts */}
      <WebCharts data={data} />

      {findings.length === 0 ? (
        <p className="none-msg">No web vulnerabilities detected.</p>
      ) : collapsibleTables ? (
        <CollapsibleTable title="Findings" countLabel={`${findings.length} row${findings.length !== 1 ? "s" : ""}`}>
          <div className="tbl-wrap">
            <table>
              <thead>
                <tr><th>Type</th><th>Severity</th><th>Parameter</th><th>Payload</th><th>Evidence</th><th>Location</th></tr>
              </thead>
              <tbody>
                {findings.map((f, i) => (
                  <Fragment key={i}>{FindingRow({ f, idx: i, isExpanded: expandedRows.has(i) })}</Fragment>
                ))}
              </tbody>
            </table>
          </div>
        </CollapsibleTable>
      ) : (
        <div className="tbl-wrap">
          <table>
            <thead>
              <tr><th>Type</th><th>Severity</th><th>Parameter</th><th>Payload</th><th>Evidence</th><th>Location</th></tr>
            </thead>
            <tbody>
              {findings.map((f, i) => (
                <Fragment key={i}>{FindingRow({ f, idx: i, isExpanded: expandedRows.has(i) })}</Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
