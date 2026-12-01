import ReconResults from "./ReconResults";
import PortResults from "./PortResults";
import CVEResults from "./CVEResults";
import WebResults from "./WebResults";
import ComplianceReport from "./ComplianceReport";

export default function ResultsDashboard({
  results,
  id = "results-content",
  collapsibleTables = false,
  projectId = null,
  newKeys = null,
}) {
  if (!results || !Object.keys(results).length) return null;

  // Merge web and web_vulnerabilities findings
  const basicWebFindings = results?.web?.findings || [];
  const comprehensiveFindings = results?.web_vulnerabilities?.findings || [];
  const allWebFindings = [...basicWebFindings, ...comprehensiveFindings]
    .map(f => Array.isArray(f) ? f[0] : f)
    .filter(Boolean);

  // Build a merged web data object for WebResults component
  const mergedWebData = {
    ...(results?.web || {}),
    findings: allWebFindings,
    total: allWebFindings.length,
  };

  // Web findings count for summary card
  const webFindingsCount = allWebFindings.length
    || results?.web_vulnerabilities?.total_findings
    || results?.web?.total
    || 0;

  return (
    <div id={id}>
      <div className="summary-cards">
        <div className="card">
          <div className="num">{results?.recon?.subdomains?.length ?? "—"}</div>
          <div className="lbl">Subdomains</div>
        </div>
        <div className="card">
          <div className="num">{results?.ports?.open_ports?.length ?? "—"}</div>
          <div className="lbl">Open Ports</div>
        </div>
        <div className="card">
          <div className="num">{results?.cve?.total_cves ?? "—"}</div>
          <div className="lbl">CVEs</div>
        </div>
        <div className="card">
          <div className="num">{webFindingsCount || "—"}</div>
          <div className="lbl">Web Findings</div>
        </div>
      </div>

      {/* Compliance Report (appears before detailed results) */}
      {allWebFindings.length > 0 && (
        <div className="section-wrapper">
          <h2 style={{ marginTop: "2rem", marginBottom: "1rem" }}>🛡️ Compliance & Standards</h2>
          <ComplianceReport findings={allWebFindings} />
        </div>
      )}

      <ReconResults data={results.recon} collapsibleTables={collapsibleTables} />
      <PortResults  data={results.ports} collapsibleTables={collapsibleTables} />
      <CVEResults   data={results.cve} collapsibleTables={collapsibleTables} />
      <WebResults   data={mergedWebData} collapsibleTables={collapsibleTables} projectId={projectId} newKeys={newKeys} />
    </div>
  );
}

