import { useState, useEffect } from "react";
import { useParams, Link } from "react-router-dom";
import ResultsDashboard from "../components/ResultsDashboard";
import { parseServerDate } from "../utils/serverDate";
import ReportSetup from "../components/ReportSetup";
import ScanChangeSummary from "../components/ScanChangeSummary";
import RiskHeatMap from "../components/RiskHeatMap";
import "../App-compliance.css";

function fmt(iso) {
  return parseServerDate(iso).toLocaleString(undefined, {
    month: "short", day: "numeric", year: "numeric",
    hour: "2-digit", minute: "2-digit",
  });
}

export default function ProjectDetailPage() {
  const { id } = useParams();
  const [project, setProject]   = useState(null);
  const [loading, setLoading]   = useState(true);
  const [error, setError]       = useState(null);
  const [pdfError, setPdfError] = useState("");
  const [exportingPDF, setExportingPDF] = useState(false);
  const [selectedScanIdx, setSelectedScanIdx] = useState(-1);  // -1 = latest
  const [newKeys, setNewKeys] = useState(null);
  const [activeTab, setActiveTab] = useState("results");  // "results", "heatmap" or "report"

  const loadProject = () =>
    fetch(`/api/projects/${id}`)
      .then((r) => { if (!r.ok) throw new Error("Not found"); return r.json(); })
      .then((data) => { setProject(data); setLoading(false); setSelectedScanIdx(-1); })
      .catch((e) => { setError(e.message); setLoading(false); });

  useEffect(() => { loadProject(); }, [id]); // eslint-disable-line react-hooks/exhaustive-deps

  // A scan may finish while this page is open in another tab; pick it up when the user returns.
  useEffect(() => {
    const onFocus = () => loadProject();
    window.addEventListener("focus", onFocus);
    return () => window.removeEventListener("focus", onFocus);
  }, [id]); // eslint-disable-line react-hooks/exhaustive-deps

  const exportPDF = async () => {
    setExportingPDF(true);
    setPdfError("");
    try {
      const response = await fetch(`/api/projects/${id}/pdf`);
      if (!response.ok) {
        let message = `PDF export failed (${response.status})`;
        if (response.headers.get("content-type")?.includes("application/json")) {
          const body = await response.json();
          message = body.detail || message;
        }
        throw new Error(message);
      }

      const blob = await response.blob();
      if (!blob.size) throw new Error("PDF export returned an empty file.");

      const slug = project.target.replace(/[^a-z0-9]/gi, "-");
      const downloadUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = downloadUrl;
      a.download = `vapt-${slug}-${id.slice(0, 8)}.pdf`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      window.setTimeout(() => URL.revokeObjectURL(downloadUrl), 1000);
    } catch (err) {
      setPdfError(err.message || "Unable to generate the PDF report.");
    } finally {
      setExportingPDF(false);
    }
  };

  if (loading) return <div className="main"><p className="none-msg">Loading…</p></div>;
  if (error)   return <div className="main"><p className="none-msg">Error: {error}</p></div>;

  const rawScans = project?.scans;
  const scans = Array.isArray(rawScans)
    ? rawScans
    : typeof rawScans === "string"
    ? (() => {
        try {
          return JSON.parse(rawScans);
        } catch {
          return [];
        }
      })()
    : [];
  const currentScan = (selectedScanIdx === -1 ? scans[scans.length - 1] : scans[selectedScanIdx]) || {};
  const cfg = currentScan?.config || project?.config || {};
  const results = currentScan?.results || project?.results || {};

  return (
    <div className="detail-page">
      {/* ── Header row ── */}
      <div className="detail-header">
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: ".75rem", flexWrap: "wrap" }}>
            <h2 className="detail-title">{project.name}</h2>
            <span className="badge-count">
              {scans.length > 1 ? `Latest scan ${fmt(scans[scans.length - 1]?.timestamp)} · ${scans.length} scans` : fmt(project.created_at)}
            </span>
          </div>
          <p className="detail-target">🎯 {project.target}</p>
          {scans.length > 1 && (
            <div className="detail-scan-selector">
              <label>📋 Scan History:</label>
              <select value={selectedScanIdx} onChange={(e) => setSelectedScanIdx(parseInt(e.target.value))}>
                <option value={-1}>Latest ({fmt(scans[scans.length - 1]?.timestamp)})</option>
                {scans.map((scan, idx) => (
                  <option key={idx} value={idx}>
                    Scan #{scans.length - idx} — {fmt(scan.timestamp)} ({scan.scan_type})
                  </option>
                ))}
              </select>
            </div>
          )}
          <div className="detail-config">
            {cfg.full_scan && <span className="cfg-tag">⚡ Full Scan</span>}
            {cfg.recon     && <span className="cfg-tag">🔍 Recon</span>}
            {cfg.ports     && <span className="cfg-tag">🚪 Ports ({cfg.port_range})</span>}
            {cfg.version_detect && <span className="cfg-tag">🔬 Version Detection</span>}
            {cfg.cve       && <span className="cfg-tag">🐛 CVE</span>}
            {cfg.web       && <span className="cfg-tag">🕸️ Web (depth {cfg.web_depth})</span>}
          </div>
        </div>
        <div className="detail-actions">
          <button className="btn-export" onClick={exportPDF} disabled={exportingPDF}>
            {exportingPDF ? "Generating..." : "⬇ Export PDF"}
          </button>
          <Link to="/" className="btn-rescan"
            state={{ config: cfg }}>↺ Re-scan</Link>
          <Link to="/projects" className="btn-outline">← Back</Link>
        </div>
      </div>
      {pdfError && <p role="alert" className="none-msg">PDF export failed: {pdfError}</p>}

      {/* Tab Navigation */}
      <div className="tab-navigation" style={{ borderBottom: "2px solid #e5e7eb", marginTop: "24px" }}>
        <button
          className={`tab-button ${activeTab === "results" ? "active" : ""}`}
          onClick={() => setActiveTab("results")}
          style={{
            padding: "12px 24px",
            border: "none",
            background: activeTab === "results" ? "#3b82f6" : "transparent",
            color: activeTab === "results" ? "white" : "#6b7280",
            cursor: "pointer",
            fontWeight: activeTab === "results" ? "600" : "500",
            fontSize: "14px",
            borderRadius: "6px 6px 0 0",
            marginRight: "8px"
          }}
        >
          📊 Scan Results
        </button>
        <button
          className={`tab-button ${activeTab === "heatmap" ? "active" : ""}`}
          onClick={() => setActiveTab("heatmap")}
          style={{
            padding: "12px 24px",
            border: "none",
            background: activeTab === "heatmap" ? "#3b82f6" : "transparent",
            color: activeTab === "heatmap" ? "white" : "#6b7280",
            cursor: "pointer",
            fontWeight: activeTab === "heatmap" ? "600" : "500",
            fontSize: "14px",
            borderRadius: "6px 6px 0 0",
            marginRight: "8px"
          }}
        >
          🔥 Risk Heat Map
        </button>
        <button
          className={`tab-button ${activeTab === "report" ? "active" : ""}`}
          onClick={() => setActiveTab("report")}
          style={{
            padding: "12px 24px",
            border: "none",
            background: activeTab === "report" ? "#3b82f6" : "transparent",
            color: activeTab === "report" ? "white" : "#6b7280",
            cursor: "pointer",
            fontWeight: activeTab === "report" ? "600" : "500",
            fontSize: "14px",
            borderRadius: "6px 6px 0 0",
            marginRight: "8px"
          }}
        >
          📝 Report &amp; Retest
        </button>
      </div>

      {/* Tab Content */}
      <div style={{ marginTop: "0" }}>
        {activeTab === "results" && (
          <>
            <ScanChangeSummary
              projectId={id}
              scanId={currentScan?.scan_id}
              onData={(body) => setNewKeys(body?.available ? new Set(body.new.map((f) => f.key)) : null)}
            />
            <ResultsDashboard results={results} collapsibleTables projectId={id} newKeys={newKeys} />
          </>
        )}
        {activeTab === "heatmap" && <RiskHeatMap projectId={id} />}
        {activeTab === "report" && <ReportSetup projectId={id} />}
      </div>
    </div>
  );
}
