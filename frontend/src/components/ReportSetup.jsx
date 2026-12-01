import { useEffect, useState } from "react";
import { parseServerDate } from "../utils/serverDate";

const FIELDS = [
  ["client_name", "Client name"],
  ["tester_name", "Prepared by (tester)"],
  ["report_version", "Report version"],
  ["classification", "Classification (e.g. Confidential)"],
  ["test_start", "Test start date", "date"],
  ["test_end", "Test end date", "date"],
];
const AREAS = [
  ["in_scope", "In scope (defaults to the target)"],
  ["out_of_scope", "Out of scope"],
  ["methodology_notes", "Methodology notes"],
  ["limitations", "Limitations (a standard disclaimer is used if empty)"],
];

const formatDate = (value) => (value ? parseServerDate(value).toLocaleString() : "—");

function RetestList({ title, items }) {
  if (!items.length) return null;
  return (
    <div className="tbl-wrap">
      <h4>{title}</h4>
      <table>
        <thead><tr><th>ID</th><th>Finding</th><th>Severity</th><th>Location</th></tr></thead>
        <tbody>
          {items.map((item, i) => (
            <tr key={i}>
              <td>{item.finding_id || "—"}</td><td>{item.type}</td><td>{item.severity}</td>
              <td style={{ wordBreak: "break-all" }}>{item.location || "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Report details used on the PDF cover and scope pages, plus the retest comparison. */
export default function ReportSetup({ projectId }) {
  const [meta, setMeta] = useState(null);
  const [message, setMessage] = useState("");
  const [retest, setRetest] = useState(null);
  const [baseline, setBaseline] = useState("");

  useEffect(() => {
    fetch(`/api/projects/${projectId}/report-meta`)
      .then((r) => (r.ok ? r.json() : null))
      .then(setMeta)
      .catch(() => setMeta(null));
  }, [projectId]);

  useEffect(() => {
    const query = baseline ? `?baseline=${encodeURIComponent(baseline)}` : "";
    fetch(`/api/projects/${projectId}/retest${query}`)
      .then((r) => (r.ok ? r.json() : null))
      .then(setRetest)
      .catch(() => setRetest(null));
  }, [projectId, baseline]);

  const save = async () => {
    setMessage("Saving…");
    const response = await fetch(`/api/projects/${projectId}/report-meta`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(meta),
    });
    setMessage(response.ok ? "Saved. These details appear in the next PDF export." : "Could not save");
  };

  const update = (key) => (event) => { setMeta({ ...meta, [key]: event.target.value }); setMessage(""); };

  return (
    <div className="report-tab">
      <div className="section">
        <div className="section-header"><span>📝</span><h2>Report details</h2></div>
        {!meta ? <p className="none-msg">Loading…</p> : (
          <>
            <div className="report-form">
              {FIELDS.map(([key, label, type]) => (
                <label key={key}>{label}
                  <input type={type || "text"} value={meta[key] || ""} onChange={update(key)} />
                </label>
              ))}
              {AREAS.map(([key, label]) => (
                <label key={key} className="wide">{label}
                  <textarea rows={3} value={meta[key] || ""} onChange={update(key)} />
                </label>
              ))}
            </div>
            <div className="workflow-row" style={{ marginTop: ".75rem" }}>
              <button type="button" className="evidence-btn" onClick={save}>Save report details</button>
              <span className="workflow-saved">{message}</span>
            </div>
          </>
        )}
      </div>

      <div className="section">
        <div className="section-header"><span>🔁</span><h2>Retest comparison</h2></div>
        {!retest ? <p className="none-msg">Loading…</p> : !retest.available ? (
          <p className="none-msg">
            A comparison needs at least two scans of this target that both ran web testing.
            Re-scan after the client applies fixes to see what was fixed.
          </p>
        ) : (
          <>
            <label className="report-form" style={{ display: "block", marginBottom: ".75rem" }}>
              Compare latest scan ({formatDate(retest.current.timestamp)}) with:{" "}
              <select value={retest.baseline.scan_id} onChange={(e) => setBaseline(e.target.value)}>
                {retest.scans.map((s) => (
                  <option key={s.scan_id} value={s.scan_id}>{formatDate(s.timestamp)}</option>
                ))}
              </select>
            </label>
            <div className="retest-counts">
              <div className="retest-count" style={{ color: "#3fb950" }}><strong>{retest.fixed.length}</strong>Fixed</div>
              <div className="retest-count" style={{ color: "#d29922" }}><strong>{retest.persisting.length}</strong>Still open</div>
              <div className="retest-count" style={{ color: "#f85149" }}><strong>{retest.new.length}</strong>New</div>
            </div>
            <RetestList title="Fixed since baseline" items={retest.fixed} />
            <RetestList title="Still open" items={retest.persisting} />
            <RetestList title="New findings" items={retest.new} />
            <p className="evidence-hint">The PDF export compares against the most recent earlier scan that ran web testing.</p>
          </>
        )}
      </div>
    </div>
  );
}
