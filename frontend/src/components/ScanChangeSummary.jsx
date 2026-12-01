import { useEffect, useState } from "react";

/** Shows what changed in a scan compared with the previous scan of the same target. */
export default function ScanChangeSummary({ projectId, scanId = null, onData = null, refreshKey = 0 }) {
  const [retest, setRetest] = useState(null);

  useEffect(() => {
    if (!projectId) return undefined;
    let active = true;
    const query = scanId ? `?current=${encodeURIComponent(scanId)}` : "";
    fetch(`/api/projects/${projectId}/retest${query}`)
      .then((r) => (r.ok ? r.json() : null))
      .then((body) => {
        if (!active) return;
        setRetest(body);
        if (onData) onData(body);
      })
      .catch(() => active && setRetest(null));
    return () => { active = false; };
  }, [projectId, scanId, refreshKey]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!retest) return null;

  if (!retest.available) {
    return (
      <div className="change-summary">
        {retest.scan_count > 1
          ? "No earlier scan with web testing to compare against."
          : "First scan of this target — re-scan later to see what changed."}
      </div>
    );
  }

  const { new: added, fixed, persisting } = retest;
  return (
    <div className="change-summary">
      <strong>Since the previous scan:</strong>
      <span className="change-new">{added.length} new</span>
      <span className="change-fixed">{fixed.length} fixed</span>
      <span className="change-open">{persisting.length} still open</span>
      {added.length > 0 && (
        <ul>
          {added.slice(0, 5).map((f) => (
            <li key={f.key}>🆕 <strong>{f.type}</strong> ({f.severity}) — {f.location || "—"}</li>
          ))}
          {added.length > 5 && <li>…and {added.length - 5} more</li>}
        </ul>
      )}
    </div>
  );
}
