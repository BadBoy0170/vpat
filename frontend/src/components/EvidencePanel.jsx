import { useState } from "react";

const readAsDataUrl = (file) =>
  new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(new Error("Could not read the image"));
    reader.readAsDataURL(file);
  });

/** Lets a tester attach screenshots to a finding; they are embedded in the PDF report. */
export default function EvidencePanel({ projectId, items, onAdd, onDelete }) {
  const [caption, setCaption] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const upload = async (file) => {
    if (!file) return;
    setBusy(true);
    setError("");
    try {
      await onAdd(caption, await readAsDataUrl(file));
      setCaption("");
    } catch (err) {
      setError(err.message || "Upload failed");
    } finally {
      setBusy(false);
    }
  };

  const handlePaste = (event) => {
    const item = Array.from(event.clipboardData?.items || []).find((i) => i.type.startsWith("image/"));
    if (item) {
      event.preventDefault();
      upload(item.getAsFile());
    }
  };

  return (
    <div className="evidence-panel" onClick={(e) => e.stopPropagation()}>
      <strong>Screenshot evidence</strong>
      <div className="evidence-hint">
        Capture the issue (for example the response headers in your browser DevTools), then choose the file
        or click the box below and paste with Ctrl/Cmd+V. PNG or JPEG, up to 5 MB.
      </div>
      <div className="evidence-controls">
        <input
          type="text"
          placeholder="Caption (optional), e.g. Response without Strict-Transport-Security"
          value={caption}
          maxLength={300}
          onChange={(e) => setCaption(e.target.value)}
        />
        <label className="evidence-btn">
          {busy ? "Uploading…" : "Choose image"}
          <input
            type="file"
            accept="image/png,image/jpeg"
            hidden
            disabled={busy}
            onChange={(e) => { upload(e.target.files[0]); e.target.value = ""; }}
          />
        </label>
      </div>
      <div className="evidence-paste" tabIndex={0} onPaste={handlePaste}>
        Click here and paste a screenshot
      </div>
      {error && <div className="evidence-error">{error}</div>}
      {items.length > 0 && (
        <div className="evidence-list">
          {items.map((item) => (
            <figure key={item.id} className="evidence-item">
              <img src={`/api/projects/${projectId}/evidence/${item.id}/image`} alt={item.caption || "Screenshot evidence"} />
              <figcaption>
                {item.caption || "Screenshot"}
                <button type="button" onClick={() => onDelete(item.id)}>Remove</button>
              </figcaption>
            </figure>
          ))}
        </div>
      )}
    </div>
  );
}
