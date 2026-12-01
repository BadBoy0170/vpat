import { useState } from "react";

/** Tester status, steps to reproduce and notes for one finding (saved per project). */
export default function FindingWorkflowPanel({ annotation, statuses, onSave }) {
  const [status, setStatus] = useState(annotation?.status || "Open");
  const [steps, setSteps] = useState(annotation?.steps || "");
  const [notes, setNotes] = useState(annotation?.notes || "");
  const [state, setState] = useState("idle");
  const [error, setError] = useState("");

  const save = async () => {
    setState("saving");
    setError("");
    try {
      await onSave({ status, steps, notes });
      setState("saved");
    } catch (err) {
      setError(err.message || "Could not save");
      setState("idle");
    }
  };

  const edit = (setter) => (event) => { setter(event.target.value); setState("idle"); };

  return (
    <div className="workflow-panel" onClick={(e) => e.stopPropagation()}>
      <div className="workflow-row">
        <label>
          <strong>Status</strong>
          <select value={status} onChange={edit(setStatus)}>
            {statuses.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </label>
        {status === "False Positive" && (
          <span className="evidence-hint">False positives are left out of the PDF (listed in an appendix).</span>
        )}
      </div>
      <label>
        <strong>Steps to reproduce</strong>
        <textarea rows={4} maxLength={5000} value={steps} onChange={edit(setSteps)}
          placeholder={"1. Open https://…\n2. Intercept the request in Burp\n3. Observe …"} />
      </label>
      <label>
        <strong>Tester notes</strong>
        <textarea rows={3} maxLength={3000} value={notes} onChange={edit(setNotes)}
          placeholder="Impact, business context, verification details…" />
      </label>
      <div className="workflow-row">
        <button type="button" className="evidence-btn" onClick={save} disabled={state === "saving"}>
          {state === "saving" ? "Saving…" : "Save"}
        </button>
        {state === "saved" && <span className="workflow-saved">Saved</span>}
        {error && <span className="evidence-error">{error}</span>}
      </div>
    </div>
  );
}
