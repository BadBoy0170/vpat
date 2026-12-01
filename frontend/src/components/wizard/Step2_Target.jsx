import { useState } from "react";
import "./Step2_Target.css";

export default function Step2_Target({ wizardData, updateData }) {
  // Store raw user typing so commas, spaces, and newlines are not stripped during typing
  const [rawText, setRawText] = useState(
    wizardData.rawTargetsInput !== undefined
      ? wizardData.rawTargetsInput
      : (wizardData.targets?.join("\n") || "")
  );

  const handleTargetChange = (e) => {
    const input = e.target.value;
    setRawText(input);

    // Split by comma, newline, or whitespace for multiple targets
    const targets = input
      .split(/[\r\n,\s]+/)
      .map((t) => t.trim())
      .filter((t) => t.length > 0);

    updateData({ targets, rawTargetsInput: input });
  };

  return (
    <div className="step-target">
      <h3>Where do you want to scan?</h3>
      <p className="step-subtitle">
        Enter a single target or multiple targets (separated by newlines, commas, or spaces)
      </p>

      <div className="target-input-section">
        <label>Target(s)</label>
        <textarea
          className="target-input"
          placeholder={`Examples:\n192.168.1.1\nexample.com\n10.0.0.1, 10.0.0.2, 10.0.0.3\n10.0.0.4 10.0.0.5`}
          value={rawText}
          onChange={handleTargetChange}
          rows="5"
        />
        <p className="target-hint">
          Supports: IP addresses, domain names, HTTP(S) URLs (comma, space, or newline separated)
        </p>
      </div>

      {wizardData.targets.length > 0 && (
        <div className="target-preview">
          <h4>
            📍 {wizardData.targets.length === 1 ? "1 target" : `${wizardData.targets.length} targets`}
          </h4>
          <div className="target-list">
            {wizardData.targets.map((target, i) => (
              <div key={i} className="target-item">
                <span className="target-icon">
                  {target.includes("://") ? "🌐" : /^\d/.test(target) ? "📡" : "🌍"}
                </span>
                <span className="target-text">{target}</span>
                <span className="target-idx">#{i + 1}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {wizardData.targets.length > 1 && (
        <div className="bulk-info">
          <span className="info-icon">ℹ️</span>
          <div>
            <strong>Bulk Scanning Mode</strong>
            <p>
              All {wizardData.targets.length} targets will be scanned with the same configuration.
            </p>
          </div>
        </div>
      )}
    </div>
  );
}
