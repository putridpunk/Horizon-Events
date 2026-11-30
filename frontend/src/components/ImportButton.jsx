import { useEffect, useRef, useState } from "react";
import { importLogs } from "../services/api.js";
import { SOURCES } from "../services/constants.js";
import Icon from "./ui/Icon.jsx";

const AUTO = "auto";
const SOURCE_LABELS = {
  linux_auth: "Linux auth log", linux_syslog: "Linux syslog", windows: "Windows events",
  application: "Application log", json: "JSON lines",
};

/** Import a log file you already have. Lives in the top bar, so it is available on every page. */
export default function ImportButton({ onDone }) {
  const [sourceType, setSourceType] = useState(AUTO);
  const [dragging, setDragging] = useState(false);
  const current = useRef({ busy: false, sourceType: AUTO });
  const [status, setStatus] = useState(null);
  const [busy, setBusy] = useState(false);
  const fileRef = useRef(null);

  current.current = { busy, sourceType };

  async function importFile(file) {
    if (!file) return;
    setBusy(true);
    setStatus(null);
    try {
      const r = await importLogs(file, sourceType);
      setStatus({
        ok: true, text: `${r.imported} imported, ${r.skipped} skipped, ${r.duplicates} duplicates, ${r.alerts_created} new alerts`,
        detected: sourceType === AUTO && r.source_type ? SOURCE_LABELS[r.source_type] ?? r.source_type : null,
      });
      onDone?.();
    } catch (err) {
      setStatus({ ok: false, text: err.message });
    } finally {
      setBusy(false);
      if (fileRef.current) fileRef.current.value = "";
    }
  }

  const onFile = (e) => importFile(e.target.files?.[0]);

  // A file dropped anywhere on the window is imported; the overlay says so while it is being dragged over.
  useEffect(() => {
    const hasFiles = (e) => Array.from(e.dataTransfer?.types ?? []).includes("Files");
    let depth = 0;
    const enter = (e) => { if (hasFiles(e)) { depth += 1; setDragging(true); } };
    const over = (e) => { if (hasFiles(e)) e.preventDefault(); };
    const leave = (e) => { if (hasFiles(e)) { depth = Math.max(0, depth - 1); if (depth === 0) setDragging(false); } };
    const drop = (e) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      depth = 0;
      setDragging(false);
      if (!current.current.busy) importFile(e.dataTransfer.files?.[0]);
    };
    window.addEventListener("dragenter", enter);
    window.addEventListener("dragover", over);
    window.addEventListener("dragleave", leave);
    window.addEventListener("drop", drop);
    return () => {
      window.removeEventListener("dragenter", enter);
      window.removeEventListener("dragover", over);
      window.removeEventListener("dragleave", leave);
      window.removeEventListener("drop", drop);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <div className="import">
      <select value={sourceType} onChange={(e) => setSourceType(e.target.value)} aria-label="Log source type">
        <option value={AUTO}>Detect automatically</option>
        {SOURCES.map((s) => <option key={s} value={s}>{SOURCE_LABELS[s] ?? s}</option>)}
      </select>
      <button className="primary" disabled={busy} onClick={() => fileRef.current?.click()}>
        <Icon name="upload" />
        {busy ? "Importing…" : "Import logs"}
      </button>
      <input ref={fileRef} type="file" hidden onChange={onFile} data-testid="import-file" />
      {dragging && (
        <div className="drop-overlay" role="presentation">
          <div>Drop a log file to import it</div>
          <div className="muted">Linux and Windows logs (including .evtx), JSON lines and application logs</div>
        </div>
      )}
      {status && (
        <div className={`import-message ${status.ok ? "" : "error"}`} role="status">
          <span>{status.text}</span>
          {status.detected && <span className="muted">Detected as <strong>{status.detected}</strong></span>}
          <button className="icon-button" aria-label="Dismiss" onClick={() => setStatus(null)}><Icon name="close" size={14} /></button>
        </div>
      )}
    </div>
  );
}
