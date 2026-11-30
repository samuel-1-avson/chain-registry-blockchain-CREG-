import { useState } from "react";
import {
  desktopApi,
  type AgentConfigRevision,
  type AiConfigCheckReportV1,
  type ProviderProbeReportV1,
} from "../api/tauri";
import {
  applyLoaded,
  applySaved,
  compareAgentRevision,
  editDraft,
  isConflictError,
  isDirty,
  saveGate,
  saveRequest,
  startNewFile,
  type AiEditorState,
} from "../model/aiEditor.ts";

function shortRev(rev: string | null | undefined): string {
  return rev ? `${rev.slice(0, 12)}…` : "—";
}

export function AiConfigView({
  aiConfigPath,
  setAiConfigPath,
  operatorKeyFile,
  editor,
  setEditor,
}: {
  aiConfigPath: string;
  setAiConfigPath: (p: string) => void;
  operatorKeyFile: string;
  editor: AiEditorState;
  setEditor: (s: AiEditorState) => void;
}) {
  const [checkReport, setCheckReport] = useState<AiConfigCheckReportV1 | null>(null);
  const [probeReport, setProbeReport] = useState<ProviderProbeReportV1 | null>(null);
  const [agentRev, setAgentRev] = useState<AgentConfigRevision | null>(null);
  const [agentError, setAgentError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [conflict, setConflict] = useState(false);
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const [busy, setBusy] = useState(false);

  const dirty = isDirty(editor);
  const gate = saveGate(editor, aiConfigPath);
  const base = editor.base;
  const editable = Boolean(base && (base.exists || editor.creatingNew));

  const clearMessages = () => {
    setErrorMsg(null);
    setStatusMsg(null);
    setConflict(false);
  };

  const load = async () => {
    setConfirmDiscard(false);
    setBusy(true);
    clearMessages();
    try {
      const doc = await desktopApi.loadAiConfig(aiConfigPath);
      setEditor(applyLoaded(editor, doc));
      setCheckReport(doc.report);
      setStatusMsg(
        doc.exists
          ? `Loaded revision ${shortRev(doc.revision)} from disk.`
          : "No file exists at this path. Choose Create new file to start one.",
      );
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  };

  const requestLoad = () => {
    if (dirty) setConfirmDiscard(true);
    else void load();
  };

  const validateDraft = async () => {
    setBusy(true);
    clearMessages();
    try {
      const rep = await desktopApi.checkAiConfig(aiConfigPath || undefined, editor.draft);
      setCheckReport(rep);
      setStatusMsg(rep.ok ? "Draft validation passed (not saved)." : "Draft validation found blocking errors.");
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  };

  const save = async () => {
    const req = saveRequest(editor);
    if (!gate.ok || !req || !base) return;
    setBusy(true);
    clearMessages();
    try {
      const doc = await desktopApi.saveAiConfig(base.path, editor.draft, req.expectedRevision, req.createNew);
      setEditor(applySaved(editor, doc));
      setCheckReport(doc.report);
      setStatusMsg(
        `Saved revision ${shortRev(doc.revision)}. The running agent keeps its loaded configuration until it restarts.`,
      );
    } catch (err) {
      const message = String(err);
      setErrorMsg(message);
      setConflict(isConflictError(message));
    } finally {
      setBusy(false);
    }
  };

  const checkAgent = async () => {
    setBusy(true);
    setAgentError(null);
    try {
      setAgentRev(await desktopApi.getAgentConfigRevision(operatorKeyFile || undefined));
    } catch (err) {
      setAgentRev(null);
      setAgentError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const probeProviders = async () => {
    setBusy(true);
    clearMessages();
    try {
      setProbeReport(await desktopApi.probeAiProviders(operatorKeyFile || undefined));
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  };

  const comparison = compareAgentRevision(agentRev, agentError, base);

  return (
    <div className="panel-stack">
      <section className="card" aria-labelledby="ai-config-heading">
        <div className="card-header">
          <div>
            <h2 id="ai-config-heading">AI Provider Config (`validator-ai.toml`)</h2>
            <p className="muted">
              Validates SSRF URL policy, budgets, model-family diversity, and <code>env:/file:/vault:</code> secret refs without exposing secrets.
            </p>
          </div>
        </div>

        <div className="toolbar">
          <label className="sr-only" htmlFor="ai-config-path">Path to validator-ai.toml</label>
          <input
            id="ai-config-path"
            type="text"
            className="input grow mono"
            value={aiConfigPath}
            onChange={(e) => setAiConfigPath(e.target.value)}
            placeholder="Absolute path to validator-ai.toml"
          />
          <button type="button" className="btn" disabled={busy || !aiConfigPath.trim()} onClick={requestLoad}>
            Load file
          </button>
          <button
            type="button"
            className="btn"
            disabled={busy || !base || base.exists || editor.creatingNew || aiConfigPath.trim() !== base.path}
            onClick={() => setEditor(startNewFile(editor))}
          >
            Create new file
          </button>
          <button type="button" className="btn" disabled={busy || !editable} onClick={validateDraft}>
            Validate draft
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy || !gate.ok}
            title={gate.reason ?? undefined}
            onClick={save}
          >
            {base && !base.exists ? "Validate & create" : "Validate & save"}
          </button>
        </div>

        <div className="meta-strip small" role="status">
          {base ? (
            base.exists ? (
              <span>
                Editing <code className="mono">{base.path}</code> · loaded revision <code className="mono">{shortRev(base.revision)}</code>
              </span>
            ) : (
              <span>
                No file at <code className="mono">{base.path}</code>
                {editor.creatingNew ? " · new file from the starter template" : ""}
              </span>
            )
          ) : (
            <span>Not loaded. Load the file before editing so an existing configuration is never replaced unseen.</span>
          )}
          {dirty && <span className="pill pill-warn">Unsaved changes</span>}
          {!gate.ok && gate.reason && base && <span className="muted">{gate.reason}</span>}
        </div>

        {confirmDiscard && (
          <div className="alert alert-warn" role="alertdialog" aria-labelledby="discard-title">
            <strong id="discard-title">Discard unsaved changes?</strong> Loading replaces the draft with the file on disk.
            <div className="toolbar" style={{ marginTop: 8 }}>
              <button type="button" className="btn btn-danger" onClick={() => void load()}>Discard and load</button>
              <button type="button" className="btn" onClick={() => setConfirmDiscard(false)}>Keep editing</button>
            </div>
          </div>
        )}

        <label className="sr-only" htmlFor="ai-config-text">validator-ai.toml contents</label>
        <textarea
          id="ai-config-text"
          className="code-editor mono"
          rows={14}
          value={editor.draft}
          readOnly={!editable}
          aria-readonly={!editable}
          onChange={(e) => setEditor(editDraft(editor, e.target.value))}
          spellCheck={false}
          placeholder={editable ? "" : "Load the file to edit it."}
        />

        {statusMsg && <div className="alert alert-ok">{statusMsg}</div>}
        {errorMsg && (
          <div className="alert alert-err" role="alert">
            {errorMsg}
            {conflict && (
              <div className="toolbar" style={{ marginTop: 8 }}>
                <button type="button" className="btn" onClick={() => setConfirmDiscard(true)}>
                  Reload from disk…
                </button>
                <span className="small">Your draft stays in the editor until you reload.</span>
              </div>
            )}
          </div>
        )}

        {checkReport && (
          <div className="panel-stack" style={{ marginTop: 12 }}>
            <div className="meta-strip">
              <span className={`pill ${checkReport.ok ? "pill-ok" : "pill-err"}`}>
                {checkReport.ok ? "CHECK PASS" : "CHECK FAIL"}
              </span>
              <span>Mode: <strong>{checkReport.mode}</strong></span>
              <span>Model families: <strong>{checkReport.distinct_model_families}</strong></span>
            </div>
            {checkReport.diversity_advisory && (
              <div className="alert alert-warn">{checkReport.diversity_advisory}</div>
            )}
            {checkReport.errors.length > 0 && (
              <div className="alert alert-err">
                {checkReport.errors.map((e, i) => <div key={i}>{e}</div>)}
              </div>
            )}
            {checkReport.providers.length > 0 && (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Provider</th>
                      <th>Kind</th>
                      <th>Model / Family</th>
                      <th>Endpoint Class</th>
                      <th>Secret Ref</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {checkReport.providers.map((p) => (
                      <tr key={p.name}>
                        <td className="mono">{p.name}</td>
                        <td>{p.kind}</td>
                        <td className="mono">{p.model} ({p.model_family})</td>
                        <td>{p.endpoint_class ?? "invalid"}</td>
                        <td>{p.secret_scheme ?? "none"}</td>
                        <td>
                          <span className={`pill ${p.url_ok && p.secret_ok && p.issues.length === 0 ? "pill-ok" : "pill-err"}`}>
                            {p.url_ok && p.secret_ok && p.issues.length === 0 ? "ok" : p.issues.join("; ")}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </section>

      <section className="card" aria-labelledby="agent-heading">
        <div className="card-header">
          <div>
            <h2 id="agent-heading">Running Zone 4 agent</h2>
            <p className="muted">
              The agent reads its configuration once at startup. Saving a file does not change the running agent until it restarts.
            </p>
          </div>
          <div className="toolbar">
            <button type="button" className="btn" disabled={busy} onClick={checkAgent}>
              Check loaded revision
            </button>
            <button type="button" className="btn btn-primary" disabled={busy} onClick={probeProviders}>
              Probe running providers
            </button>
          </div>
        </div>
        <div className="small" role="status">
          {comparison.kind === "matches" && (
            <span className="text-ok">The running agent loaded revision {shortRev(comparison.revision)}, the same as this file.</span>
          )}
          {comparison.kind === "differs" && (
            <span className="text-warn">
              The running agent loaded {shortRev(comparison.running)}; this file is {shortRev(comparison.saved)}. To apply it, restart Zone 4:
              stop and start the native supervisor in Zones &amp; Runtime, or restart the <code>creg-agent-runner</code> Compose service.
            </span>
          )}
          {comparison.kind === "other_file" && (
            <span className="text-warn">
              The running agent loaded <code className="mono">{comparison.runningPath}</code>, not <code className="mono">{comparison.editorPath}</code>
              {comparison.sameContent ? " (same content)." : " (different content)."}
            </span>
          )}
          {comparison.kind === "env_config" && (
            <span className="muted">The running agent was configured from environment variables (CREG_AI_CONFIG unset).</span>
          )}
          {comparison.kind === "not_reported" && (
            <span className="muted">This agent build does not report its loaded configuration revision.</span>
          )}
          {comparison.kind === "unknown" && <span className="muted">{comparison.reason}</span>}
        </div>

        {probeReport && (
          <div style={{ marginTop: 16 }}>
            <h3>Live provider probe (uses the agent's loaded configuration, not the draft)</h3>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Provider</th>
                    <th>Model</th>
                    <th>Endpoint</th>
                    <th>Latency</th>
                    <th>Tool JSON</th>
                    <th>Result</th>
                  </tr>
                </thead>
                <tbody>
                  {probeReport.providers.map((p) => (
                    <tr key={p.provider}>
                      <td className="mono">{p.provider}</td>
                      <td className="mono">{p.model} ({p.model_family})</td>
                      <td>{p.endpoint_class}</td>
                      <td>{p.latency_ms}ms</td>
                      <td>{p.valid_tool_json ? "valid" : "no"}</td>
                      <td>
                        <span className={`pill ${p.ok ? "pill-ok" : "pill-err"}`}>
                          {p.ok ? "ok" : p.error || "failed"}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
