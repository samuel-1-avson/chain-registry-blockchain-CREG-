import { useCallback, useEffect, useRef, useState } from "react";
import {
  desktopApi,
  isTauriRuntime,
  type DesktopDoctorReport,
  type EnvironmentInfo,
  type R7AdmissionRow,
  type R7RuntimeStatus,
  type RuntimeMode,
  type RuntimeStatus,
} from "./api/tauri";
import { applyEvent, applyStatus, initialSseView, stateLabel, type SseView } from "./model/sseModel.ts";
import { ZonesView } from "./views/ZonesView";
import { AiConfigView } from "./views/AiConfigView";
import { LogsStreamView, type LogTarget } from "./views/LogsStreamView";
import { EvidenceView } from "./views/EvidenceView";
import { AdmissionCell } from "./components/AdmissionCell";
import { CandidatePanel } from "./components/CandidatePanel";
import { AboutPanel } from "./components/AboutPanel";
import { formatAge } from "./model/admission.ts";
import { draftMatches, type SelectedTarget, type TargetDraft } from "./model/runtimeTarget.ts";
import { initialAiEditor, isDirty, type AiEditorState } from "./model/aiEditor.ts";

type TabId = "zones" | "ai" | "logs" | "evidence" | "settings";

const PUBLIC_R7_URL = "https://api.testnet.cregnet.dev";
const HEALTH_POLL_MS = 15_000;
const ADMISSION_POLL_MS = 60_000;
const NODE_URL_SETTING = "creg.node-http-url";

function savedNodeUrl(): string {
  try {
    return window.localStorage.getItem(NODE_URL_SETTING) || PUBLIC_R7_URL;
  } catch {
    return PUBLIC_R7_URL;
  }
}

function rememberNodeUrl(url: string) {
  try {
    const endpoint = new URL(url);
    if (endpoint.username || endpoint.password || endpoint.search || endpoint.hash) return;
    window.localStorage.setItem(NODE_URL_SETTING, url);
  } catch {
    // The endpoint can still be used for this session.
  }
}

function r7NodeLabel(node: R7RuntimeStatus): string {
  if (node.health) {
    return node.health.is_validator ? "Validator reachable" : "Observer reachable";
  }
  switch (node.container_state) {
    case "running": return "R7 API unverified";
    case "created": return "Created";
    case "restarting": return "Restarting";
    case "paused": return "Paused";
    default: return "Stopped";
  }
}

export function App() {
  const [tab, setTab] = useState<TabId>("zones");
  const [env, setEnv] = useState<EnvironmentInfo | null>(null);
  const [mode, setMode] = useState<RuntimeMode>("docker_compose");
  const [composeFile, setComposeFile] = useState("");
  const [supervisorBinary, setSupervisorBinary] = useState("");
  const [operatorKeyFile, setOperatorKeyFile] = useState("");
  const [aiConfigPath, setAiConfigPath] = useState("");
  const [nodeUrl, setNodeUrl] = useState(savedNodeUrl);
  const [indexerUrl, setIndexerUrl] = useState("http://127.0.0.1:8090");
  const [sseUrl, setSseUrl] = useState("http://127.0.0.1:8090/v1/index/events");
  const [runtimeStatus, setRuntimeStatus] = useState<RuntimeStatus | null>(null);
  const [selectedTarget, setSelectedTarget] = useState<SelectedTarget | null>(null);
  // The AI editor draft lives here so switching tabs never discards it.
  const [aiEditor, setAiEditor] = useState<AiEditorState>(initialAiEditor);
  const [logTarget, setLogTarget] = useState<LogTarget | null>(null);
  const [r7Runtimes, setR7Runtimes] = useState<R7RuntimeStatus[] | null>(null);
  const [r7Error, setR7Error] = useState<string | null>(null);
  const r7CheckInFlight = useRef(false);
  const [doctor, setDoctor] = useState<DesktopDoctorReport | null>(null);
  const [overview, setOverview] = useState<string | null>(null);
  const [sseView, setSseView] = useState<SseView>(initialSseView);
  const [admissionRows, setAdmissionRows] = useState<Record<string, R7AdmissionRow>>({});
  const [admissionError, setAdmissionError] = useState<string | null>(null);
  const admissionInFlight = useRef(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [onboardingStatus, setOnboardingStatus] = useState<string | null>(null);
  const [preflightResult, setPreflightResult] = useState<{ text: string; failed: boolean } | null>(null);
  const [envError, setEnvError] = useState<string | null>(null);

  const [r7UpdatedAt, setR7UpdatedAt] = useState<number | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const refreshR7 = useCallback(async () => {
    if (!isTauriRuntime() || r7CheckInFlight.current) return;
    r7CheckInFlight.current = true;
    try {
      setR7Runtimes(await desktopApi.getR7RuntimeStatus());
      setR7UpdatedAt(Date.now());
      setR7Error(null);
    } catch (error) {
      // Keep the last good snapshot; its age and this error make it visibly stale.
      setR7Error(String(error));
    } finally {
      r7CheckInFlight.current = false;
    }
  }, []);

  useEffect(() => {
    if (!isTauriRuntime()) return;
    void refreshR7();
    const timer = window.setInterval(refreshR7, HEALTH_POLL_MS);
    return () => window.clearInterval(timer);
  }, [refreshR7]);

  // Admission queries the public observer too, so it runs on a slower cadence
  // and never delays the local health view (audit finding 10).
  const refreshAdmission = useCallback(async () => {
    if (!isTauriRuntime() || admissionInFlight.current) return;
    admissionInFlight.current = true;
    try {
      const rows = await desktopApi.getR7Admission();
      setAdmissionRows((prev) => {
        const next = { ...prev };
        for (const row of rows) next[row.container_name] = row;
        return next;
      });
      setAdmissionError(null);
    } catch (error) {
      setAdmissionError(String(error));
    } finally {
      admissionInFlight.current = false;
    }
  }, []);

  useEffect(() => {
    if (!isTauriRuntime()) return;
    void refreshAdmission();
    const timer = window.setInterval(refreshAdmission, ADMISSION_POLL_MS);
    return () => window.clearInterval(timer);
  }, [refreshAdmission]);

  // Advance displayed ages without refetching.
  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 5000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!isTauriRuntime()) return;
    desktopApi
      .detectEnvironment()
      .then((info) => {
        setEnv(info);
        // Detected defaults only fill fields the operator has not edited yet.
        setComposeFile((prev) => prev || (info.compose_file ?? ""));
        setSupervisorBinary((prev) => prev || (info.supervisor_binary ?? ""));
        setOperatorKeyFile((prev) => prev || info.default_operator_key_file);
        setAiConfigPath((prev) => prev || info.default_ai_config_path);
      })
      .catch((err) => setEnvError(String(err)));

    const unlistenPromises = [
      desktopApi.onSseEvent((payload) => setSseView((v) => applyEvent(v, payload))),
      desktopApi.onSseState((status) => setSseView((v) => applyStatus(v, status))),
    ];
    // Pick up a connection that outlived a WebView reload.
    desktopApi
      .getSseStatus()
      .then((status) => setSseView((v) => applyStatus(v, status)))
      .catch(() => {});
    return () => {
      Promise.all(unlistenPromises).then((fns) => fns.forEach((fn) => fn()));
    };
  }, []);

  const refreshOverview = async () => {
    try {
      const node = await desktopApi.fetchNodeOverview(nodeUrl);
      const tip = node.tip_height == null ? "" : ` · Tip #${node.tip_height}`;
      if (node.ok) rememberNodeUrl(nodeUrl.trim());
      const chain = node.chain_id ? ` · ${node.chain_id}` : "";
      setOverview(`${node.status_text}${chain}${tip}`);
    } catch (err) {
      setOverview(String(err));
    }
  };

  const runningR7 = r7Runtimes?.filter((node) => node.container_state === "running") ?? [];
  const inactiveR7 = r7Runtimes?.filter((node) => node.container_state !== "running") ?? [];
  const verifiedR7 = runningR7.filter((node) => node.health && node.http_url);
  let r7Label = "Checking…";
  if (!isTauriRuntime()) r7Label = "Status unavailable";
  else if (r7Runtimes) {
    r7Label = `${runningR7.length} running · ${inactiveR7.length} inactive${r7Error ? " (stale)" : ""}`;
  } else if (r7Error) r7Label = "Status unavailable";

  const draft: TargetDraft = { mode, composeFile, supervisorBinary, operatorKeyFile };
  const logTargets: LogTarget[] = [
    ...(selectedTarget && draftMatches(selectedTarget, draft)
      ? [{ kind: "runtime" as const, id: selectedTarget.target.id, label: `Advanced runtime · ${selectedTarget.target.label}` }]
      : []),
    ...runningR7.map((node) => ({
      kind: "r7" as const,
      id: node.container_name,
      label: `R7 ${node.node_id} (${node.container_name})`,
    })),
  ];

  const showValidatorLogs = (node: R7RuntimeStatus) => {
    setLogTarget({ kind: "r7", id: node.container_name, label: `R7 ${node.node_id} (${node.container_name})` });
    setTab("logs");
  };

  const selectNode = (url: string) => {
    setNodeUrl(url);
    setOverview(null);
    rememberNodeUrl(url);
  };

  const runR91Preflight = async () => {
    setBusy("Checking R9.1 candidate prerequisites…");
    setPreflightResult(null);
    try {
      const report = await desktopApi.openValidatorOnboarding();
      if (!report) throw new Error("The CLI did not return a preflight report.");
      setPreflightResult({ text: report, failed: false });
    } catch (error) {
      setPreflightResult({ text: String(error), failed: true });
    } finally {
      setBusy(null);
    }
  };

  const openOnboarding = async (containerName: string) => {
    setBusy("Starting legacy R7 management…");
    setOnboardingStatus(null);
    try {
      await desktopApi.openValidatorOnboarding(containerName);
      setOnboardingStatus("The legacy R7 management session started. Check your browser. This does not enroll a validator on R9.1.");
    } catch (error) {
      setOnboardingStatus(String(error));
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-badge">CREG</div>
          <div>
            <strong>Validator Console</strong>
            <div className="small muted">4-Zone Operator Desktop</div>
          </div>
        </div>
        <nav className="nav">
          {(
            [
              ["zones", "Zones & Runtime"],
              ["ai", "AI Config & Probe"],
              ["logs", "Logs & SSE v2"],
              ["evidence", "Evidence & Queue"],
              ["settings", "Settings & Paths"],
            ] as Array<[TabId, string]>
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              className={`nav-btn ${tab === id ? "nav-btn-active" : ""}`}
              aria-current={tab === id ? "page" : undefined}
              onClick={() => setTab(id)}
            >
              {label}
              {id === "ai" && isDirty(aiEditor) && <span className="pill pill-warn small" style={{ marginLeft: 6 }}>unsaved</span>}
            </button>
          ))}
        </nav>
      </aside>

      <div className="workspace">
        <header className="topbar">
          <div className="meta-strip">
            <span role="status">
              R7 nodes <strong className={runningR7.length > 0 ? "text-ok" : "text-warn"}>{r7Label}</strong>
            </span>
            <span>
              SSE: <strong>{stateLabel(sseView.status)}</strong>
            </span>
            {busy && <span className="pill">{busy}</span>}
          </div>
          <div className="toolbar">
            <button type="button" className="btn" disabled={!isTauriRuntime()} onClick={refreshR7}>
              Refresh health
            </button>
            <button type="button" className="btn" disabled={!isTauriRuntime()} onClick={refreshAdmission}>
              Refresh admission
            </button>
          </div>
        </header>

        <main className="main">
          {envError && <div className="alert alert-warn">Environment detection failed: {envError}</div>}
          {!isTauriRuntime() && (
            <div className="alert alert-warn">
              Running outside the Tauri desktop shell (browser preview mode). IPC commands require launching via{" "}
              <code>npm.cmd run tauri:dev</code> or the compiled desktop binary.
            </div>
          )}

          {tab === "zones" && (
            <>
              <section className="card panel-stack">
                <h2>Join the R9.1 testnet</h2>
                <p>Run a read-only preflight to verify the signed chain spec, compare the public API’s reported network, and check this workstation. Starting a candidate requires a supported local Linux x86_64 host.</p>
                <p>Existing validators must approve your membership. Confirm any staking requirement with operators before using a wallet.</p>
                <div>
                  <button type="button" className="btn btn-primary" disabled={!isTauriRuntime() || Boolean(busy)} onClick={() => void runR91Preflight()}>
                    Run R9.1 candidate preflight
                  </button>
                </div>
                {preflightResult && (preflightResult.failed
                  ? <p className="alert alert-warn" role="alert">{preflightResult.text}</p>
                  : <pre role="status" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{preflightResult.text}</pre>)}
              </section>
              <CandidatePanel />
              <section className="card panel-stack">
                <h2>Legacy R7 local validators</h2>
                {r7Error && (
                  <div className="alert alert-warn">
                    Refresh failed: {r7Error}
                    {r7UpdatedAt != null && ` · showing the snapshot from ${formatAge(nowMs - r7UpdatedAt)}`}
                  </div>
                )}
                {onboardingStatus && <p role="status">{onboardingStatus}</p>}
                {admissionError && <div className="alert alert-warn">Admission refresh failed: {admissionError}</div>}
                {runningR7.length > 0 && (
                  <div className="table-wrap">
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Local R7 node</th>
                        <th>API</th>
                        <th>Block sync</th>
                        <th>Peers</th>
                        <th>Sepolia sync</th>
                        <th>Admission</th>
                        <th>Manage</th>
                      </tr>
                    </thead>
                    <tbody>
                      {runningR7.map((node) => {
                        const adm = admissionRows[node.container_name];
                        const certified = adm?.certified_identity ?? null;
                        return (
                          <tr key={node.container_name}>
                            <td className="mono">{node.node_id}<div className="small muted">{node.http_url}</div></td>
                            <td>
                              {r7NodeLabel(node)}
                              {node.health_error && <div className="small text-warn">{node.health_error}</div>}
                              <div className="small muted">checked {formatAge(nowMs - node.observed_at_unix_ms)}</div>
                            </td>
                            <td>{node.health ? <>Tip <strong>#{node.health.tip_height}</strong><div className="small muted">
                              Finalized #{node.health.finalized_height} · {node.health.chain_healthy ? `${node.health.chain_lag_blocks} behind` : `Lagging by ${node.health.chain_lag_blocks}`}
                            </div></> : "—"}</td>
                            <td>{node.health?.peer_count ?? "—"}</td>
                            <td>{node.health?.sepolia_sync_state ?? "—"}</td>
                            <td>
                              <AdmissionCell
                                view={adm?.admission ?? null}
                                certifiedIdentity={Boolean(certified)}
                                nowMs={nowMs}
                              />
                              {adm?.error && <div className="small text-warn">{adm.error}</div>}
                            </td>
                            <td>
                              {certified && <details className="small">
                                <summary>Certified identity</summary>
                                <div>Wallet <code className="r7-identity-value">{certified.evm_address}</code></div>
                                <div>Public key <code className="r7-identity-value">{certified.ed25519_pubkey}</code></div>
                              </details>}
                              <div className="toolbar">
                                <button type="button" className="btn"
                                  disabled={!node.health || Boolean(busy)}
                                  onClick={() => void openOnboarding(node.container_name)}>
                                  Manage legacy R7 validator
                                </button>
                                <button type="button" className="btn" onClick={() => showValidatorLogs(node)}
                                  aria-label={`Show logs for ${node.node_id}`}>
                                  Logs
                                </button>
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                  </div>
                )}
                {inactiveR7.length > 0 && (
                  <details>
                    <summary>Inactive R7 containers ({inactiveR7.length})</summary>
                    <ul>{inactiveR7.map((node) => (
                      <li key={node.container_name}><code>{node.container_name}</code> · {r7NodeLabel(node)}</li>
                    ))}</ul>
                  </details>
                )}
              </section>
              <ZonesView
                env={env}
                draft={draft}
                setMode={setMode}
                selected={selectedTarget}
                setSelected={setSelectedTarget}
                runtimeStatus={runtimeStatus}
                setRuntimeStatus={setRuntimeStatus}
                aiConfigPath={aiConfigPath}
                doctor={doctor}
                setDoctor={setDoctor}
                busy={busy}
                setBusy={setBusy}
                hasActiveR7Node={Boolean(r7Runtimes?.some((n) => n.container_state === "running"))}
              />
            </>
          )}

          {tab === "ai" && (
            <AiConfigView
              aiConfigPath={aiConfigPath}
              setAiConfigPath={setAiConfigPath}
              operatorKeyFile={operatorKeyFile}
              editor={aiEditor}
              setEditor={setAiEditor}
            />
          )}

          {tab === "logs" && (
            <LogsStreamView
              logTargets={logTargets}
              logTarget={logTarget}
              setLogTarget={setLogTarget}
              sseView={sseView}
              sseUrl={sseUrl}
              setSseUrl={setSseUrl}
            />
          )}

          {tab === "evidence" && (
            <EvidenceView nodeUrl={nodeUrl} indexerUrl={indexerUrl} />
          )}

          {tab === "settings" && (
            <section className="card panel-stack">
              <h2>Paths &amp; Endpoints</h2>
                <label className="field">
                  Verified R7 node
                  <select className="input" value={nodeUrl === PUBLIC_R7_URL || verifiedR7.some((node) => node.http_url === nodeUrl) ? nodeUrl : ""}
                    onChange={(event) => { if (event.target.value) selectNode(event.target.value); }}>
                    <option value="">Custom endpoint</option>
                    <option value={PUBLIC_R7_URL}>Public R7 observer</option>
                    {verifiedR7.map((node) => (
                      <option key={node.container_name} value={node.http_url ?? ""}>{node.node_id} · {node.http_url}</option>
                    ))}
                  </select>
                </label>
              <label className="field">
                Node HTTP URL
                <input className="input mono" value={nodeUrl} onChange={(e) => { setNodeUrl(e.target.value); setOverview(null); }} />
              </label>
              <div className="toolbar">
                <button type="button" className="btn" disabled={!isTauriRuntime()} onClick={refreshOverview}>Ping configured node</button>
                {overview && <span role="status">{overview}</span>}
              </div>
              <label className="field">
                Indexer HTTP URL
                <input className="input mono" value={indexerUrl} onChange={(e) => setIndexerUrl(e.target.value)} />
              </label>
              <label className="field">
                Operator IPC Key Bundle (`operator-ipc-keys.json`)
                <input className="input mono" value={operatorKeyFile} onChange={(e) => setOperatorKeyFile(e.target.value)} />
              </label>
              <label className="field">
                Docker Compose File (`docker-compose.validator-v2.yml`)
                <input className="input mono" value={composeFile} onChange={(e) => setComposeFile(e.target.value)} />
              </label>
              <label className="field">
                Native supervisor binary (`creg-node-supervisor`)
                <input className="input mono" value={supervisorBinary} onChange={(e) => setSupervisorBinary(e.target.value)} />
              </label>
              <p className="small muted">
                Changing the Compose file, supervisor binary or key bundle invalidates the selected advanced runtime target until it is selected again.
              </p>
            </section>
          )}
          {tab === "settings" && <AboutPanel />}
        </main>
      </div>
    </div>
  );
}

export default App;
