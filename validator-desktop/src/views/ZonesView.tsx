import { useEffect, useRef, useState } from "react";
import {
  desktopApi,
  type DesktopDoctorReport,
  type EnvironmentInfo,
  type RuntimeMode,
  type RuntimeStatus,
  type ZoneCapabilitiesV1,
} from "../api/tauri";
import {
  LatestOnly,
  draftMatches,
  phaseLabel,
  phaseTone,
  runtimeActions,
  statusForTarget,
  type SelectedTarget,
  type TargetDraft,
} from "../model/runtimeTarget.ts";
import { formatAge } from "../model/admission.ts";

type Props = {
  env: EnvironmentInfo | null;
  draft: TargetDraft;
  setMode: (mode: RuntimeMode) => void;
  selected: SelectedTarget | null;
  setSelected: (s: SelectedTarget | null) => void;
  runtimeStatus: RuntimeStatus | null;
  setRuntimeStatus: (s: RuntimeStatus | null) => void;
  aiConfigPath: string;
  doctor: DesktopDoctorReport | null;
  setDoctor: (d: DesktopDoctorReport) => void;
  busy: string | null;
  setBusy: (b: string | null) => void;
  hasActiveR7Node?: boolean;
};

const STATUS_POLL_MS = 10_000;

function renderCapabilities(caps: ZoneCapabilitiesV1) {
  switch (caps.kind) {
    case "gateway":
      return (
        <dl className="kv-list">
          <dt>Public</dt>
          <dd>{caps.public_listen}</dd>
          <dt>Admin</dt>
          <dd>{caps.admin_listen}</dd>
          <dt>Rate Limit</dt>
          <dd>{caps.rate_limit_max} / {caps.rate_limit_window_secs}s</dd>
          <dt>Consensus IPC</dt>
          <dd>{caps.consensus_ipc_reachable ? "reachable" : "offline"}</dd>
        </dl>
      );
    case "consensus":
      return (
        <dl className="kv-list">
          <dt>Node ID</dt>
          <dd className="mono">{caps.node_id}</dd>
          <dt>Chain ID</dt>
          <dd>{caps.chain_id}</dd>
          <dt>Tip Height</dt>
          <dd>#{caps.tip_height}</dd>
          <dt>Hybrid PQ / Signer</dt>
          <dd>{caps.hybrid_active ? "active" : "pre-activation"} · {caps.signing_backend}</dd>
        </dl>
      );
    case "sandbox":
      return (
        <dl className="kv-list">
          <dt>Engine</dt>
          <dd>{caps.selected_engine} (avail: {caps.available_engines.join(", ") || "none"})</dd>
          <dt>Rootfs</dt>
          <dd>{caps.rootfs_configured ? "pinned" : "not configured"}</dd>
          <dt>Max Timeout</dt>
          <dd>{caps.max_timeout_secs}s</dd>
        </dl>
      );
    case "agent_runner":
      return (
        <dl className="kv-list">
          <dt>AI Mode</dt>
          <dd>{caps.ai_mode}</dd>
          <dt>Providers</dt>
          <dd>{caps.configured_providers.join(", ") || "none"} ({caps.distinct_model_families} families)</dd>
          <dt>Daily Budget</dt>
          <dd>${caps.spent_today_usd.toFixed(2)} / ${caps.daily_budget_usd.toFixed(2)}</dd>
          <dt>Sandbox IPC / IPFS</dt>
          <dd>{caps.sandbox_ipc_configured ? "ok" : "off"} / {caps.ipfs_configured ? "ok" : "off"}</dd>
          {caps.config_sha256 && (
            <>
              <dt>Loaded config</dt>
              <dd className="mono">{caps.config_sha256.slice(0, 12)}…</dd>
            </>
          )}
        </dl>
      );
  }
}

export function ZonesView(props: Props) {
  const {
    env,
    draft,
    setMode,
    selected,
    setSelected,
    runtimeStatus,
    setRuntimeStatus,
    aiConfigPath,
    doctor,
    setDoctor,
    busy,
    setBusy,
    hasActiveR7Node,
  } = props;
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [confirmTeardown, setConfirmTeardown] = useState(false);
  const poller = useRef(new LatestOnly());

  const targetCurrent = draftMatches(selected, draft);
  const target = targetCurrent ? selected!.target : null;
  const status = target ? statusForTarget(selected, runtimeStatus) : null;
  const actions = target ? runtimeActions(target, status, Boolean(busy)) : null;
  const isCollapsedForR7 = Boolean(hasActiveR7Node) && !(status && status.phase !== "stopped");

  const refreshStatus = async (targetId: string) => {
    const token = poller.current.begin(targetId);
    if (token == null) return;
    try {
      const s = await desktopApi.getRuntimeStatus(targetId);
      if (poller.current.finish(token)) setRuntimeStatus(s);
    } catch (err) {
      if (poller.current.finish(token)) setErrorMsg(String(err));
    }
  };

  // Poll the selected target only; responses for other targets are dropped.
  useEffect(() => {
    if (!target) return;
    void refreshStatus(target.id);
    const timer = window.setInterval(() => void refreshStatus(target.id), STATUS_POLL_MS);
    return () => {
      window.clearInterval(timer);
      poller.current.reset();
    };
  }, [target?.id]);

  const selectTarget = async () => {
    setErrorMsg(null);
    setConfirmTeardown(false);
    setBusy("Resolving runtime target…");
    try {
      const resolved = await desktopApi.resolveRuntimeTarget({
        mode: draft.mode,
        composeFile: draft.composeFile || undefined,
        supervisorBinary: draft.supervisorBinary || undefined,
        operatorKeyFile: draft.operatorKeyFile || undefined,
      });
      setRuntimeStatus(null);
      setSelected({ target: resolved, from: { ...draft } });
    } catch (err) {
      setSelected(null);
      setErrorMsg(String(err));
    } finally {
      setBusy(null);
    }
  };

  const runAction = async (
    label: string,
    action: (targetId: string) => Promise<RuntimeStatus>,
  ) => {
    if (!target) return;
    setErrorMsg(null);
    setConfirmTeardown(false);
    setBusy(label);
    const targetId = target.id;
    try {
      const s = await action(targetId);
      if (s.target_id === targetId) setRuntimeStatus(s);
    } catch (err) {
      setErrorMsg(String(err));
      void refreshStatus(targetId);
    } finally {
      setBusy(null);
    }
  };

  const runDoctor = async () => {
    setErrorMsg(null);
    setBusy("Probing 4 validator zones over zone-ipc...");
    try {
      const report = await desktopApi.runValidatorDoctor(
        draft.operatorKeyFile || undefined,
        aiConfigPath || undefined,
      );
      setDoctor(report);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(null);
    }
  };

  const spec = target?.spec;
  const panels = (
    <div className="panel-stack">
      <section className="card" aria-labelledby="runtime-heading">
        <div className="card-header">
          <div>
            <h2 id="runtime-heading">Advanced four-zone runtime</h2>
            <p className="muted">Select a target first. Status, logs and actions apply only to that target.</p>
          </div>
          {status ? (
            <span className={`pill pill-${phaseTone(status)}`} role="status">{phaseLabel(status)}</span>
          ) : (
            <span className="pill">{target ? "CHECKING" : "NO TARGET"}</span>
          )}
        </div>

        <div className="toolbar">
          <label className="inline-label">
            Backend
            <select value={draft.mode} onChange={(e) => setMode(e.target.value as RuntimeMode)}>
              <option value="docker_compose">Docker Compose project</option>
              <option value="local_supervisor">Native creg-node-supervisor</option>
            </select>
          </label>
          <code className="mono small">
            {draft.mode === "docker_compose"
              ? draft.composeFile || "no Compose file (Settings)"
              : draft.supervisorBinary || "no supervisor binary (Settings)"}
          </code>
          <button type="button" className="btn" disabled={Boolean(busy)} onClick={selectTarget}>
            {target ? "Re-check target" : "Select target"}
          </button>
        </div>

        {selected && !targetCurrent && (
          <div className="alert alert-warn">
            The backend or path changed since <strong>{selected.target.label}</strong> was selected. Select the target again before using status, logs or actions.
          </div>
        )}
        {errorMsg && <div className="alert alert-err" role="alert">{errorMsg}</div>}

        {target && spec && (
          <>
            <dl className="kv-list">
              <dt>Target</dt>
              <dd className="mono">{target.id}</dd>
              {spec.kind === "compose_project" ? (
                <>
                  <dt>Docker context</dt>
                  <dd className="mono">{spec.docker_context}</dd>
                  <dt>Project</dt>
                  <dd className="mono">{spec.project}</dd>
                  <dt>Compose file</dt>
                  <dd className="mono">{spec.compose_file}</dd>
                  <dt>Expected services</dt>
                  <dd className="mono">{spec.services.join(", ")}</dd>
                </>
              ) : (
                <>
                  <dt>Binary</dt>
                  <dd className="mono">{spec.binary}</dd>
                  <dt>Operator key bundle</dt>
                  <dd className="mono">{spec.operator_key_file}</dd>
                  <dt>Status file</dt>
                  <dd className="mono">{spec.status_file}</dd>
                </>
              )}
            </dl>
            {target.start_blockers.map((b, i) => (
              <div key={i} className="alert alert-warn">{b}</div>
            ))}

            <div className="toolbar">
              <button
                type="button"
                className="btn btn-primary"
                disabled={!actions?.canStart}
                onClick={() => void runAction("Starting runtime…", desktopApi.startRuntime)}
              >
                Start
              </button>
              <button
                type="button"
                className="btn"
                disabled={!actions?.canStop}
                title="Stops services and keeps containers, networks and volumes"
                onClick={() => void runAction("Stopping runtime…", desktopApi.stopRuntime)}
              >
                Stop
              </button>
              {spec.kind === "compose_project" && (
                <button
                  type="button"
                  className="btn btn-danger"
                  disabled={!actions?.canTeardown}
                  onClick={() => setConfirmTeardown(true)}
                >
                  Tear down…
                </button>
              )}
              <button type="button" className="btn" disabled={Boolean(busy)} onClick={() => void refreshStatus(target.id)}>
                Refresh status
              </button>
            </div>
            {actions?.reason && <p className="small muted">{actions.reason}</p>}

            {confirmTeardown && spec.kind === "compose_project" && (
              <div className="alert alert-err" role="alertdialog" aria-labelledby="teardown-title">
                <strong id="teardown-title">Tear down Compose project “{spec.project}”?</strong>
                <p>
                  Runs <code>docker compose down</code> on context <code>{spec.docker_context}</code> with{" "}
                  <code>{spec.compose_file}</code>. It removes the containers and networks of{" "}
                  {spec.services.join(", ")}. Named volumes are kept.
                </p>
                <div className="toolbar">
                  <button
                    type="button"
                    className="btn btn-danger"
                    onClick={() =>
                      void runAction("Tearing down project…", (id) => desktopApi.teardownRuntime(id, spec.project))
                    }
                  >
                    Tear down {spec.project}
                  </button>
                  <button type="button" className="btn" onClick={() => setConfirmTeardown(false)}>Cancel</button>
                </div>
              </div>
            )}

            {status && (
              <>
                <div className="meta-strip small">
                  <span>Owner: <strong>{status.ownership}</strong></span>
                  {status.pid != null && <span>PID <strong>{status.pid}</strong></span>}
                  {status.operation && <span className="pill pill-warn">{status.operation.kind} in progress</span>}
                  <span>Checked {formatAge(Date.now() - status.observed_at_unix_ms)}</span>
                  <span>Docker CLI: {env?.docker_available ? "available" : "not detected"}</span>
                </div>
                {status.last_error && <div className="alert alert-warn">{status.last_error}</div>}
                {status.notes.map((n, i) => <p key={i} className="small muted">{n}</p>)}
                {status.services.length > 0 && (
                  <div className="table-wrap">
                    <table className="table">
                      <thead>
                        <tr>
                          <th>Service / zone</th>
                          <th>State</th>
                          <th>Ready</th>
                          <th>Details</th>
                        </tr>
                      </thead>
                      <tbody>
                        {status.services.map((s) => (
                          <tr key={s.name}>
                            <td className="mono">{s.name}{!s.expected && <span className="small muted"> (not in project)</span>}</td>
                            <td>
                              <span className={`pill ${s.ready ? "pill-ok" : "pill-warn"}`}>
                                {s.state}{s.health ? ` · ${s.health}` : ""}
                              </span>
                            </td>
                            <td>{s.ready ? "yes" : "no"}</td>
                            <td className="muted">{s.detail}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </>
            )}
          </>
        )}
      </section>

      <section className="card" aria-labelledby="doctor-heading">
        <div className="card-header">
          <div>
            <h2 id="doctor-heading">Four-Zone Health (`creg validator doctor`)</h2>
            <p className="muted">
              Authenticated per-link HKDF IPC diagnostics over <code>ZoneId::Operator</code>. Signing keys stay isolated inside Zone 2.
            </p>
          </div>
          <button type="button" className="btn btn-primary" disabled={Boolean(busy)} onClick={runDoctor}>
            Run 4-Zone Doctor
          </button>
        </div>

        {doctor ? (
          <>
            <div className="meta-strip">
              <span className={`pill ${doctor.ok ? "pill-ok" : "pill-err"}`}>{doctor.ok ? "ALL CHECKS PASS" : "CHECKS FAILED"}</span>
              <span className="small muted">Key bundle <code className="mono">{doctor.operator_key_file}</code></span>
            </div>
            {doctor.errors.length > 0 && (
              <div className="alert alert-err">
                {doctor.errors.map((e, i) => <div key={i}>{e}</div>)}
              </div>
            )}
            <div className="zone-grid">
              {doctor.zones.map((z) => (
                <article key={z.zone} className="zone-card">
                  <div className="zone-card-head">
                    <strong className="mono">{z.zone}</strong>
                    <span className={`pill ${z.healthy ? "pill-ok" : z.reachable ? "pill-warn" : "pill-err"}`}>
                      {z.healthy ? "healthy" : z.reachable ? z.status || "degraded" : "unreachable"}
                    </span>
                  </div>
                  <div className="mono small muted">{z.endpoint || "no endpoint"}</div>
                  {z.capabilities && renderCapabilities(z.capabilities.capabilities)}
                  {z.error && <div className="alert alert-err small">{z.error}</div>}
                </article>
              ))}
            </div>
            {doctor.warnings.length > 0 && (
              <div className="alert alert-warn">
                {doctor.warnings.map((w, i) => (
                  <div key={i}>{w}</div>
                ))}
              </div>
            )}
          </>
        ) : (
          <p className="muted">
            Click <strong>Run 4-Zone Doctor</strong> to probe Gateway, Consensus, Sandbox, and Agent Runner via{" "}
            <code className="mono">{draft.operatorKeyFile || env?.default_operator_key_file || "operator-ipc-keys.json"}</code>.
          </p>
        )}
      </section>
    </div>
  );

  if (isCollapsedForR7) {
    return (
      <details className="card">
        <summary className="muted" style={{ cursor: "pointer", fontWeight: 600 }}>
          Advanced four-zone development stack (not needed for your running R7 validators)
        </summary>
        {panels}
      </details>
    );
  }

  return panels;
}
