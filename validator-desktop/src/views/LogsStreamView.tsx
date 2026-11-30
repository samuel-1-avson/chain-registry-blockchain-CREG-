import { useEffect, useRef, useState } from "react";
import { desktopApi, type LogSnapshot, type SseEnvelopeV2 } from "../api/tauri";
import { UntrustedText } from "../components/UntrustedText";
import { LatestOnly } from "../model/runtimeTarget.ts";
import { formatAge } from "../model/admission.ts";

export type LogTarget =
  | { kind: "runtime"; id: string; label: string }
  | { kind: "r7"; id: string; label: string };

export function logTargetKey(t: LogTarget): string {
  return `${t.kind}:${t.id}`;
}

const LOG_POLL_MS = 4000;

export function LogsStreamView({
  logTargets,
  logTarget,
  setLogTarget,
  events,
  sseState,
  sseUrl,
  setSseUrl,
}: {
  logTargets: LogTarget[];
  logTarget: LogTarget | null;
  setLogTarget: (t: LogTarget | null) => void;
  events: SseEnvelopeV2[];
  sseState: string;
  sseUrl: string;
  setSseUrl: (u: string) => void;
}) {
  const [tab, setTab] = useState<"logs" | "sse">("logs");
  const [snapshot, setSnapshot] = useState<LogSnapshot | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [filter, setFilter] = useState("");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const poller = useRef(new LatestOnly());
  const key = logTarget ? logTargetKey(logTarget) : null;

  const fetchLogs = async () => {
    if (!logTarget) return;
    const target = logTarget;
    const token = poller.current.begin(logTargetKey(target));
    if (token == null) return; // the previous request is still pending
    try {
      const snap =
        target.kind === "r7"
          ? await desktopApi.getR7Logs(target.id, 250)
          : await desktopApi.getRuntimeLogs(target.id, 250);
      if (poller.current.finish(token)) {
        setSnapshot(snap);
        setErrorMsg(null);
      }
    } catch (err) {
      if (poller.current.finish(token)) setErrorMsg(String(err));
    }
  };

  // A new target starts from an empty view; old responses are discarded.
  useEffect(() => {
    setSnapshot(null);
    setErrorMsg(null);
    return () => poller.current.reset();
  }, [key]);

  useEffect(() => {
    if (tab !== "logs" || !autoRefresh || !logTarget) return;
    void fetchLogs();
    const timer = window.setInterval(() => void fetchLogs(), LOG_POLL_MS);
    return () => window.clearInterval(timer);
  }, [tab, autoRefresh, key]);

  const toggleStream = async () => {
    setErrorMsg(null);
    try {
      if (sseState === "live" || sseState === "connecting") {
        await desktopApi.stopSseStream();
      } else {
        await desktopApi.startSseStream(sseUrl);
      }
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const needle = filter.trim().toLowerCase();
  const lines = snapshot
    ? needle
      ? snapshot.lines.filter((l) => l.toLowerCase().includes(needle))
      : snapshot.lines
    : [];

  return (
    <div className="panel-stack">
      <div className="tabs" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={tab === "logs"}
          className={`tab ${tab === "logs" ? "tab-active" : ""}`}
          onClick={() => setTab("logs")}
        >
          Runtime Logs
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "sse"}
          className={`tab ${tab === "sse" ? "tab-active" : ""}`}
          onClick={() => setTab("sse")}
        >
          Live SSE v2 Events ({events.length})
        </button>
      </div>

      {tab === "logs" ? (
        <section className="card">
          <div className="toolbar">
            <label className="inline-label">
              Logs for
              <select
                value={key ?? ""}
                onChange={(e) =>
                  setLogTarget(logTargets.find((t) => logTargetKey(t) === e.target.value) ?? null)
                }
              >
                <option value="">Choose a validator or runtime</option>
                {logTargets.map((t) => (
                  <option key={logTargetKey(t)} value={logTargetKey(t)}>{t.label}</option>
                ))}
              </select>
            </label>
            <button type="button" className="btn btn-primary" disabled={!logTarget} onClick={() => void fetchLogs()}>
              Refresh
            </button>
            <label className="inline-label">
              <input
                type="checkbox"
                checked={autoRefresh}
                onChange={(e) => setAutoRefresh(e.target.checked)}
              />
              Follow (every 4 s)
            </label>
            <label className="inline-label">
              Filter
              <input className="input" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="text" />
            </label>
          </div>
          {logTarget && logTarget.kind === "runtime" && !logTargets.some((t) => logTargetKey(t) === key) && (
            <div className="alert alert-warn">This runtime target is no longer selected.</div>
          )}
          {snapshot && (
            <div className="meta-strip small muted">
              <span>Source: <code className="mono">{snapshot.source}</code></span>
              <span>Fetched {formatAge(Date.now() - snapshot.observed_at_unix_ms)}</span>
              {snapshot.instance_started_at_unix_ms != null && (
                <span>Instance started {new Date(snapshot.instance_started_at_unix_ms).toLocaleTimeString()}</span>
              )}
              {snapshot.truncated && <span className="text-warn">Older output was dropped</span>}
              {needle && <span>{lines.length} of {snapshot.lines.length} lines match</span>}
            </div>
          )}
          {errorMsg && <div className="alert alert-warn">{errorMsg}</div>}
          <pre className="log-box mono" aria-label="Runtime log output" tabIndex={0}>
            {!logTarget
              ? "Choose a validator or the selected advanced runtime to view its logs."
              : lines.length > 0
                ? lines.join("\n")
                : snapshot
                  ? "No log lines for this target."
                  : "Loading…"}
          </pre>
        </section>
      ) : (
        <section className="card">
          <div className="toolbar">
            <label className="sr-only" htmlFor="sse-url">SSE endpoint</label>
            <input
              id="sse-url"
              type="text"
              className="input grow mono"
              value={sseUrl}
              onChange={(e) => setSseUrl(e.target.value)}
            />
            <span className={`pill ${sseState === "live" ? "pill-ok" : "pill-warn"}`} role="status">
              {sseState}
            </span>
            <button type="button" className="btn btn-primary" onClick={toggleStream}>
              {sseState === "live" || sseState === "connecting" ? "Disconnect" : "Connect SSE"}
            </button>
          </div>
          {errorMsg && <div className="alert alert-err">{errorMsg}</div>}
          <div className="event-list">
            {events.length === 0 ? (
              <p className="muted">No SSE v2 events received yet.</p>
            ) : (
              events.map((ev) => (
                <div key={`${ev.id}-${ev.kind}`} className="event-row">
                  <span className="pill">{ev.kind}</span>
                  <span className="mono small">#{ev.id}</span>
                  {ev.canonical && <UntrustedText value={ev.canonical} maxGraphemes={96} />}
                </div>
              ))
            )}
          </div>
        </section>
      )}
    </div>
  );
}
