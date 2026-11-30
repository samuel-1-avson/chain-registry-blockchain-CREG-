import { useEffect, useRef, useState } from "react";
import {
  desktopApi,
  type CommitteeDiversityV1,
  type PackageEvidenceBundle,
  type QuarantineQueueView,
} from "../api/tauri";
import { UntrustedText } from "../components/UntrustedText";
import {
  formatReading,
  needsAuthoritativeRefresh,
  readRemaining,
  type QueueClock,
} from "../model/quarantineClock.ts";
import { formatAge } from "../model/admission.ts";
import { parseEpoch } from "../model/evidence.ts";

export function EvidenceView({
  nodeUrl,
  indexerUrl,
}: {
  nodeUrl: string;
  indexerUrl: string;
}) {
  const [queue, setQueue] = useState<QuarantineQueueView | null>(null);
  const [clock, setClock] = useState<QueueClock | null>(null);
  const [, setTick] = useState(0);
  const autoRefreshed = useRef(false);
  const [canonicalInput, setCanonicalInput] = useState("npm:left-pad@1.3.0");
  const [evidence, setEvidence] = useState<PackageEvidenceBundle | null>(null);
  const [epochInput, setEpochInput] = useState("");
  const [diversity, setDiversity] = useState<CommitteeDiversityV1 | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadQueue = async (auto = false) => {
    if (!auto) autoRefreshed.current = false;
    setBusy(true);
    setErrorMsg(null);
    try {
      const q = await desktopApi.fetchQuarantineQueue(nodeUrl, indexerUrl || undefined);
      setQueue(q);
      setClock({
        authoritativeTimeUnix: q.authoritative_time_unix,
        clockSource: q.clock_source,
        receivedAtMonotonicMs: performance.now(),
      });
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  };

  // Re-render once a second while a queue is shown so the countdown advances.
  useEffect(() => {
    if (!queue || queue.entries.length === 0) return;
    const timer = window.setInterval(() => setTick((t) => t + 1), 1000);
    return () => window.clearInterval(timer);
  }, [queue]);

  const readings =
    queue && clock
      ? queue.entries.map((entry) =>
          readRemaining(entry.expires_at_unix, clock, performance.now(), Date.now()),
        )
      : [];

  // Re-read the authoritative status once when an entry reaches expiry.
  useEffect(() => {
    if (!busy && !autoRefreshed.current && needsAuthoritativeRefresh(readings)) {
      autoRefreshed.current = true;
      void loadQueue(true);
    }
  });

  const inspectPackage = async () => {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await desktopApi.fetchPackageEvidence(
        nodeUrl,
        indexerUrl || undefined,
        canonicalInput,
      );
      setEvidence(res);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  };

  const epoch = parseEpoch(epochInput);
  const loadDiversity = async () => {
    if (epoch == null || !indexerUrl.trim()) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      setDiversity(await desktopApi.fetchCommitteeDiversity(indexerUrl, epoch));
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="panel-stack">
      {errorMsg && <div className="alert alert-err">{errorMsg}</div>}

      <section className="card">
        <div className="card-header">
          <div>
            <h2>72h Quarantine Escalation Queue</h2>
            <p className="muted">Policy: a hold fails closed to REVOKED at expiry unless released by committee quorum.</p>
          </div>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void loadQueue()}>
            Load Quarantine Queue
          </button>
        </div>
        {queue ? (
          <>
            <div className="meta-strip small" role="status">
              <span>
                Source: <strong>{queue.source === "indexer" ? "Indexer" : "Node fallback"}</strong>{" "}
                <code className="mono">{queue.endpoint}</code>
              </span>
              <span>
                Clock: <strong>{queue.clock_source ?? "authoritative clock unavailable"}</strong>
              </span>
              {queue.tip_height != null && <span>Tip #{queue.tip_height}</span>}
              <span>Observed {formatAge(Date.now() - queue.observed_at_unix_ms)}</span>
            </div>
            {queue.warnings.length > 0 && (
              <div className="alert alert-warn small">
                {queue.warnings.map((w, i) => <div key={i}>{w}</div>)}
              </div>
            )}
            {queue.truncated && (
              <div className="alert alert-warn small">
                Truncated: more quarantined versions exist than this response lists.
              </div>
            )}
            {queue.entries.length === 0 ? (
              <p className="muted">No packages quarantined in this snapshot.</p>
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th>Package</th>
                    <th>Category</th>
                    <th>Time remaining</th>
                    <th>Committee</th>
                  </tr>
                </thead>
                <tbody>
                  {queue.entries.map((entry, idx) => {
                    const shown = formatReading(readings[idx]);
                    return (
                      <tr key={`${entry.canonical}-${idx}`}>
                        <td><UntrustedText value={entry.canonical} maxGraphemes={96} /></td>
                        <td><span className="pill pill-warn">{entry.reason_code}</span></td>
                        <td className="mono">
                          {shown.text}
                          <div className="small muted">{shown.detail}</div>
                        </td>
                        <td className="mono small">
                          +{entry.committee.approvals} / ?{entry.committee.quarantine_reviews} / -{entry.committee.rejections}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </>
        ) : (
          <p className="muted">Click Load Quarantine Queue to fetch live Class C holds.</p>
        )}
      </section>

      <section className="card">
        <div className="card-header">
          <h2>Package v4 Evidence &amp; Trigger Witness Inspector</h2>
        </div>
        <div className="toolbar">
          <label className="sr-only" htmlFor="evidence-canonical">Package identifier</label>
          <input
            id="evidence-canonical"
            type="text"
            className="input grow mono"
            value={canonicalInput}
            onChange={(e) => setCanonicalInput(e.target.value)}
            placeholder="ecosystem:name@version (e.g. npm:left-pad@1.3.0)"
          />
          <button type="button" className="btn btn-primary" disabled={busy} onClick={inspectPackage}>
            Inspect Evidence
          </button>
        </div>

        {evidence && (
          <div className="panel-stack" style={{ marginTop: 12 }}>
            <div className="small muted">
              Status and witnesses from node <code className="mono">{nodeUrl}</code>
              {indexerUrl ? <> · history from indexer <code className="mono">{indexerUrl}</code></> : " · no indexer configured"}
            </div>
            {evidence.warnings.length > 0 && (
              <div className="alert alert-warn">
                {evidence.warnings.map((w, i) => <div key={i}>{w}</div>)}
              </div>
            )}
            {evidence.status_v4 && (
              <div className="meta-strip">
                <span className="pill">{evidence.status_v4.status.state}</span>
                <span>Quorum: <strong>{evidence.status_v4.quorum}</strong></span>
                {evidence.status_v4.status.authority && (
                  <span>Authority: <code className="mono">{evidence.status_v4.status.authority}</code></span>
                )}
              </div>
            )}
            {evidence.history && (
              <div>
                <h3>Evidence history ({evidence.history.entries.length})</h3>
                {evidence.history.entries.length === 0 ? (
                  <p className="muted small">The indexer holds no history for this package.</p>
                ) : (
                  <table className="table">
                    <thead>
                      <tr><th>Height</th><th>Transaction</th><th>Status</th><th>Reason</th></tr>
                    </thead>
                    <tbody>
                      {evidence.history.entries.map((h) => (
                        <tr key={`${h.height}-${h.tx_index}`}>
                          <td className="mono">#{h.height}{h.tx_index >= 0 ? `.${h.tx_index}` : " (expiry)"}</td>
                          <td className="mono small">{h.source_tx_type}</td>
                          <td>{h.status ?? "—"}</td>
                          <td className="small">{h.reason_code ?? ""} {h.reason ? <UntrustedText value={h.reason} maxGraphemes={96} /> : null}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            )}
            {evidence.witnesses && evidence.witnesses.witnesses.length > 0 && (
              <div className="panel-stack">
                {evidence.witnesses.witnesses.map((w) => (
                  <article key={w.digest} className="zone-card">
                    <div className="zone-card-head">
                      <span className="pill pill-warn" title="Reported by the node; not verified by this console">
                        {w.verification.kind} (server-reported)
                      </span>
                      <span className="mono small">Verify locally: creg evidence verify-witness {w.digest}</span>
                    </div>
                    <div className="small">
                      <strong>Violations:</strong> {w.violations.map((v) => v.title).join(", ") || "none"}
                    </div>
                    {w.env_overrides.map(([k, v], i) => (
                      <div key={i} className="small">
                        <UntrustedText value={k} maxGraphemes={48} label="env" /> ={" "}
                        <UntrustedText value={v} maxGraphemes={128} expandable label="val" />
                      </div>
                    ))}
                  </article>
                ))}
              </div>
            )}
          </div>
        )}
      </section>

      <section className="card">
        <div className="card-header">
          <h2>Committee Diversity Telemetry</h2>
          <div className="toolbar">
            <label className="inline-label">
              Epoch
              <input
                type="text"
                inputMode="numeric"
                className="input"
                style={{ width: 110 }}
                value={epochInput}
                aria-invalid={epochInput !== "" && epoch == null}
                onChange={(e) => setEpochInput(e.target.value)}
                placeholder="e.g. 12"
              />
            </label>
            <button
              type="button"
              className="btn"
              disabled={busy || epoch == null || !indexerUrl.trim()}
              onClick={loadDiversity}
            >
              Load Epoch
            </button>
          </div>
        </div>
        {!indexerUrl.trim() && <p className="muted small">Committee diversity needs an indexer URL (Settings).</p>}
        {epochInput !== "" && epoch == null && (
          <p className="small text-warn">Enter a whole, non-negative epoch number.</p>
        )}
        {diversity && (
          <div className="meta-strip">
            <span>Epoch <strong>{diversity.epoch}</strong> from {indexerUrl}</span>
            <span>Observations: <strong>{diversity.observations}</strong></span>
            <span>Hybrid/Classical: <strong>{diversity.hybrid_signers}/{diversity.classical_signers}</strong></span>
            <span>Families: {diversity.model_families.map((m) => `${m.model_family}(${m.votes})`).join(", ") || "none"}</span>
          </div>
        )}
      </section>
    </div>
  );
}
