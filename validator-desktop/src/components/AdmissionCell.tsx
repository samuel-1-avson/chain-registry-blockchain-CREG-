import type { R7AdmissionView } from "../api/tauri";
import { describeAdmission, formatAge, sourceLabel } from "../model/admission.ts";

const TONE_CLASS = {
  ok: "text-ok",
  warn: "text-warn",
  err: "text-err",
  muted: "muted",
} as const;

/** Admission status for one validator, with its source, age and conflicts. */
export function AdmissionCell({
  view,
  certifiedIdentity,
  nowMs,
}: {
  view: R7AdmissionView | null;
  certifiedIdentity: boolean;
  nowMs: number;
}) {
  if (!view) {
    return <span className="muted">{certifiedIdentity ? "Certified voting member" : "Not checked"}</span>;
  }
  const d = describeAdmission(view, nowMs);
  return (
    <div>
      {(certifiedIdentity || d.certified) && <div className="small">Certified voting member</div>}
      <strong className={TONE_CLASS[d.tone]}>{d.headline}</strong>
      {d.stale && <span className="pill pill-warn small" style={{ marginLeft: 6 }}>stale</span>}
      {d.registrationConflict && (
        <div className="small text-warn">Registration does not match the certified identity</div>
      )}
      {d.reason && <div className="small muted">{d.reason}</div>}
      {(d.approvals || d.sepolia) && (
        <div className="small muted">{[d.approvals, d.sepolia].filter(Boolean).join(" · ")}</div>
      )}
      {d.corroborating && <div className="small muted">{d.corroborating}</div>}
      {d.activation && <div className="small muted">{d.activation}</div>}
      {d.sourceLine && <div className="small muted">{d.sourceLine}</div>}
      {d.conflicts.length > 0 && (
        <ul className="small text-err compact-list">
          {d.conflicts.map((c, i) => <li key={i}>{c}</li>)}
        </ul>
      )}
      {d.signerWarning && <div className="small text-warn">{d.signerWarning}</div>}
      {d.signerAdvice && <div className="small muted">{d.signerAdvice}</div>}
      <details className="small">
        <summary>Sources</summary>
        <ul className="compact-list">
          {view.observations.map((o) => (
            <li key={o.source}>
              <strong>{sourceLabel(o.source)}</strong>{" "}
              <code className="mono">{o.endpoint || "—"}</code> · {o.outcome.kind.replaceAll("_", " ")}
              {o.finalized_height != null && ` · finalized #${o.finalized_height}`}
              {` · ${formatAge(nowMs - o.observed_at_unix_ms)}`}
            </li>
          ))}
          {d.notes.map((n, i) => <li key={`n${i}`} className="muted">{n}</li>)}
        </ul>
      </details>
    </div>
  );
}
