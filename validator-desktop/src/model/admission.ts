// Display model for source-aware admission rows (audit finding 2).
// Pure functions only, so the Node test runner can exercise them directly.
import type {
  AdmissionObservation,
  AdmissionSource,
  R7AdmissionView,
  SepoliaTx,
} from "../api/tauri.ts";

/** An admission snapshot older than this is shown as stale. */
export const ADMISSION_STALE_MS = 3 * 60_000;

export type Tone = "ok" | "warn" | "err" | "muted";

export type AdmissionDisplay = {
  tone: Tone;
  headline: string;
  reason: string | null;
  sourceLine: string | null;
  stale: boolean;
  certified: boolean;
  registrationConflict: boolean;
  approvals: string | null;
  sepolia: string | null;
  corroborating: string | null;
  activation: string | null;
  conflicts: string[];
  notes: string[];
  signerWarning: string | null;
  signerAdvice: string | null;
};

export function sourceLabel(source: AdmissionSource): string {
  return source === "local_node" ? "Local node" : "Public observer";
}

export function formatAge(ageMs: number): string {
  if (!Number.isFinite(ageMs) || ageMs < 0) return "just now";
  const secs = Math.floor(ageMs / 1000);
  if (secs < 60) return `${secs} s ago`;
  const mins = Math.floor(secs / 60);
  if (mins < 60) return `${mins} min ago`;
  return `${Math.floor(mins / 60)} h ${mins % 60} min ago`;
}

export function shortHash(hash: string): string {
  return hash.length > 14 ? `${hash.slice(0, 10)}…${hash.slice(-4)}` : hash;
}

export function formatTx(tx: SepoliaTx): string {
  const block = tx.confirmed_block != null ? ` · block #${tx.confirmed_block}` : "";
  return `${tx.status} ${shortHash(tx.hash)}${block}`;
}

function observationFor(
  view: R7AdmissionView,
  source: AdmissionSource | null,
): AdmissionObservation | undefined {
  return view.observations.find((o) => o.source === source);
}

function heightLabel(o: AdmissionObservation | undefined): string {
  if (!o) return "";
  if (o.finalized_height != null) return ` · finalized #${o.finalized_height}`;
  if (o.tip_height != null) return ` · tip #${o.tip_height}`;
  return "";
}

const STATE_HEADLINE: Record<string, [string, Tone]> = {
  no_application: ["No application for this node", "muted"],
  unsupported: ["Admission status not exposed by this node", "warn"],
  unavailable: ["Admission status unavailable", "warn"],
};

export function describeAdmission(view: R7AdmissionView, nowMs: number): AdmissionDisplay {
  const selectedObs = observationFor(view, view.selected_source);
  const observedAt =
    view.selected_observed_at_unix_ms ??
    Math.max(0, ...view.observations.map((o) => o.observed_at_unix_ms));
  const ageMs = nowMs - observedAt;
  const stale = observedAt > 0 && ageMs > ADMISSION_STALE_MS;

  const base: AdmissionDisplay = {
    tone: "muted",
    headline: "",
    reason: null,
    sourceLine: null,
    stale,
    certified: false,
    registrationConflict: false,
    approvals: null,
    sepolia: null,
    corroborating: null,
    activation: null,
    conflicts: view.conflicts,
    notes: view.notes,
    signerWarning: null,
    signerAdvice: null,
  };

  const sel = view.selected;
  if (sel) {
    base.headline = sel.stage.replaceAll("_", " ");
    base.reason = sel.stage_reason || null;
    base.tone = sel.stage === "active_voting" ? "ok" : "warn";
    base.certified = sel.certified_member;
    base.registrationConflict = sel.registration_conflict;
    base.sourceLine = `From ${sourceLabel(view.selected_source ?? "local_node").toLowerCase()}${heightLabel(selectedObs)} · ${formatAge(ageMs)}`;
    if (sel.l1_approvals_required > 0) {
      base.approvals =
        `L1 ${sel.l1_approvals_collected}/${sel.l1_approvals_required}` +
        (sel.transition_approvals_required > 0
          ? ` · R7 ${sel.transition_approvals_collected}/${sel.transition_approvals_required}`
          : "");
    }
    base.sepolia = sel.sepolia_tx
      ? `Sepolia tx ${formatTx(sel.sepolia_tx)}`
      : `Sepolia ${sel.l1_state.replaceAll("_", " ")}`;
    if (view.corroborating_tx) {
      const c = view.corroborating_tx;
      base.corroborating = `${sourceLabel(c.source)} reports tx ${formatTx(c.tx)} (${formatAge(nowMs - c.observed_at_unix_ms)})`;
    }
    base.activation = [
      sel.voting_activation_height != null ? `Act #${sel.voting_activation_height}` : "Act pending",
      sel.first_finalized_vote_height != null ? `Vote #${sel.first_finalized_vote_height}` : "Vote pending",
    ].join(" · ");
  } else {
    const [headline, tone] = STATE_HEADLINE[view.state] ?? ["Admission status unavailable", "warn"];
    base.headline = headline;
    base.tone = tone;
    if (observedAt > 0) base.sourceLine = `Checked ${formatAge(ageMs)}`;
  }

  if (view.state === "conflict") {
    base.tone = "err";
    base.headline = sel ? `Conflict · ${base.headline}` : "Conflicting admission data";
  }

  const issues = view.signer_setup?.issues ?? [];
  if (issues.length > 0) {
    if (sel?.stage === "active_voting") {
      base.signerAdvice = "Optional: configure CREG_VALIDATOR_ADMISSION_KEY to co-sign future applicants";
    } else {
      base.signerWarning = `Signer: ${issues.join("; ")}`;
    }
  }
  return base;
}
