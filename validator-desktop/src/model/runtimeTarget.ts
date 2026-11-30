// Target-bound runtime display and request ordering (audit findings 3, 16, 19).
import type { RuntimeMode, RuntimeStatus, RuntimeTarget } from "../api/tauri.ts";

/** Inputs a target was resolved from; a change means the target is stale. */
export type TargetDraft = {
  mode: RuntimeMode;
  composeFile: string;
  supervisorBinary: string;
  operatorKeyFile: string;
};

export type SelectedTarget = { target: RuntimeTarget; from: TargetDraft };

export function draftMatches(selected: SelectedTarget | null, draft: TargetDraft): boolean {
  if (!selected) return false;
  const a = selected.from;
  if (a.mode !== draft.mode) return false;
  if (draft.mode === "docker_compose") return a.composeFile.trim() === draft.composeFile.trim();
  return (
    a.supervisorBinary.trim() === draft.supervisorBinary.trim() &&
    a.operatorKeyFile.trim() === draft.operatorKeyFile.trim()
  );
}

/** A status response is only applied to the target it describes. */
export function statusForTarget(
  selected: SelectedTarget | null,
  status: RuntimeStatus | null,
): RuntimeStatus | null {
  if (!selected || !status) return null;
  return status.target_id === selected.target.id ? status : null;
}

export function phaseLabel(status: RuntimeStatus): string {
  const counts =
    status.expected_services > 0 ? ` ${status.ready_services}/${status.expected_services}` : "";
  switch (status.phase) {
    case "running":
      return `RUNNING${counts}`;
    case "partial":
      return `PARTIAL${counts}`;
    case "starting":
      return "STARTING";
    case "stopping":
      return "STOPPING";
    case "exited":
      return "EXITED";
    case "stopped":
      return "STOPPED";
    default:
      return "UNKNOWN";
  }
}

export function phaseTone(status: RuntimeStatus): "ok" | "warn" | "err" {
  if (status.phase === "running") return "ok";
  if (status.phase === "exited" || status.phase === "unknown") return "err";
  return "warn";
}

export type RuntimeActions = {
  canStart: boolean;
  canStop: boolean;
  canTeardown: boolean;
  reason: string | null;
};

export function runtimeActions(
  target: RuntimeTarget,
  status: RuntimeStatus | null,
  busy: boolean,
): RuntimeActions {
  if (busy || status?.operation) {
    return { canStart: false, canStop: false, canTeardown: false, reason: "An operation is in progress" };
  }
  const blocker = target.start_blockers[0] ?? null;
  const active =
    status != null && ["running", "partial", "starting", "stopping"].includes(status.phase);
  const external = status?.ownership === "supervisor";
  return {
    canStart: blocker == null && status?.phase !== "running",
    canStop: active,
    canTeardown: target.spec.kind === "compose_project" && status != null && status.phase !== "unknown",
    reason: blocker ?? (external ? "This supervisor was started outside this console; Stop sends it a graceful stop request." : null),
  };
}

/**
 * Keeps at most one request in flight per poller and drops responses that
 * belong to an earlier key (for example a previous log target).
 */
export class LatestOnly {
  private seq = 0;
  private inFlight = false;
  private key: string | null = null;

  /** Returns a token, or null when a request for this key is already pending. */
  begin(key: string): number | null {
    if (key !== this.key) {
      this.key = key;
      this.seq += 1;
      this.inFlight = false;
    }
    if (this.inFlight) return null;
    this.inFlight = true;
    return this.seq;
  }

  /** Whether a response for `token` may still be applied. */
  finish(token: number): boolean {
    const current = token === this.seq;
    if (current) this.inFlight = false;
    return current;
  }

  reset(): void {
    this.key = null;
    this.seq += 1;
    this.inFlight = false;
  }
}
