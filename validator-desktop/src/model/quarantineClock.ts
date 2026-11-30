// Quarantine countdown that names its clock (audit finding 6).
//
// Time remaining is only computed from an authoritative server clock. The
// count advances by monotonic elapsed time since that observation, so a
// workstation clock change cannot move it, and it stops being presented as
// current once the observation is older than MAX_CLOCK_AGE_MS.

/** How long a server clock reading is treated as current. */
export const MAX_CLOCK_AGE_MS = 5 * 60_000;

export type QueueClock = {
  /** Server time supplied with the queue, or null when none was supplied. */
  authoritativeTimeUnix: number | null;
  clockSource: string | null;
  /** `performance.now()` when the queue response arrived. */
  receivedAtMonotonicMs: number;
};

export type RemainingReading =
  | { kind: "counting"; remainingSecs: number; clockSource: string }
  | { kind: "expiry_reached"; clockSource: string }
  | { kind: "stale"; clockSource: string; ageMs: number }
  | { kind: "clock_unavailable"; expiresAtUnix: number; workstationEstimateSecs: number };

export function readRemaining(
  expiresAtUnix: number,
  clock: QueueClock,
  monotonicNowMs: number,
  workstationNowMs: number,
): RemainingReading {
  if (clock.authoritativeTimeUnix == null) {
    return {
      kind: "clock_unavailable",
      expiresAtUnix,
      workstationEstimateSecs: Math.floor(expiresAtUnix - workstationNowMs / 1000),
    };
  }
  const clockSource = clock.clockSource ?? "server clock";
  const elapsedMs = Math.max(0, monotonicNowMs - clock.receivedAtMonotonicMs);
  if (elapsedMs > MAX_CLOCK_AGE_MS) {
    return { kind: "stale", clockSource, ageMs: elapsedMs };
  }
  const serverNow = clock.authoritativeTimeUnix + elapsedMs / 1000;
  const remainingSecs = Math.floor(expiresAtUnix - serverNow);
  if (remainingSecs <= 0) return { kind: "expiry_reached", clockSource };
  return { kind: "counting", remainingSecs, clockSource };
}

export function formatDuration(totalSecs: number): string {
  const secs = Math.max(0, Math.floor(totalSecs));
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  const s = secs % 60;
  return h > 0 ? `${h}h ${m}m` : `${m}m ${s}s`;
}

export function formatReading(reading: RemainingReading): { text: string; detail: string } {
  switch (reading.kind) {
    case "counting":
      return { text: `${formatDuration(reading.remainingSecs)} remaining`, detail: `by ${reading.clockSource}` };
    case "expiry_reached":
      return {
        text: "Expiry reached — awaiting ledger status",
        detail: `by ${reading.clockSource}; policy fails closed to REVOKED, refresh to confirm`,
      };
    case "stale":
      return {
        text: "Countdown paused (stale)",
        detail: `${reading.clockSource} reading is ${Math.floor(reading.ageMs / 60_000)} min old; reload the queue`,
      };
    case "clock_unavailable": {
      const at = new Date(reading.expiresAtUnix * 1000).toISOString().replace(".000Z", "Z");
      const estimate =
        reading.workstationEstimateSecs > 0
          ? `workstation-clock estimate ${formatDuration(reading.workstationEstimateSecs)}`
          : "workstation clock shows it past due";
      return { text: `Expires ${at}`, detail: `Authoritative clock unavailable; ${estimate}` };
    }
  }
}

/** True when an entry just crossed expiry and the queue should be re-read. */
export function needsAuthoritativeRefresh(readings: RemainingReading[]): boolean {
  return readings.some((r) => r.kind === "expiry_reached");
}
