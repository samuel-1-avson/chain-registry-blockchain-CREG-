import { test } from "node:test";
import assert from "node:assert/strict";
import {
  MAX_CLOCK_AGE_MS,
  formatReading,
  needsAuthoritativeRefresh,
  readRemaining,
  type QueueClock,
} from "../src/model/quarantineClock.ts";

const SERVER_NOW = 1_764_500_000;
const indexerClock: QueueClock = {
  authoritativeTimeUnix: SERVER_NOW,
  clockSource: "indexer server clock",
  receivedAtMonotonicMs: 1_000,
};

test("counts down from the server clock by monotonic elapsed time", () => {
  // A workstation clock that is a day ahead must not affect the countdown.
  const skewedWorkstation = (SERVER_NOW + 86_400) * 1000;
  const r = readRemaining(SERVER_NOW + 3_600, indexerClock, 1_000 + 60_000, skewedWorkstation);
  assert.deepEqual(r, { kind: "counting", remainingSecs: 3_540, clockSource: "indexer server clock" });
  assert.equal(formatReading(r).text, "59m 0s remaining");
});

test("reaching expiry asks for an authoritative refresh instead of claiming REVOKED", () => {
  const r = readRemaining(SERVER_NOW + 30, indexerClock, 1_000 + 31_000, 0);
  assert.equal(r.kind, "expiry_reached");
  assert.equal(needsAuthoritativeRefresh([r]), true);
  assert.match(formatReading(r).text, /awaiting ledger status/);
});

test("an old observation stops counting and is labeled stale", () => {
  const r = readRemaining(SERVER_NOW + 86_400, indexerClock, 1_000 + MAX_CLOCK_AGE_MS + 1, 0);
  assert.equal(r.kind, "stale");
  assert.equal(needsAuthoritativeRefresh([r]), false);
});

test("without an authoritative clock only a labeled workstation estimate is shown", () => {
  const nodeClock: QueueClock = { authoritativeTimeUnix: null, clockSource: null, receivedAtMonotonicMs: 0 };
  const r = readRemaining(SERVER_NOW + 7_200, nodeClock, 5_000, SERVER_NOW * 1000);
  assert.deepEqual(r, { kind: "clock_unavailable", expiresAtUnix: SERVER_NOW + 7_200, workstationEstimateSecs: 7_200 });
  const shown = formatReading(r);
  assert.match(shown.text, /^Expires 2025-/);
  assert.match(shown.detail, /Authoritative clock unavailable; workstation-clock estimate 2h 0m/);
  assert.equal(needsAuthoritativeRefresh([r]), false);
});
