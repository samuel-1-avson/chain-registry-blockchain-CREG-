import { test } from "node:test";
import assert from "node:assert/strict";
import type { SseEventPayload, SseStatus } from "../src/api/tauri.ts";
import {
  MAX_EVENTS,
  applyEvent,
  applyStatus,
  idleStatus,
  initialSseView,
  isActive,
  stateLabel,
} from "../src/model/sseModel.ts";

const A = "http://127.0.0.1:8090/v1/index/events";
const B = "http://127.0.0.1:9090/v1/index/events";

function status(state: SseStatus["state"], generation: number, endpoint: string | null = A): SseStatus {
  return { ...idleStatus(generation), state, endpoint };
}

function event(key: string, generation: number, endpoint = A): SseEventPayload {
  return {
    endpoint,
    generation,
    key,
    envelope: { id: key, kind: "package_quarantined", height: 1, tx_index: 0, canonical: null, data: {} },
  };
}

test("disconnect resets the button and allows reconnecting", () => {
  let v = applyStatus(initialSseView, status("connecting", 1));
  v = applyStatus(v, status("live", 1));
  assert.equal(isActive(v.status), true);
  // Stop publishes idle with a newer generation.
  v = applyStatus(v, idleStatus(2));
  assert.equal(isActive(v.status), false);
  // A late "live" from the aborted connection is ignored.
  v = applyStatus(v, status("live", 1));
  assert.equal(v.status.state, "idle");
  // Connecting again works.
  v = applyStatus(v, status("connecting", 3));
  assert.equal(isActive(v.status), true);
});

test("events from an old generation or a different endpoint are dropped", () => {
  let v = applyStatus(initialSseView, status("live", 1));
  v = applyEvent(v, event("1", 1));
  v = applyEvent(v, event("stale", 0));
  v = applyEvent(v, event("wrong", 1, B));
  assert.deepEqual(v.events.map((e) => e.key), ["1"]);
});

test("replayed events are shown once", () => {
  let v = applyStatus(initialSseView, status("live", 1));
  v = applyEvent(v, event("7", 1));
  v = applyEvent(v, event("7", 1));
  assert.equal(v.events.length, 1);
});

test("switching endpoints starts a fresh list; stopping keeps history", () => {
  let v = applyStatus(initialSseView, status("live", 1, A));
  v = applyEvent(v, event("a1", 1, A));
  v = applyStatus(v, idleStatus(2));
  assert.equal(v.events.length, 1, "history stays after disconnect");
  assert.equal(v.eventsEndpoint, A);
  v = applyStatus(v, status("connecting", 3, B));
  assert.equal(v.events.length, 0);
  assert.equal(v.eventsEndpoint, B);
  v = applyEvent(v, event("b1", 3, B));
  assert.deepEqual(v.events.map((e) => e.key), ["b1"]);
});

test("the event list is bounded", () => {
  let v = applyStatus(initialSseView, status("live", 1));
  for (let i = 0; i < MAX_EVENTS + 10; i++) v = applyEvent(v, event(String(i), 1));
  assert.equal(v.events.length, MAX_EVENTS);
  assert.equal(v.events[0].key, String(MAX_EVENTS + 9));
});

test("retry and terminal states are explicit", () => {
  const retrying = { ...status("retrying", 1), retry_in_ms: 4000, attempt: 2 };
  assert.equal(stateLabel(retrying), "retrying in 4 s (attempt 2)");
  assert.equal(isActive(retrying), true, "Disconnect is offered while a retry is pending");
  const failed = status("failed", 1);
  assert.equal(isActive(failed), false, "Connect is offered after a terminal failure");
});
