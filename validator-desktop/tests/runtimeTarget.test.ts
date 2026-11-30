import { test } from "node:test";
import assert from "node:assert/strict";
import type { RuntimeStatus, RuntimeTarget } from "../src/api/tauri.ts";
import {
  LatestOnly,
  draftMatches,
  phaseLabel,
  runtimeActions,
  statusForTarget,
  type SelectedTarget,
  type TargetDraft,
} from "../src/model/runtimeTarget.ts";

const composeTarget: RuntimeTarget = {
  id: "compose:desktop-linux/chain-registry@abc",
  mode: "docker_compose",
  label: "Compose project 'chain-registry'",
  spec: {
    kind: "compose_project",
    compose_file: "C:\\repo\\chain-registry\\docker-compose.validator-v2.yml",
    project: "chain-registry",
    docker_context: "desktop-linux",
    services: ["creg-agent-runner", "creg-consensusd", "creg-gateway", "creg-sandboxd"],
  },
  start_blockers: [],
  resolved_at_unix_ms: 1,
};

const draft: TargetDraft = {
  mode: "docker_compose",
  composeFile: "C:\\repo\\chain-registry\\docker-compose.validator-v2.yml",
  supervisorBinary: "",
  operatorKeyFile: "",
};

const selected: SelectedTarget = { target: composeTarget, from: draft };

function status(overrides: Partial<RuntimeStatus> = {}): RuntimeStatus {
  return {
    target_id: composeTarget.id,
    mode: "docker_compose",
    phase: "running",
    ownership: "docker",
    expected_services: 4,
    ready_services: 4,
    services: [],
    pid: null,
    started_at_unix_ms: null,
    observed_at_unix_ms: 1,
    operation: null,
    last_error: null,
    notes: [],
    ...overrides,
  };
}

test("changing the mode or Compose path makes the selected target stale", () => {
  assert.equal(draftMatches(selected, draft), true);
  assert.equal(draftMatches(selected, { ...draft, composeFile: "D:\\other.yml" }), false);
  assert.equal(draftMatches(selected, { ...draft, mode: "local_supervisor" }), false);
  assert.equal(draftMatches(null, draft), false);
  // Settings that do not affect a Compose target do not invalidate it.
  assert.equal(draftMatches(selected, { ...draft, supervisorBinary: "x" }), true);
});

test("status for a different target is never shown", () => {
  const current = status();
  assert.equal(statusForTarget(selected, current), current);
  assert.equal(statusForTarget(selected, status({ target_id: "native:other" })), null);
  assert.equal(statusForTarget(null, status()), null);
});

test("partial readiness is labeled with service counts, not RUNNING", () => {
  assert.equal(phaseLabel(status()), "RUNNING 4/4");
  assert.equal(phaseLabel(status({ phase: "partial", ready_services: 1 })), "PARTIAL 1/4");
  assert.equal(phaseLabel(status({ phase: "unknown" })), "UNKNOWN");
});

test("actions are gated by blockers, phase and in-flight operations", () => {
  assert.deepEqual(runtimeActions(composeTarget, status(), false), {
    canStart: false,
    canStop: true,
    canTeardown: true,
    reason: null,
  });
  const stopped = runtimeActions(composeTarget, status({ phase: "stopped", ready_services: 0 }), false);
  assert.equal(stopped.canStart, true);
  assert.equal(stopped.canStop, false);
  const blocked = runtimeActions({ ...composeTarget, start_blockers: ["needs KVM"] }, status({ phase: "stopped" }), false);
  assert.equal(blocked.canStart, false);
  assert.equal(blocked.reason, "needs KVM");
  const inFlight = runtimeActions(
    composeTarget,
    status({ operation: { id: 1, kind: "start", started_at_unix_ms: 1 } }),
    false,
  );
  assert.equal(inFlight.canStart || inFlight.canStop || inFlight.canTeardown, false);
});

test("LatestOnly prevents overlapping requests and drops stale responses", () => {
  const poller = new LatestOnly();
  const first = poller.begin("compose:a");
  assert.notEqual(first, null);
  assert.equal(poller.begin("compose:a"), null, "no overlap for the same key");
  // Switching targets invalidates the pending response.
  const second = poller.begin("r7:creg-validator-ext-val-cli-2");
  assert.notEqual(second, null);
  assert.equal(poller.finish(first!), false);
  assert.equal(poller.finish(second!), true);
  const third = poller.begin("r7:creg-validator-ext-val-cli-2");
  assert.notEqual(third, null);
  // Leaving the view drops whatever is still pending.
  poller.reset();
  assert.equal(poller.finish(third!), false);
});
