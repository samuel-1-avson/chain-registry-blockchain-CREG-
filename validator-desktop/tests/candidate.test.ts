import assert from "node:assert/strict";
import test from "node:test";
import { candidateView } from "../src/model/candidate.ts";

const snapshot = {
  profile_id: "example", node_id: "node-one", identity_verified: true,
  chain_id: "creg-r9-testnet-2026-12-21", ed25519_sha256: "a".repeat(64),
  ml_dsa_44_sha256: "b".repeat(64), genesis_commitment: "0x" + "d".repeat(64),
  eth_address: "0x" + "c".repeat(40),
  runtime: { state: "observer", container_id: "e".repeat(64) },
};

test("Manage rejects another profile and incomplete or unverified identity", () => {
  for (const change of [{ profile_id: "different" }, { chain_id: "legacy" },
    { identity_verified: false }, { ml_dsa_44_sha256: "" }, { ed25519_sha256: "" },
    { runtime: {state: "observer"} }]) {
    assert.throws(() => candidateView("example", { ...snapshot, ...change }));
  }
});

test("only a verified stopped local runtime offers Start", () => {
  const running = candidateView("example", snapshot);
  assert.equal(running.canStart, false);
  assert.equal(running.canStop, true);
  const stopped = candidateView("example", { ...snapshot, runtime: { state: "stopped" } });
  assert.equal(stopped.canStart, true);
  assert.equal(stopped.canStop, false);
  const offline = candidateView("example", { ...snapshot, runtime: { state: "unsupported" } });
  assert.equal(offline.canStart || offline.canStop, false);
});
