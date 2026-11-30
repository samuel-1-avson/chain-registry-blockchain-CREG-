import { test } from "node:test";
import assert from "node:assert/strict";
import type { ApplicantSnapshot, R7AdmissionView } from "../src/api/tauri.ts";
import { ADMISSION_STALE_MS, describeAdmission, formatAge } from "../src/model/admission.ts";

const NOW = 1_764_500_000_000;

function applicant(overrides: Partial<ApplicantSnapshot> = {}): ApplicantSnapshot {
  return {
    key: { chain_id: "r7", node_id: "ext-val-cli-2", ed25519_pubkey: "aa".repeat(32), wallet: "0x1" },
    stage: "active_voting",
    stage_reason: "Certified at block #22",
    certified_member: true,
    registration_conflict: false,
    l1_approvals_collected: 4,
    l1_approvals_required: 4,
    transition_approvals_collected: 4,
    transition_approvals_required: 4,
    l1_state: "confirmed_on_chain",
    sepolia_tx: null,
    voting_activation_height: 22,
    first_finalized_vote_height: 22,
    ...overrides,
  };
}

function view(overrides: Partial<R7AdmissionView> = {}): R7AdmissionView {
  return {
    target: { chain_id: "r7", node_id: "ext-val-cli-2", ed25519_pubkey: null, wallet: null },
    state: "applicant",
    selected_source: "local_node",
    selected_observed_at_unix_ms: NOW - 10_000,
    selected: applicant(),
    corroborating_tx: null,
    conflicts: [],
    notes: [],
    signer_setup: null,
    observations: [
      {
        source: "local_node",
        endpoint: "http://127.0.0.1:18084",
        observed_at_unix_ms: NOW - 10_000,
        chain_id: "r7",
        tip_height: 24,
        finalized_height: 23,
        outcome: { kind: "applicant", applicant: applicant(), other_matches: 0, wallet_mismatch: null },
      },
      {
        source: "public_observer",
        endpoint: "https://api.testnet.cregnet.dev",
        observed_at_unix_ms: NOW - 9_000,
        chain_id: "r7",
        tip_height: 24,
        finalized_height: 23,
        outcome: { kind: "no_application" },
      },
    ],
    ...overrides,
  };
}

test("an applicant row names its source, chain height and age", () => {
  const d = describeAdmission(view(), NOW);
  assert.equal(d.headline, "active voting");
  assert.equal(d.tone, "ok");
  assert.equal(d.sourceLine, "From local node · finalized #23 · 10 s ago");
  assert.equal(d.sepolia, "Sepolia confirmed on chain");
  assert.equal(d.stale, false);
});

test("a corroborating transaction stays whole and keeps its source", () => {
  const d = describeAdmission(
    view({
      corroborating_tx: {
        source: "public_observer",
        observed_at_unix_ms: NOW - 40_000,
        tx: { hash: "0xb0e823c0829dd0076cb86a2a2828d1d968b4d23c9f21aa090e71c6987c192225", status: "confirmed", confirmed_block: 12_219_746 },
      },
    }),
    NOW,
  );
  assert.equal(d.corroborating, "Public observer reports tx confirmed 0xb0e823c0…2225 · block #12219746 (40 s ago)");
});

test("an empty applicant list has its own state", () => {
  const d = describeAdmission(
    view({ state: "no_application", selected: null, selected_source: null, selected_observed_at_unix_ms: null }),
    NOW,
  );
  assert.equal(d.headline, "No application for this node");
  assert.equal(d.tone, "muted");
  assert.equal(d.approvals, null);
  assert.equal(d.sepolia, null);
});

test("unsupported and unavailable endpoints are distinct", () => {
  const unsupported = describeAdmission(view({ state: "unsupported", selected: null, selected_source: null }), NOW);
  const unavailable = describeAdmission(view({ state: "unavailable", selected: null, selected_source: null }), NOW);
  assert.notEqual(unsupported.headline, unavailable.headline);
});

test("conflicts are surfaced as errors", () => {
  const d = describeAdmission(view({ state: "conflict", conflicts: ["different identities"] }), NOW);
  assert.equal(d.tone, "err");
  assert.match(d.headline, /^Conflict/);
  assert.deepEqual(d.conflicts, ["different identities"]);
});

test("an old snapshot is marked stale", () => {
  const old = NOW - ADMISSION_STALE_MS - 1_000;
  const d = describeAdmission(view({ selected_observed_at_unix_ms: old }), NOW);
  assert.equal(d.stale, true);
});

test("signer advice depends on the selected stage", () => {
  const signer = { is_validator: true, configured: false, issues: ["CREG_VALIDATOR_ADMISSION_KEY is unset"] };
  const active = describeAdmission(view({ signer_setup: signer }), NOW);
  assert.ok(active.signerAdvice && !active.signerWarning);
  const pending = describeAdmission(
    view({ signer_setup: signer, selected: applicant({ stage: "collecting_approvals", certified_member: false }) }),
    NOW,
  );
  assert.equal(pending.signerWarning, "Signer: CREG_VALIDATOR_ADMISSION_KEY is unset");
});

test("formatAge is coarse and never negative", () => {
  assert.equal(formatAge(-5), "just now");
  assert.equal(formatAge(59_000), "59 s ago");
  assert.equal(formatAge(125_000), "2 min ago");
  assert.equal(formatAge(3_660_000), "1 h 1 min ago");
});
