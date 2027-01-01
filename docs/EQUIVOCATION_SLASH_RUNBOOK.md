# Equivocation slash runbook (ADR-016, Phase 1)

Governance-mediated slashing of a validator proven to have double-signed PBFT
block votes. This is the operator procedure for Phase 1 of
[ADR-016](./adr/ADR-016-EQUIVOCATION-SLASHING.md). It covers one offense at a
time, from a detection alert to a confirmed on-chain slash and validator-set
exit.

**Guardrails**

- Policy (ADR-016 section 9, resolved): **Critical — 30% of validator stake —
  per distinct `evidence_id`**, for PREPARE and COMMIT alike. Ejection happens
  only by the contract's own rules (third slash → unbonding, zero stake →
  withdrawn). No reporter reward in Phase 1.
- **Nothing in this repo signs or sends an L1 transaction for slashing.**
  `creg evidence slash-proposal` builds a payload offline; Governance signers
  submit and vote with their own wallet tooling.
- **No live submission without explicit maintainer approval for that specific**
  evidence. A slash cannot be undone once it executes. When that happens depends
  on the deployed Governance contract (section 0, step 2): the R7 and R9.1
  contracts execute at the threshold vote; current source queues the proposal
  for at least 48 hours first.
- Never act on `EquivocationEvidence::verify()` alone. The only accepted gate
  is `creg evidence verify-equivocation`, which also checks the accused's keys
  against certified validator-set history at the evidence height (for v2
  evidence this includes the ML-DSA-44 key).

## 0. Before first use (read-only, once per deployment)

1. Confirm the signed chain spec pins the `staking` and `governance` contract
   addresses you are about to use, and re-run the deployed-bytecode vs source
   comparison described in whitepaper section 10 for those two contracts.
   The Phase 1 flow assumes the deployed `slashSeverity` / `slash` /
   `submit` / `vote` semantics match the source in `chain-registry/contracts/`;
   any unexplained difference is a stop. The execution delay is an expected
   difference for R7 and R9.1 (step 2).
2. Read `Governance.signerCount()` and `threshold()` with `eth_call` and
   confirm they match the expected signer set. Read `timelockDelay()` as well.
   A number is the delay in seconds between approval and `execute`; a revert
   means the contract predates the delay and the threshold vote executes the
   slash. The choice of call (section 3) and the final steps (section 6)
   depend on it. Read `Staking`s view of the
   accused (section 3) the same way.
3. Confirm the detecting node reports `creg_equivocation_detection_enabled 1`
   in `/metrics`. Validators in fleet builds always detect (images built
   before 2026-12-30 do not). Observers and development builds are opt-in:
   unless they set `CREG_EQUIVOCATION_DETECTION=true`, they record nothing.

## 1. Preserve the evidence

On a `CregEquivocationDetected` alert (or a `[EQUIVOCATION]` error log):

1. Copy `<data_dir>/equivocation-evidence/<evidence_id>.json` from the
   detecting node and record its SHA-256. Also fetch it once through
   `GET /v1/public/evidence/equivocation/<evidence_id>` and confirm both
   copies decode to the same `evidence_id`.
2. Export the validator-set history **now** and pin it as a file
   (`GET /v1/public/validator-set-transitions`). Verification must use the
   pinned file (`--history`), not a later fetch, so every verifier checks
   the same history.
3. Note the signed spec (and `.sig`) used. Keep evidence, history and spec
   together as the incident bundle. Evidence is public-safe (public keys,
   headers, signatures); keys and credentials never belong in the bundle.

## 2. Verify — twice, independently

Each approving Governance signer runs this on their own machine, from the
incident bundle, before voting:

```bash
creg evidence verify-equivocation <evidence.json> \
  --spec <chain-spec.json> --history <history.json> --json
```

Both runs must succeed and agree on `evidence_id`, `validator_id`,
`eth_address` (the staking account to slash), `phase`, `height` and
`slash_reason`. Any failure — signature, slot rule, hybrid height rule,
certified-key mismatch, accused not active at the evidence height — is an
abort (section 8), not something to vote around.

## 3. Read the accused's staking state and pick the call

Read the tuple `Staking.validators(<eth_address>)` =
`(stake, state, unbondingAt, slashCount, ejectedAt, appliedAt)` with
`eth_call`, and choose:

| State | Call | Why |
|---|---|---|
| `Active` | `slashSeverity(account, Critical, slash_reason)` | 30% of validator stake, increments `slashCount` |
| `Unbonding` | `slash(account, floor(stake * 30 / 100), slash_reason)` | `slashSeverity` percentages use *publisher* stake off the Active path, so it reverts for a pure unbonding validator |
| `Withdrawn` / other | **Stop** | Nothing is slashable; record the incident only |

**With an execution delay, use the exact-amount `slash` call for an `Active`
accused too.** The accused can see the queued proposal and start unbonding
before it executes, and `slashSeverity` then reverts. `slash` with an exact
amount works in both states, and still increments `slashCount` if the accused
is `Active` when it executes. The amount is fixed when you build the proposal:
if another slash lands during the delay, it is no longer 30% of the remaining
stake, and it reverts if it exceeds that stake.

For the unbonding path, re-read `stake` immediately before submission (a prior
slash changes the base) and compute the deadline: execution must land before
`unbondingAt + UNBONDING_PERIOD` (14 days), after which the stake can be
withdrawn. Budget for the whole flow:

| Step | Budget |
|---|---|
| Detect → evidence file | seconds |
| Preserve + two independent verifications | < 1 day |
| Dedup check + build proposal | < 1 day |
| Submit → threshold | same day; proposals expire after the 3-day voting period |
| Threshold → execution | none on R7 and R9.1; 48 hours with the execution delay (governance can raise it to 3 days) |
| **Total, no delay** | **≤ 3 days, ~11 days inside the unbonding deadline** |
| **Total, 48-hour delay** | **≤ 5 days, ~9 days inside the unbonding deadline** |

## 4. Dedup check (mandatory)

The contracts have no evidence-id dedup: the same evidence proposed twice
slashes twice. Before building a proposal:

1. Search `Staking` `Slashed` logs (`eth_getLogs`) for this account and check
   every `reason` against this evidence's `slash_reason`.
2. Scan existing Governance proposals (`proposalCount`, `getProposal`) for a
   description or call naming this `evidence_id`, including pending and queued
   ones (status 0 and 3).

A hit means this offense was already handled (or is in flight): stop and
reconcile instead of proposing again.

## 5. Build the proposal (offline)

Active accused, contract without an execution delay:

```bash
creg evidence slash-proposal <evidence.json> \
  --spec <chain-spec.json> --history <history.json> --json > proposal.json
```

Unbonding accused, or any accused when the contract has an execution delay (30%
computed from the stake read in section 3):

```bash
creg evidence slash-proposal <evidence.json> \
  --spec <chain-spec.json> --history <history.json> \
  --exact-amount-wei <floor(stake * 30 / 100)> --json > proposal.json
```

The second signer rebuilds the payload independently from the same bundle.
Both `proposal.json` files must have byte-identical `target`, `call_data` and
`description`. Decode `call_data` with your wallet tooling and confirm it is
exactly `(eth_address, 2, slash_reason)` (severity) or
`(eth_address, amount, slash_reason)` (exact) before anyone submits.

## 6. Submit and vote

1. Signer A calls `Governance.submit(target, call_data, description)` from
   `proposal.json` and records the proposal id.
2. Each approving signer votes only after their own section 2 verification
   and section 5 rebuild match. Without an execution delay, the second approval
   executes the slash in the same transaction.
3. With an execution delay, the second approval queues the proposal instead.
   Read `Governance.getQueue(id)` = `(executeAfter, expiresAt, cancelVotes)`,
   and re-read the accused's `stake` and `state` before `executeAfter`. If the
   slash is no longer right, two signers call `voteCancel(id)`. Otherwise any
   signer calls `execute(id)` as soon as `executeAfter` has passed; the
   proposal expires 14 days later. A failed `execute` changes nothing and can be
   tried again.
4. Record proposal id and transaction hashes in the incident bundle.

## 7. Confirm the effect

1. `Slashed(account, amount, reason)`: `reason` must equal this evidence's
   `slash_reason`; `amount` must equal 30% of the stake at execution (the
   Active path) or the exact amount (unbonding path). Read `slashCount`,
   `stake`, `state` and `slashPool` again and compare with section 3.
2. One slash leaves the validator Active (at 70% stake, below the admission
   minimum — the contract does not recheck it). On the third slash, or at
   zero stake, the validator leaves the Active set and `validatorSetEpoch`
   advances. Nodes then drive a certified validator-set transition from the
   L1 state; it takes effect at the **next block**. On an idle chain that can
   wait for the next package — confirm the new set through the public API
   (`/v1/public/validator-set-transitions`, validator list) before calling
   the incident closed.
3. Keep the evidence file, both verify reports and `proposal.json` with the
   incident record indefinitely (each is a few KB). Publish the evidence with
   the incident note; anyone must be able to re-run section 2.

## 8. Abort criteria

Stop and investigate instead of proposing when any of these holds:

- Either independent verification fails or the two reports disagree.
- The dedup check finds this `evidence_id` / `slash_reason` already used.
- The accused is `Withdrawn` (or was never a validator) on L1.
- Deployed bytecode differs from source in ways section 0 cannot explain.
- Evidence appears on a fleet believed honest. Per ADR-016's canary rules
  that is a detector bug until proven otherwise — preserve everything, slash
  nothing, and reproduce before any proposal.
- The likely cause is an operator accident this protocol deliberately treats
  as a real double-sign (two instances sharing one key, stale-backup restore,
  wiped signing journal). That judgment belongs to the signers explicitly,
  with the accident documented — never silently waived after the fact.

## 9. Drills (never on the live validator set)

- Contract flow: `forge test --match-contract EquivocationSlashPhase1Test`
  (local deployments only) covers proposal execution, three-strikes ejection,
  the unbonding exact-amount path, post-withdrawal immunity and the
  no-dedup hazard in section 4.
- Detection drill, staging only: run a second instance with a copy of one
  staging validator's key so it double-signs, and confirm every detecting
  node records one identical `evidence_id` that
  `creg evidence verify-equivocation` accepts, and that sections 3–5 produce
  identical payloads on two machines.
- A fork-of-live rehearsal or any transaction against the live contracts
  needs its own explicit approval; this runbook does not grant it.
