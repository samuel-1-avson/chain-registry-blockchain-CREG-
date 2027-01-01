# ADR-016: Equivocation slashing (detect, prove, penalize)

- **Status:** Proposed; Phase 1 (governance-mediated penalties) accepted and built, not yet exercised on R7. Increments 1 (detector and evidence) and 2 (detection wired into the node, opt-in, no penalty) are implemented. Increment 2 has run on observer-3 since 2026-11-15 (section 11, steps 1–4 passed); it has not yet seen PBFT traffic because the chain is idle. Evidence version 2 for hybrid votes and the `creg evidence verify-equivocation` command were added with ADR-017 Increment 5a (2026-11-29, section 3.1). The section 9 decisions were resolved on 2026-12-01; the Phase 1 slice (opt-in fix, offline `creg evidence slash-proposal`, Foundry drill, `docs/EQUIVOCATION_SLASH_RUNBOOK.md`) is implemented with tests. On 2026-12-30 detection became always on for validators in fleet builds (section 4, decision 7); other nodes still opt in. No validator has been slashed, and no live submission is authorized by this ADR — each one needs its own maintainer approval.
- **Context/problem (AUD-04):** validators bond 100 tCREG, and `Staking.sol` can slash, but nothing connects a double-sign to a slash. The node has no code path that calls a slashing function, so a validator that signs two conflicting blocks today loses nothing and leaves no record. Economic security is decorative until this exists.
- **Options:** (a) node auto-slashes with a hot key; (b) detect and publish evidence, penalize through Governance; (c) detect and publish evidence, penalize through a validator-confirmed slasher contract; (d) prove the offense on-chain (Ed25519 verifier or ZK).
- **Decision:** (b) now, (c) with the batched contract migration, (d) only if mainnet needs trustless proof. Detection is permissionless and runs on every node, observers included; evidence is self-contained and independently verifiable; penalties stay a governed decision until a contract can enforce them mechanically.
- **Security implications:** see section 7. A signature alone cannot frame a validator, and legitimate view changes cannot be punished.
- **Operational implications:** operators must never run two instances with one validator key and must not restore a validator from a stale backup. Both are real double-signs.
- **Migration implications:** (b) needs no contract change. (c) needs a redesigned `SlashingEvidence.sol` and a `Staking.setSlasher` call, which rides the single contract migration in the audit's phase 2.
- **Rejected alternatives:** see section 8.
- **Revisit conditions:** independent operators exist (slashing is symbolic while one party runs every validator), or the validator set grows enough that governed execution becomes a bottleneck.

## 1. What the existing code gets wrong

`consensus/src/slashing_relay.rs` already contained an `EquivocationDetector`. It was dead code (nothing outside its own test used it) and had defects that would have made it unusable:

| Defect | Consequence |
|---|---|
| The evidence id hashed the two block hashes in the order they were observed | Two honest nodes compute different ids for the same offense, so evidence cannot be deduplicated or referenced. |
| The id omitted the phase | A PREPARE offense and a COMMIT offense at one height and view collide. |
| Evidence held only the votes, not the block headers | The signed message is `creg-pbft-v1:<phase>:<block_hash>`. It binds neither height nor view, so two signatures do not prove they were cast in the same slot. A third party could not check the claim. |
| Signatures were never verified | A forged vote could frame a validator or fill a slot so that a genuine conflict was missed. |
| Every vote was kept forever | Unbounded memory growth. |

Increment 1 replaces it. Details in section 3.

## 2. What is slashable

The node's own signing journal (`node/src/pbft_safety.rs`) already defines what an honest validator never does. Evidence rules mirror it exactly, so anything the journal allows can never be evidence.

| Phase | Slot the journal locks | Conflict (evidence) |
|---|---|---|
| PREPARE | height, parent hash, view | two blocks in the **same height, parent and view** |
| COMMIT | height (`validate_commit_lock` refuses any second COMMIT at a height, even on another fork) | two blocks at the **same height** |

Not evidence: PREPAREs in different views (normal after a view change), PREPAREs on different parents, votes at different heights, and a PREPARE that contradicts the validator's own COMMIT (a possible extension; left out of version 1 to stay conservative).

Real-world hazards that are slashable by this rule and should be in the operator runbook: a hot-standby instance sharing the key, restoring a validator from an old data directory, and wiping the signing journal. The node already refuses to sign without its original journal; operators must not defeat that.

## 3. Evidence (implemented in increment 1)

`consensus::slashing_relay::EquivocationEvidence` is self-contained and portable (JSON):

- the accused public key and validator id, the phase and the height;
- two signed votes, each with the **full block header** it names, ordered by block hash;
- a deterministic `evidence_id = sha256("creg-equivocation-v1|phase|pubkey|height|parent|view|hash_a|hash_b")`, where parent and view are the PREPARE slot coordinates and `any` for COMMIT, and the two hashes are sorted. Every observer derives the same id.

`verify()` checks, with no node state: version; both signatures strictly (`verify_strict`) under the accused key over `creg-pbft-v1:<phase>:<hash>`; each header re-hashes to the signed block hash (the hash commits to height, parent and view); the slot rule above; ordering; and that the id matches the contents.

`EquivocationDetector` verifies each vote's signature before storing it, keeps the first vote per slot, and returns evidence when a second, different vote arrives. It is bounded (`prune_below(height)` plus a capacity backstop that evicts the lowest heights); evidence is kept. `import_evidence` verifies and deduplicates evidence from peers or disk. `slash_reason()` yields `equivocation:v1:<phase>:<evidence_id>`, the string passed to `Staking` so the on-chain `Slashed` event names the evidence.

### 3.1 Version 2: hybrid votes (ADR-017 Increment 5a)

From the ADR-017 activation height `H`, PBFT votes are hybrid Ed25519 + ML-DSA-44 signatures over `M' = "creg-hybrid-sig-v1" || 0x00 || M`. Version 2 evidence carries them:

- each `SignedVote` adds `pq_pubkey_hex` and `pq_signature_hex`, and the evidence adds the accused's `pq_pubkey_hex`, all omitted in version 1, so version 1 files keep their bytes;
- `verify()` checks both votes under the version's scheme and requires them to name the same keys; `verify_at(H)` also requires version 1 below `H` and version 2 from it, so a classical vote at a hybrid height (one only an Ed25519 forger could make) is never evidence;
- the id formula is unchanged and hashes the Ed25519 key, and `slash_reason()` yields `equivocation:v2:<phase>:<evidence_id>`.

The detector and the node's monitor take `H` from the signed spec, check each vote under the scheme for its height, and take the signer's ML-DSA-44 key from the certified runtime set.

**Before citing evidence in a slash proposal**, run `creg evidence verify-equivocation <file|evidence_id> --spec <signed spec>`. It verifies the evidence under the signed spec's `H`, authenticates the validator-set history from the spec (`--history <file>`, or the node's `/v1/public/validator-set-transitions` when omitted; the node is not trusted), and requires the accused to be active at the evidence height with exactly the certified Ed25519 key and, for version 2, the certified ML-DSA-44 key. Evidence proves only that the keys it names signed two conflicting blocks; this check ties those keys to the accused. It prints the slash reason and the accused's certified EVM address, or a JSON report with `--json`. `creg evidence slash-proposal` runs the same verification and then emits the Phase 1 Governance proposal payload (`SlashProposalV1`: target, calldata, description) without signing or sending anything.

## 4. Detection in the node (increment 2, implemented)

Code: `node/src/equivocation_monitor.rs`, hooks in `node/src/p2p.rs`, state methods in `node/src/state.rs`.

- **Always on for fleet validators (2026-12-30).** A node with `CREG_IS_VALIDATOR=true` in a `phase-c-real-fleet` build always detects. `CREG_EQUIVOCATION_DETECTION` cannot turn it off there: any other value is ignored with a warning in the log.
- **Opt-in everywhere else.** On observers and in development builds `CREG_EQUIVOCATION_DETECTION=true` (or `1`, `on`, `yes`) turns it on. Without it every hook returns immediately. (`EquivocationMonitor::from_env` briefly enabled detection when the variable was unset; corrected to strict opt-in — only `true`/`1`/`on`/`yes` enable — with the Phase 1 slice. The observer-3 canary sets `=true` explicitly and was unaffected.)
- **Detection only.** The monitor never signs, never changes what PBFT accepts, and never calls L1.
- **Hook points.** In the `PbftPrepare` and `PbftCommit` handlers, right after `validate_pbft_phase_message` accepts the vote and before `pbft_engine.prepare/commit` (which may suppress a duplicate vote, the very case to catch). In the PRE-PREPARE and reproposal handler, right after taking the state lock and **before** any check that can reject the proposal.
- **Header resolution.** Gossiped votes carry only `{block_hash, validator_id, signature}`. The monitor caches proposal headers seen within 64 blocks below to 4 above the local tip (at most 1,024 headers, at most 16 per height, so one height cannot flood it). Proposals are observed before they are validated, so a header whose text fields exceed 4 KiB is ignored, and the view-change certificate, which is not part of the block hash, is not kept. A vote whose header has not arrived waits up to 120 s (at most 1,024 waiting votes) and resolves when the header arrives. A vote that does not name a 64-hex block hash is refused.
- **Observers detect too.** They see the same gossip and need no journal, so detection can run on observer-3 before any validator, with no signing risk.
- **Persistence.** One JSON file per offense under `<data_dir>/equivocation-evidence/<evidence_id>.json`, written to a temporary file and renamed. This replaces the column family proposed earlier: a new RocksDB column family would stop the previous binary from opening the data directory, which would break a canary rollback. Files are reloaded and **re-verified** at start; a file that fails verification is skipped and logged.
- **Limit per validator.** A node records at most 32 offenses per validator key, counting those reloaded at start, and then stops checking that key's votes (`votes_skipped` in the API). Each offense is a synced file written under the node state lock, so without a limit one hostile validator could fill the disk and stall the node. The contract ejects at the third slash, so 32 is ample.
- **Pruning.** `on_block_committed` prunes headers and remembered votes more than 64 blocks below the finalized height. Evidence is kept.
- **Surface.** `GET /v1/public/evidence/equivocation` (enabled flag, counters, all evidence) and `GET /v1/public/evidence/equivocation/{evidence_id}`, both in the OpenAPI document. Metrics: `creg_equivocation_detection_enabled`, `creg_equivocation_evidence`, `creg_equivocation_tracked_votes`, `creg_equivocation_pending_votes`, `creg_equivocation_votes_rejected_total`, `creg_equivocation_persist_failures_total`. Alerts in `testnet/monitoring/creg-alerts.yml`: `CregEquivocationDetected` (critical, any evidence) and `CregEquivocationEvidenceNotPersisted` (warning). Each offense also logs `[EQUIVOCATION] ...` at error level.
- **Still to do (increment 3).** An explorer view. The CLI check exists as `creg evidence verify-equivocation` (section 3.1).

## 5. Penalty paths

| Phase | Mechanism | Needs |
|---|---|---|
| **1, now (built)** | Each approving Governance signer independently runs `creg evidence verify-equivocation`, then a signer submits a proposal built offline by `creg evidence slash-proposal` calling `Staking.slashSeverity(validatorEvm, Critical, evidence.slash_reason())`. Two signers approve; execution is immediate at the threshold on R7 and R9.1. Current `Governance.sol` queues it for at least 48 hours, and the accused could start unbonding in that time, so the exact-amount call is used there (runbook section 3). Procedure, dedup check and abort criteria: `docs/EQUIVOCATION_SLASH_RUNBOOK.md`. | Nothing on-chain. The verify report carries the accused's EVM address from the certified set at the evidence height. Governance has no evidence-id dedup, so dedup is procedural (runbook section 4). An already-unbonding accused takes the exact-amount `Staking.slash` path (`--exact-amount-wei`), because `slashSeverity` percentages use publisher stake off the Active path. |
| **2, contract migration** | Deploy a redesigned `SlashingEvidence` and authorize it with `Staking.setSlasher`. Validator nodes that independently verified the evidence submit a confirmation; at the quorum (3 today), after the window (3 days) and a `MIN_EXECUTE_DELAY` (1 day), the contract slashes and pays the reporter 10%. Fully mechanical, with a built-in delay instead of a separate timelock. | The existing contract cannot be deployed as-is: it slashes `stakedBalance` (publisher stake, not validator stake), calls `Reputation.penalizeFalseApproval` which only Governance may call, needs `setSlasher` authorization it never gets, refuses evidence against unbonding validators, has no evidence-id dedup, a fixed quorum of 3, no proof checking, and never pays the reward. Redefine it around `evidence_id` — one candidate shape mirrors `Staking.approveByConsensus` (an EIP-712 bundle of ≥2/3 active-validator signatures over the evidence id), so validators sign off-chain and anyone relays — and audit it independently. Any contract-side fix, including the `slashSeverity` unbonding base, rides the coordinated redeployment (R7's Staking/Registry predate the 2026-11-14 fixes and are not upgradeable in place). |
| **3, if mainnet needs it** | On-chain proof through an Ed25519 verifier or the retired `DoubleSignProof` circuit. | Large gas or ZK cost; only for trustless penalties. |

**Timing.** `Staking.UNBONDING_PERIOD` is 14 days. A validator can be slashed while unbonding but not after withdrawing, so detection to execution must finish well inside that window. Phase 1 budget: seconds to detect, under a day to verify and propose, up to three days to vote, leaving about ten days of margin. The execution delay in current `Governance.sol` takes 48 hours of that (at most three days).

**Effect on the validator.** `slashSeverity` takes the severity percentage (Critical is 30%) of the active validator stake, increments `slashCount`, and ejects to unbonding at the third slash or when the stake reaches zero. Slashed funds go to `slashPool`, not a burn. One Critical slash on a minimum-stake validator leaves 70 CREG — below the 100 CREG admission minimum, which the contract does not recheck — and the validator stays Active; leaving the set needs the third slash (100 → 70 → 49 → 34.3 CREG, then unbonding) or zero stake, after which the epoch advance drives a certified validator-set transition effective at the next block. Unbonding slashes via `slash(amount)` do not increment `slashCount` and are impossible after withdrawal. Pinned by `contracts/test/EquivocationSlashPhase1.t.sol`.

## 6. Testing

- Done: 18 unit tests on the detector and evidence (slot rules for both phases, order-independent ids, forged votes, tampering, JSON round trip, pruning, capacity).
- Done (increment 2): 9 monitor tests (disabled monitor inert, evidence saved and reloaded, vote before header, waiting-vote expiry, tip window, per-height flood cap, forged votes, pruning, tampered saved file rejected) and an API test that drives the real node-state hooks with two conflicting proposals and checks the served evidence verifies on the client.
- Done (Phase 1 slice): opt-in parsing tests for the monitor; CLI tests that the verify report carries the accused's EVM address and that `slash-proposal` encodes `slashSeverity`/`slash` calldata per the ABI layout, refuses missing contracts and bad addresses, and bounds the exact amount; `EquivocationSlashPhase1.t.sol` drills the governed slash end to end on local contracts (proposal execution at 2-of-3, three-strikes ejection, unbonding exact-amount path, post-withdrawal immunity, no-dedup hazard).
- Done (2026-12-30): monitor tests that fleet validators always detect while other nodes opt in, that oversized headers and view-change certificates are not cached, that a malformed block hash is refused, and that evidence per validator is limited across restarts.
- Still open: a gossip-level test with four validators, including a hostile leader sending conflicting PRE-PREPAREs (blocked by the missing four-validator fixture noted in AUD-03).
- Drill: in staging, run two instances with one key and confirm that every observer records identical evidence within seconds and that a governed slash executes on a Sepolia fork. The fork/live part needs explicit approval per incident; the local-contract equivalent above stands in until then.

## 7. Security analysis

| Concern | Position |
|---|---|
| Framing an honest validator | Requires its signature on two conflicting blocks. Detector and verifier both check signatures strictly, so forged votes are rejected. |
| Framing by an Ed25519 forger (ADR-017) | From `H` a quantum attacker who recovers a validator's Ed25519 key still lacks its ML-DSA-44 key. Classical evidence at a hybrid height is refused by `verify_at`, and evidence signed with the attacker's own ML-DSA-44 key is refused by `creg evidence verify-equivocation`, which requires the key certified for the accused at that height. Below `H` such a forger can frame a validator, as it can forge its votes. |
| Punishing a legitimate view change | Impossible by construction: the rules are the journal's own, and different-view PREPAREs are excluded. |
| Evidence spam | Verification is two Ed25519 checks. Ids are deterministic, so duplicates collapse; storage is a few KB per distinct offense, and a node keeps at most 32 per validator key (section 4). |
| Stolen validator key | An attacker who equivocates with a stolen key gets the victim slashed. Evidence cannot tell the two apart. Mitigation is key custody (KMS/hot-key handling) and fast rotation, not this mechanism. |
| Detection gaps | A vote whose block header the node never saw cannot become evidence. Observing from several nodes and caching rejected proposals narrows this; it cannot be closed completely. |
| Reorgs and rollbacks | The journal forbids a second COMMIT at a height even across forks, so a legitimate rollback does not make an honest validator slashable. |
| Alpha reality | One operator runs every validator, so a slash today is symbolic. The value of building it now is the evidence trail and the rehearsed process. |

## 8. Rejected alternatives

- **Node auto-slashes.** Would give a validator's hot key or the node an L1 slashing authority, enlarging the blast radius of a node compromise. Slashing authority stays with Governance or a governed contract. Reconsidered and declined again on 2026-12-30, when the remediation plan proposed relaying evidence to `SlashingEvidence.sol` from the node: besides the authority problem, the current contract could not execute such a slash (section 5, phase 2).
- **Slash on any two different votes.** Ignores slot rules and would punish normal view changes.
- **Put evidence in a CREG block as `Transaction::Slash` first.** Worth doing later for ordering and transparency (the variant exists and carries a reason string), but it adds a consensus-visible state change that needs its own rules; not required for detection or for phase 1.
- **ZK proof only.** The retired `DoubleSignProof` circuit and `ZKSlashingVerifier` add trusted-setup and audit cost for no testnet benefit.

## 9. Decisions needed — resolved 2026-12-01 (Phase 1)

| # | Decision | Resolution |
|---|---|---|
| 0 | Which path first | Phase 1 (governance-mediated) now; Phase 2 with the batched contract migration. No live submission without maintainer approval for that specific evidence. |
| 1 | Penalty per proven offense | Critical (30%) per distinct `evidence_id`, PREPARE and COMMIT alike, through `slashSeverity` (Active) or exact-amount `slash` (unbonding). No extra ejection policy: the contract's three-strike/zero-stake rules govern exit, and a sustained double-signer produces many evidence ids. |
| 2 | Who may publish and submit | Anyone may deliver evidence (detection is permissionless). A Governance signer submits a payload built offline by `creg evidence slash-proposal`; each approving signer verifies independently and signs with their own wallet tooling. No node or repo tool holds an L1 key or sends the transaction. |
| 3 | Reporter reward | None in phase 1; revisit the 10% in the redesigned contract for phase 2. |
| 4 | Evidence retention | Keep indefinitely (a few KB each), with the verify reports and proposal payload (runbook section 7). |
| 5 | Wider evidence scope | Deferred. PREPARE-versus-own-COMMIT evidence only after the v1 rules have run without false positives. Package-vote double-signing (today silently dropped by `aggregate_vote_v4_quorum`) becomes evidence only under a narrow future definition — same package, content hash and committee/authority height, *opposite* verdict, both votes consensus-grade — as a separate evidence type, detection-first; not in the Phase 1 slice. |
| 6 | Who verifies in the alpha | Each approving Governance signer, using `creg evidence verify-equivocation` on the pinned incident bundle (runbook section 2) — not a single maintainer verification. |
| 7 | Detection default | **Superseded 2026-12-30:** always on for validators in fleet builds, opt-in for every other node (section 4). The 2026-12-01 resolution was opt-in for every node: only `true`/`1`/`on`/`yes` enable, and unset or unrecognized values are off. That rule still applies to observers and development builds. |

## 10. Increments

1. **Done:** detector and evidence in `consensus`, with tests.
2. **Done, canary running:** detection wired into the node (proposal cache, hooks, file persistence, metrics, API, alerts), opt-in and detection only. Running on observer-3 since 2026-11-15 (section 11). Next: PBFT traffic and a day of watching on observer-3, then the other observers, then validators. Since 2026-12-30 validators in fleet builds detect from their first start, so on a new network the day of watching covers them too.
3. **Mostly done:** `creg evidence verify-equivocation` CLI (done with ADR-017 Increment 5a); `creg evidence slash-proposal` and the operator runbook (`docs/EQUIVOCATION_SLASH_RUNBOOK.md`) with the Phase 1 slice. Still open: an explorer view.
4. **Done locally:** governed-slash drill as Foundry tests on locally deployed contracts (`EquivocationSlashPhase1.t.sol`); operator guidance published as the runbook. A Sepolia-fork or live rehearsal remains open and needs explicit per-incident approval; the canary also still needs its day of real PBFT traffic (section 11, step 5) before penalties are exercised for real.
5. With the batched contract migration: redesign `SlashingEvidence` (section 5 lists why the current one cannot ship), fix the `slashSeverity` unbonding base, authorize the new contract as a slasher, and run the confirmation flow.

## 11. Canary on observer-3 (increment 2)

The same pattern as the r33 smoke test (`docs/testnet-heal-evidence/2026-11-14-r33-observer3-smoke/`), with one extra environment line. Observer-3 is the right first node: it sees all PBFT gossip, holds no signing key, and already has a rehearsed swap and rollback.

1. **Build** a node image from a commit that contains increment 2 (Cloud Build, Rust 1.93.0, `phase-c-real-fleet`, `node-runtime` target), and record its digest and the `/app/creg-node` SHA-256.
2. **Back up** the observer-3 data directory while the node is stopped, and keep the current container stopped but not removed, exactly as for r33.
3. **Start** the new image with the unchanged `node.env` plus `CREG_EQUIVOCATION_DETECTION=true`, the same ports, data mount and scanner mount.
4. **Check** within a few minutes:
   - the log line `Equivocation detection enabled (detection only, no slashing; ADR-016)`;
   - `GET /metrics` shows `creg_equivocation_detection_enabled 1` and `creg_equivocation_evidence 0`;
   - `GET /v1/public/evidence/equivocation` returns `"detection_enabled": true` and an empty `evidence` list;
   - the usual readiness checks still pass (spec verified, tip and hash unchanged, 4 of 4 validators, peers > 0, no new errors).
5. **Watch** for at least one full day of PBFT traffic (a canary publish produces some): `creg_equivocation_votes_rejected_total` and `creg_equivocation_pending_votes` should stay near zero, and `creg_equivocation_evidence` must stay 0 on an honest fleet. Any evidence on an honest fleet is a bug to investigate before going further.
6. **Optional drill (staging only):** run a second instance with a copy of one validator's key so it double-signs, and confirm observer-3 records exactly one piece of evidence that `verify()` accepts.

**Rollback** needs no data step: on an observer unset the variable, or swap back to the previous container. A fleet validator has no switch, so rolling back means running the previous image. The evidence directory is plain files that older binaries ignore, and no column family was added to the chain database.

### 11.1 Canary result (2026-11-15)

Evidence: [`docs/testnet-heal-evidence/2026-11-15-r34-observer3-equivocation-canary/`](../testnet-heal-evidence/2026-11-15-r34-observer3-equivocation-canary/README.md).

| Step | Outcome |
|---|---|
| 1. Build | Done. Cloud Build `841d0700…` from `d67e9204`; registry digest `47503cb1…`, config digest `7b954e40…`, `/app/creg-node` `2171ba81…`, checked at every hop. |
| 2. Back up | Done. r33 container kept stopped as `creg-phase-c-r7-o3-r33-before-r34`; data copy `data-before-r34-20261115T094922Z`, checked with `diff -r`. |
| 3. Start | Done at 09:49 UTC. The flag is passed with `docker run -e`, so `node.env` is unchanged byte for byte. |
| 4. Check | Passed. Startup log line, `creg_equivocation_detection_enabled 1`, `creg_equivocation_evidence 0`, endpoint enabled and empty, and every r33 readiness check. 0 ERROR lines; the observer journal warning (125 lines in r33's last 10 minutes) no longer appears. |
| 5. Watch | **Open.** The chain is idle, so the detector has observed 0 votes. Needs one canary publish for a PBFT round, then at least a day of watching. |
| 6. Drill | Not run (optional, staging only). |
