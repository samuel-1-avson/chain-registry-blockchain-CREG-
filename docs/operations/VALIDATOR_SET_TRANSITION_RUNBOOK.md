# Certified Validator-Set Transition Runbook

A `AuthenticatedValidatorSetSnapshot` transition changes the live validator set
without editing or re-signing the bootstrap `chain-spec.json`. It is a snapshot
of the next set that is signed by a quorum of the **preceding** active set and
anchored to the current chain tip. The node stores the certified snapshot in
its validator-set history; from `effective_from_height` onward the new set
proposes, votes, and finalises blocks.

This runbook is drawn from the first live execution on R9.1 (2026-12-22, adding
`r9-val-5`); see the execution record at the end.

## 1. Rules the node enforces

- **Bootstrap spec is immutable.** Never modify or re-sign `chain-spec.json` to
  add or remove a validator on a running chain. The genesis validator set is a
  local trust anchor and cannot be replaced through the transition endpoint.
- **Snapshot shape** (`crates/common/src/validator_snapshot.rs`):
  `schema_version` (1), `effective_from_height`, `previous_block_hash`,
  `previous_validator_set_hash`, `validators` (the full new set),
  `validator_set_hash` (canonical hash of the new set), and
  `transition_signatures`.
- **Tip anchor.** At submission the endpoint requires
  `effective_from_height == tip_height + 1` and
  `previous_block_hash == tip_hash`; otherwise it rejects with `409 Conflict`.
  Collecting signatures freezes the chain tip you are replacing — if a block
  lands while you collect witnesses, rebuild the snapshot at the new tip.
- **Quorum of the prior set.** Signatures must come from distinct members of the
  set active at `effective_from_height - 1` (the signed bootstrap set or the
  last certified snapshot), with at least `floor(2n/3) + 1` signers:
  3 of 4, 4 of 5, 3 of 3. Each signature is over
  `validator_set_transition_message(snapshot)`, which binds the domain string,
  service, effective height, previous block hash, previous set hash and new set
  hash.
- **Hybrid signatures (ADR-017).** When `effective_from_height` is at or above
  the signed `hybrid_signature_activation_height` (R9.1: `1`), every witness
  entry must carry both the Ed25519 `signature` and its ML-DSA-44
  `pq_signature`. Below that height `pq_signature` is omitted. Once a hybrid
  transition is recorded, history never returns to Ed25519-only witnesses.
- **Continuity.** `previous_validator_set_hash` must match the canonical hash of
  the preceding set and `validator_set_hash` the canonical hash of
  `validators`; the node verifies the certificate against the prior set before
  persisting it.
- **Two digests.** `validator_snapshot_certificate_hash` identifies the
  transition independently of which valid signers were collected;
  `validator_snapshot_witness_hash` is an audit digest of the exact signature
  set. Either quorum subset certifies the same transition id.

## 2. Preparation

1. **Sync and agree on the anchor.** Read `/v1/blocks/:height` (or
   `/v1/status`) on every validator; all must report the same tip height and
   hash. Record the tip hash. Freeze new package submissions until the
   transition is accepted.
2. **Prepare the new member's host** (standard validator setup):
   - generate Ed25519 + ML-DSA-44 seeds locally with `validator_pq_keytool
     keygen`, run `bind --node-id <id> --chain-id <chain_id>`, verify `ok`;
   - derive a fresh EVM identity for the roster entry;
   - seed files owned by uid `10002`, mounted read-only into the node container
     at `/run/creg`;
   - pull the exact node image digest and kubo used by the rest of the fleet.
3. **Decide the roster entry.** Copy the fields of an existing member
   (`id`, `alias`, `pubkey`, `pq_pubkey`, `pq_binding_signature`,
   `eth_address`, `stake`, `reputation`, `performance_score`, `status`) and
   replace the key/identity fields with the new member's public output. Keep
   the rest of the set byte-identical.

## 3. Build, certify, and submit

1. **Build the unsigned snapshot** with a small helper linking the `common`
   crate so `previous_validator_set_hash` and `validator_set_hash` come from
   `canonical_validator_set_hash` and the field set is exact
   (`#[serde(deny_unknown_fields)]` rejects extras). Set
   `effective_from_height = tip_height + 1`, `previous_block_hash = tip_hash`.
   Serialize as JSON.
2. **Collect witness signatures without moving keys.** Copy the unsigned
   snapshot to each chosen witness host. On each host, sign
   `validator_set_transition_message(snapshot)` with that validator's Ed25519
   key and (above activation height) its ML-DSA-44 key, producing one
   `ValidatorSetTransitionSignature { validator_id, validator_pubkey, signature,
   pq_signature }` per signer. Never copy seeds between hosts.
3. **Combine and verify offline.** Merge the signature entries into
   `transition_signatures`, then run the node's
   `AuthenticatedValidatorSetSnapshot::validate_against(previous_set,
   activation_height)` on the assembled certificate and confirm it passes.
   Print both `validator_snapshot_certificate_hash` (log it for the change
   record) and `validator_snapshot_witness_hash`.
4. **Start the candidate.** On the new host launch the node in candidate mode
   (`CREG_ADMISSION_AUTO_ACTIVATE=true`, no `CREG_IS_VALIDATOR`) with its keys
   mounted, and let it sync to the anchored tip through the normal peer/history
   sync before submission.
5. **Submit to an active validator.**
   `POST /v1/validator/set-transitions` with the certificate as the JSON body.
   Success is `202 Accepted` with
   `{"accepted": true, "effective_from_height": N, "validator_set_hash": "…"}`.
   `409` means the tip moved, the anchor is wrong, or the certificate does not
   extend the local history; `401` means the certificate is invalid or lacks a
   prior-set quorum; `400` means malformed JSON. Fix the snapshot and rebuild
   it rather than retrying blind. The node persists the certificate, refreshes
   its runtime validator set, runs candidate auto-activation, and broadcasts
   the transition to peers.

## 4. Post-transition verification

1. **All nodes converged:** `GET /v1/validator/set-transitions` on every node
   returns the same certificate (by `validator_snapshot_certificate_hash`), and
   `/v1/status` reports the new `validator_count` and `total_stake`.
2. **Candidate activation:** the new node logs candidate activation for the
   effective height and reports `is_validator: true`.
3. **P2P mesh:** every node lists all peers established on the P2P port. If the
   new node is accepted as a validator but has fewer P2P links than expected,
   fix connectivity before relying on its vote.
4. **Restart for full vote fan-out.** Persistent history keeps the new member
   active across restarts. Restart the existing validators with the complete
   peer/seed list so they include the new member when collecting approvals.
5. **Propose a benign package.** After the effective height block finalises,
   check the header's `validator_set_hash` equals the new set hash. Then submit
   one more package and confirm its `validator_signatures` list **includes the
   new validator id** (quorum arithmetic may let the first block finalise with
   the old members alone — e.g. 4 of 5). Confirm every node reports the same tip.
6. **Public surface:** check the explorer/edge API list the new validator count
   and the transition history.

## 5. Pitfalls from the R9.1 rollout

- **Per-subnet P2P cap.** When all validators share one cloud VPC subnet
  (e.g. `/24`), AntiSybil's default per-subnet peer cap (`3`) rejects the
  fourth peer. Set `CREG_P2P_MAX_PEERS_PER_SUBNET` (or `CREG_SUB_CAP_V4`) to at
  least the fleet size on **every** node and include all peers in
  `CREG_P2P_SEEDS` / `CREG_PEERS`. Without this the new node remains isolated
  even though it is in the certified set.
- **First block can pass without the newcomer.** With a 4-old/1-new roster the
  4 remaining validators still meet the 5-member quorum. Do not accept that as
  proof of activation; verify a later block's approver list names the new
  validator.
- **History persistence.** The new member boots in validator mode only because
  its persisted `validator-set-history.json` carries the certified snapshot;
  preserve the data directory across restarts (bind mount) and back up the
  identity keys separately.
- **uid 10002.** Data and key directories must be owned by uid `10002` (nsjail
  sandbox), and key files remain mode 0600.

## 6. Live execution record — R9.1, 2026-12-22

- Chain: `creg-r9-testnet-2026-12-21` (bootstrap 4-member `chain-spec.json`
  unchanged; sha256 `7cea199c…d9d72e`).
- Transition: effective from height **2**; `previous_block_hash`
  `f6a79ca6…1781ebfb` (block 1); `previous_validator_set_hash`
  `f63166c6…bb26e253`; `validator_set_hash`
  `e3f4afa8…80a62d4d`; hybrid activation height 1.
- Witnesses: `r9-val-1`, `r9-val-2`, `r9-val-3` (3-of-4 quorum, Ed25519 +
  ML-DSA-44). `validator_snapshot_certificate_hash`
  `2d5c88bef814948e8220f4308a7fa41abed366e18964487d55184a295adb92b5`;
  `validator_snapshot_witness_hash`
  `34bd633bef3e7658950f581b1c5da2bb4fc4bd2a83a9ca9c86f8cdc0944b0e6c`.
- New member: `r9-val-5`, ed25519 `50759efe…023c8c`, eth address
  `0x01f5ddf3b467e429f67b4fbfc2f58c2e912954e3`, key_id `c5a13bc2…e98894`,
  stake 100. Fresh identity (not an L1 R9 staking wallet); admission came from
  the certified prior-set quorum.
- Submission: `POST /v1/validator/set-transitions` on `r9-val-1` returned
  `202 Accepted`; all nodes moved to `validator_count = 5`, `total_stake = 500`.
- Resulting blocks: block 2 `de1e8d10…89d92457` (first block under the new set,
  proposer `r9-val-3`, approved by `r9-val-1/2/3/4`); block 3 `04cf0257…ce827664`
  (proposer `r9-val-1`, approved by `r9-val-1/3/4/5` — `r9-val-5`'s first vote).
  All five nodes at tip 3; public edge API serves the same 5-validator chain.

## 7. References

- `crates/common/src/validator_snapshot.rs` — snapshot struct, canonical set
  hash, transition message, certificate/witness hashes, `validate_against`.
- `crates/node/src/validator_set_history.rs` — `validate_transition_at_tip`,
  `record_authenticated`, history persistence and ADR-017 hybrid rule.
- `crates/node/src/api/validator_api.rs` — `POST/GET
  /v1/validator/set-transitions`, candidate auto-activation, transition gossip.
- `docs/VALIDATOR_ONBOARDING_CHECKLIST.md` — validator onboarding and the
  Sepolia admission flow that can precede a transition.
- `docs/operations/DEPLOYMENT.md` — node fleet deployment basics.
