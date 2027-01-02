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
- **No change to a decided height.** A node refuses a transition (`409`) for a
  height where it already holds a block made under another set, already signed
  a COMMIT for one, or has seen a quorum of PREPARE votes for one. Installing it
  would leave that block without the set that verifies it. Gossip and history
  sync apply the same rule. A validator that only saw the PREPARE votes follows
  the transition once a peer serves the block at that height under the new set,
  so its `CREG_PEERS` must be set.
- **Witness signatures do not stop a block.** When nodes approve an admission or
  a key update themselves, each approval also stops that node from voting at the
  height under the current set (ADR-017, section 10.9). `creg validator
  transition sign` runs outside the node and cannot do that. The next block can
  therefore still be finalized under the current set while you collect
  witnesses, which is why step 1 below needs a quiet chain.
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
- **Removal applies to genesis validators too.** From `effective_from_height`
  a validator that the new set leaves out cannot start as a validator or be
  activated automatically, even if `chain-spec.json` names it. The same applies
  when a configured `CREG_WEAK_SUBJECTIVITY_CHECKPOINT` leaves it out.
- **L1 state never overrides a certificate.** Once a node has a certified
  transition or a configured checkpoint, it neither applies nor records the
  validator list it reads from the staking contract.
- **Two digests.** `validator_snapshot_certificate_hash` identifies the
  transition independently of which valid signers were collected;
  `validator_snapshot_witness_hash` is an audit digest of the exact signature
  set. Either quorum subset certifies the same transition id.

## 2. Preparation

1. **Sync and agree on the anchor.** Read `/v1/blocks/:height` (or
   `/v1/status`) on every validator; all must report the same tip height and
   hash. Record the tip hash. Freeze new package submissions until the
   transition is accepted. Then check `GET /v1/consensus/pbft` on every
   validator (private RPC): no round above the tip may be in a phase other than
   `finalised` or `failed`. An unchanged tip alone does not show this.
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

### Quorum increase readiness

On a hybrid-configured network such as R9.1, a transition that raises the
PBFT vote threshold needs every member of the proposed roster ready. For a
four-to-five transition the submitting validator checks the candidate and all
four incumbents. Automatic admission runs the same check before signing and
again before recording the certified transition.

Provision the following through the private operator channel before collecting
witnesses.

- Each participating node serves `GET /v1/operator/transition-readiness`
  over its authenticated private connection. Provision its dedicated
  read-only token in an owner-only file named by
  `CREG_TRANSITION_READINESS_TOKEN_FILE`. A candidate launched from an encrypted
  profile can supply `CREG_TRANSITION_READINESS_TOKEN` in its owner-only
  `node.env`. Use a separately generated token for this route.
- On each automatic admission signer and the node accepting the CLI
  submission, set `CREG_TRANSITION_READINESS_FILE` to an absolute path on the
  host or in the container. The file contains a JSON array with one entry per
  proposed validator. Provision each peer's token separately in an owner-only
  file accessible to the process. The roster stores file references. Verify
  each libp2p peer ID through the operator channel. A node rebuilt with a new
  P2P identity requires its roster entry to be updated.
- Use HTTPS with a trusted server certificate or a literal loopback HTTP
  origin through a private local tunnel. Give each node its own origin.
  Include the local node and the prospective candidate. Set a unique origin
  and peer ID for every entry.

```json
[
  {
    "node_id": "incumbent-example",
    "peer_id": "<verified libp2p peer ID>",
    "origin": "https://validator-a.example",
    "token_file": "/run/creg/readiness/validator-a.token"
  }
]
```

The probes compare the signed-network genesis commitment, finalized block
height and hash, prior roster commitment, and the expected validator and
P2P identities. Each node must be connected to every other expected peer,
report an isolated sandbox that passed its self-test, and be ready for its
role. The sandbox check uses the running node's engine status. The candidate
can report observer mode with auto-activation enabled. The check rejects
missing evidence, duplicate endpoint or peer mappings, and responses that
fail the identity checks. The result is bound to the exact transition and
expires after ten seconds. The node still rechecks the tip under its signing
or persistence guard.

If submission returns HTTP `503` with a transition readiness diagnostic,
correct the named check and repeat readiness on the same anchor. If the tip
advanced, rebuild and recollect witnesses. If automatic admission already
signed before a node became unavailable, its persisted PBFT fence stays in
effect. Restore readiness and retry the same proposal. Allow all participating
nodes to finish the readiness rollout before attempting a quorum increase.

The readiness checks govern local automatic admission and the private
submission route. Certificate verification and history replay continue to use
the signed prior-set rules. Treat any older node capable of initiating a
transition as outside the readiness gate until it is upgraded.

## 3. Build, certify, and submit (CLI)

Use `creg validator transition` rather than ad-hoc helper scripts. The CLI
replays and cryptographically verifies the certified transition history from
the immutable chain-spec bootstrap set, so it never edits or re-signs
`chain-spec.json`. Every subcommand accepts `--json` for a machine-readable
report.

1. **Sync the anchor and prepare the roster entry.** Read `/v1/chain/stats`
   (or `/v1/blocks/:height`) on every validator; all must report the same
   `tip_height` and `tip_hash`. Record the tip hash and freeze new package
   submissions until the transition is accepted. Then check that the chain is
   quiet: `/v1/consensus/pbft` lists no round at `tip_height + 1` on any
   validator, and the tip stays the same for several block intervals. Check
   this again right before you submit. Save the new member's
   `Validator` JSON (`id`, `alias`, `pubkey`, `eth_address`, `stake`,
   `reputation`, `status`, `performance_score`, `contribution_count`,
   `pq_pubkey`). `pq_pubkey` is mandatory at or above hybrid activation. For a
   rotation pass `--replace-validator <old_id>` with the replacement's
   `--add-validator` file; for a removal use `--remove-validator <id>`.

2. **Build the unsigned snapshot at `tip_height + 1`.**

   ```bash
   creg validator transition build \
     --spec chain-spec.json \
     --node-url https://api.testnet.cregnet.dev \
     --add-validator new-member.json \
     --effective-height <tip_height + 1> \
     --previous-block-hash <tip_hash> \
     --out transition-unsigned.json
   ```

   `--node-url` fetches `/v1/public/validator-set-transitions` and verifies
   every certificate locally. For an offline build, fetch that endpoint once
   and pass `--history transition-history.json` instead. `--previous-set
   prior-set.json` is an advanced escape hatch that supplies the current
   `ValidatorSet` directly; `--bootstrap` is only for a chain that has no
   certified transitions. The command rejects an `effective_height` at or
   below the latest certified transition height, checks canonical hashes and
   hybrid rules, and prints the prior-set quorum and new set hash. The node
   requires `effective_from_height == tip_height + 1` and
   `previous_block_hash == tip_hash`; if any block lands before submission,
   rebuild at the new tip instead of editing the snapshot.

3. **Collect witness signatures without moving keys.** Copy only the unsigned
   snapshot to each chosen witness host. On each host, sign with that
   validator's locally available seed files:

   ```bash
   creg validator transition sign \
     --snapshot transition-unsigned.json \
     --validator-id <validator-id> \
     --ed /run/creg/validator-ed25519.key \
     --pq /run/creg/validator-mldsa44.key \
     --expected-pubkey <roster-ed25519-pubkey> \
     --out witness-<validator-id>.json
   ```

   Below hybrid activation, omit `--pq`; at or above activation every witness
   must carry both the Ed25519 and ML-DSA-44 components. Never copy seeds
   between hosts and never pass seed values as arguments or environment
   values. `--expected-pubkey` makes the command refuse to sign if the local
   seed does not match the expected roster key. Each witness is one
   `ValidatorSetTransitionSignature { validator_id, validator_pubkey, signature,
   pq_signature }` over `validator_set_transition_message(snapshot)`.

4. **Combine and verify offline.** Collect the witness files on the
   coordinator and assemble the certificate:

   ```bash
   creg validator transition combine \
     --snapshot transition-unsigned.json \
     --witness witness-validator-1.json \
     --witness witness-validator-2.json \
     --witness witness-validator-3.json \
     --spec chain-spec.json \
     --node-url https://api.testnet.cregnet.dev \
     --out transition-certified.json
   ```

   `combine` rejects duplicate, unknown, under-quorum or wrong-scheme
   witnesses, runs the node's prior-set verification, and prints
   `validator_snapshot_certificate_hash` (log it for the change record) and
   `validator_snapshot_witness_hash`. The same verification can be run
   separately with no writes:

   ```bash
   creg validator transition verify \
     --certificate transition-certified.json \
     --spec chain-spec.json \
     --node-url https://api.testnet.cregnet.dev
   ```

5. **Start the candidate.** On the new host launch the node in candidate mode
   (`CREG_ADMISSION_AUTO_ACTIVATE=true`, no `CREG_IS_VALIDATOR`) with its keys
   mounted, and let it sync to the anchored tip through the normal peer/history
   sync before submission.

6. **Submit to an active validator.** Run on the validator host or through an
   SSH tunnel to its private RPC; never expose port `8081` publicly:

   ```bash
   creg validator transition submit \
     --certificate transition-certified.json \
     --validator-url http://127.0.0.1:8081
   ```

   `submit` posts the certificate to `/v1/validator/set-transitions`.
   Success is `202 Accepted` with
   `{"accepted": true, "effective_from_height": N, "validator_set_hash": "…"}`.
   `409` means the tip moved, the anchor is wrong, the certificate does not
   extend the local history, or this validator already signed a COMMIT or saw a
   PREPARE quorum for another block at that height; `500` means that the node
   could not store the certificate, or stored it and could not switch to the new
   set (it then does not vote at that height); submit the same certificate
   again. `401` means the certificate is invalid or lacks a prior-set quorum;
   `400` means malformed JSON. `503` with a transition readiness diagnostic
   means the quorum increase is waiting on current fleet evidence. Resolve
   the reported check and retry while the anchor is current. Fix malformed
   snapshots before retrying.
   The node persists the certificate, refreshes its runtime validator set, runs
   candidate auto-activation, and broadcasts the transition to peers.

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
   After each restart, wait until `peer_count` in `/v1/chain/stats` is back to
   the number of other running nodes before you publish. A node announces a
   package once, so a validator that connects later never votes on it. If that
   vote is needed for the quorum, the package is dropped after the vote limit
   and has to be published again.
5. **Propose a benign package.** After the effective height block finalises,
   check the header's `validator_set_hash` equals the new set hash. Then submit
   one more package and confirm its `validator_signatures` list **includes the
   new validator id** (quorum arithmetic may let the first block finalise with
   the old members alone — e.g. 4 of 5). Confirm every node reports the same tip.
6. **Public surface:** check the explorer/edge API list the new validator count
   and the transition history.
7. **After a removal:** restart the removed node as an observer
   (`CREG_IS_VALIDATOR=false`) or stop it. Until then it still reports
   `is_validator: true`, although its votes no longer count. A restart as a
   validator fails with `outside the certified validator set`.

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

## 7. Rehearse it with the compiled programs

`crates/node/tests/r9_hybrid_transition_binary_rehearsal.rs` runs sections 3 and
4 against real `creg-node` processes on one machine: it admits a fifth
validator, removes one that is down, restarts the new member from a pruned
history, rebuilds it from an empty data directory with a weak-subjectivity
checkpoint, and checks after each step that it votes. Signatures are hybrid from
block 1, as on R9.1. Run it before a release that touches consensus, validator
history or the `creg validator transition` commands. CI runs it in the
`phase-c-recovery` job, and the release workflow requires it.

From `chain-registry/` on an isolated host with a supported scanner isolation
engine and no Docker socket:

```bash
# Public half of the rehearsal's own test key. Never use it for a real build.
export CREG_SPEC_SIGNING_PUBKEY=c2f38d34dafe402561da5a0a278e8a3255e0fc9c2e58c0209966a589fd07b631
cargo build --locked -p chain-registry-cli --bin creg
CREG_REQUIRE_R9_BINARY_REHEARSAL=1 cargo test --locked -p chain-registry-node \
  --features phase-c-real-fleet --test r9_hybrid_transition_binary_rehearsal -- --nocapture
```

It does not cover the nsjail sandbox (its packages are WASM modules), separate
machines, or the public edge. The L1 RPC, IPFS and the spec host are stubs. It
waits until all running nodes are connected before it publishes, so it does not
test a package that is announced while a validator is away.

### Measure five-validator batch finalization

Use the same compiled programs and strict rehearsal command above on an isolated
host with a supported scanner isolation engine. Set these variables for the test
process. The report path must be absolute and its parent directory must exist.

```bash
export CREG_R9_BENCHMARK_REPORT="$PWD/r9-finalized-batch.json"
export CREG_R9_BENCHMARK_PACKAGES=10
export CREG_R9_BENCHMARK_WORKERS=5
CREG_REQUIRE_R9_BINARY_REHEARSAL=1 cargo test --locked -p chain-registry-node \
  --features phase-c-real-fleet --test r9_hybrid_transition_binary_rehearsal -- --nocapture
```

The mode runs after the fifth validator joins, while all five are voting. It
warms up the new roster, waits for a quiet tip and prepares distinct small WASM
packages before starting the timer. It submits them with `creg publish` and
distributes them across the five nodes. The workload accepts 1–25 packages and
1–5 concurrent CLI workers, with defaults of 10 and 5. Normal publish limits and
admission checks apply.

The observer polls all five nodes every 200 ms while the CLI submissions are
in flight. It counts a package after all five agree on the canonical block and
it has verified the block commitment and a hybrid commit quorum for the
admitted roster. It reconciles the finalized package ID and archive hash with the
request. Incomplete results, conflicting blocks and duplicate publications fail
the run. Use a fresh report path for each run.

The JSON records each package's submission, acceptance and finalization offsets,
its confirmed block height, the measured batch rate, and nearest-rank p95/p99
latency. The rate is the number of unique confirmed packages divided by elapsed
time through the last confirmation. Latency starts just before each CLI launch.
It includes upload, admission, scanning, consensus, propagation and observation
delay. Plan larger, repeated workloads for sustained capacity or tail-latency
claims. A batch of ten has the same nearest-rank p95 and p99. This local workload
uses stub services and small WASM fixtures. Compare reports only across runs
with the same workload and note the host, build and sandbox configuration.

Check the test exit code as well as the report. The remaining removal and
restart checks run after the measured batch.

## 8. References

- `crates/common/src/validator_snapshot.rs` — snapshot struct, canonical set
  hash, transition message, certificate/witness hashes, `validate_against`.
- `crates/node/src/validator_set_history.rs` — `validate_transition_at_tip`,
  `record_authenticated`, history persistence and ADR-017 hybrid rule.
- `crates/node/src/api/validator_api.rs` — `POST/GET
  /v1/validator/set-transitions`, candidate auto-activation, transition gossip.
- `docs/VALIDATOR_ONBOARDING_CHECKLIST.md` — validator onboarding and the
  Sepolia admission flow that can precede a transition.
- `docs/operations/DEPLOYMENT.md` — node fleet deployment basics.
