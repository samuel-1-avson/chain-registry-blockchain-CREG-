# R9.1 Public Testnet — Network Audit (2026-12-22)

Snapshot window: **2026-12-22 04:35–04:42 UTC**. Evidence collected directly from
the five live validator APIs, the public edge API, the signed chain spec, and the
IPFS gateway. Follow-up remediation verified **2026-12-22 05:30–05:39 UTC** (see
§11). Infrastructure addresses, GCP project/zone details and credentials are
intentionally omitted.

## 1. Verdict

**Operational: healthy.** One chain, five active validators, full mesh (peer count
4 on every node), tip == finalized at height 4, zero finalization lag, zero pending
transactions, restarts 0, and all four published packages verified. The chain is
idle because block production is **on-demand** (activity only), not because
consensus stalled.

**Decentralization: not yet.** All five validators are operated by the founding
operator, in one administrative domain. The live set was grown from four to five
by a quorum-certified transition (3 signatures from the prior 4-validator set).

## 2. Chain identity and parameters

| Parameter | Value |
|---|---|
| Chain ID | `creg-r9-testnet-2026-12-21` |
| Signed spec | `https://spec.testnet.cregnet.dev/r9/chain-spec.json` (33,730 bytes) + `.sig` (200 OK) |
| Spec version / phase | v1 / `alpha` |
| Genesis commitment (`spec.genesis_hash`) | `0xc17ee2114b73bfa74f66a92383cd9227df6e1b68b9c377a9f7a2b9bae14925ad` |
| Genesis block hash (`/v1/chain/stats.genesis_hash`) | `0x9fe6f1c48c96919552ccb96bd8e56b78e8d364ae06281cb8f900688a3b64a2ed` |
| Tip / finalized height | 4 / 4 |
| Tip hash | `0xb965a172e0b9b49d972d56124aa05b7bfaa3aafd361535196d37f59ec180f63c` |
| Blocks / transactions / packages | 5 / 4 / 4 |
| Pending transactions / finalization lag | 0 / 0 |
| Block time | 5 s minimum, **produced only on activity** (no heartbeat blocks) |
| Quorum / vote timeout / max validators | 67% / 10,000 ms / 50 |
| Min stakes | validator 100 tCREG, publisher 1 tCREG |
| Hybrid signature activation height | 1 (Ed25519 + ML-DSA-44 mandatory) |
| Active validators / total stake | 5 / 500 tCREG (100 each, all active) |
| Node software | `0.1.0`, git revision `8ff7851a4ceffc96b67031212b0aa2d929068051` |

**Identity naming note:** `spec.genesis_hash` equals block 1's
`validator_set_hash` commitment, while `/v1/chain/stats.genesis_hash` returns the
genesis **block** hash. Clients must use the signed spec value for
`CREG_GENESIS_HASH`; do not substitute the `/v1/chain/stats` field.

## 3. Consensus and validator-set transition

- Genesis set: 4 validators (`r9-val-1` … `r9-val-4`), each stake 100, hybrid keys
  with 1,312-byte ML-DSA-44 public keys (2,624 hex characters).
- Live `ValidatorSetTransition`: effective height **2**, from the 4-validator set
  (previous set hash `0xf63166c66aa452b9806e803017e1f31cfdf3f4a4a691dbef1c7c1029bb26e253`)
  to the 5-validator set; **3 transition signatures** from the prior 4-set
  (quorum threshold).
- Post-transition blocks (2, 3, 4) each carry **4 hybrid signatures** (quorum of
  5). Signer rotation shows every validator participating across recent blocks:
  - block 2 proposer `r9-val-3`; signers `r9-val-2`, `r9-val-3`, `r9-val-4`, `r9-val-1`
  - block 3 proposer `r9-val-1`; signers `r9-val-5`, `r9-val-4`, `r9-val-1`, `r9-val-3`
  - block 4 proposer `r9-val-1`; signers `r9-val-5`, `r9-val-2`, `r9-val-3`, `r9-val-1`
- Every block 1–4 is a single `publish_authorized_v1` transaction; block 0 is
  genesis (`proposer genesis-phase-c-sorted-json-v1`, no signatures).

## 4. Available nodes (five validators)

All five run the same digest-pinned image
`ghcr.io/samuel-1-avson/creg-node@sha256:18b3f59b9c852cbc56bbf38cc24877a541e7f1a0036ee63d10b29fc9b54f5d6d`.
Resulting identity/health was identical on each node:

| Validator ID | Health | Tip / finalized | Peers | Lag | Sandbox | Restarts | Disk used | Memory used |
|---|---|---|---|---|---|---|---|---|
| `r9-val-1` | ok, validator | 4 / 4 | 4 | 0 | nsjail isolated, not degraded | 0 | 21% | 392 / 958 MiB (40%) |
| `r9-val-2` | ok, validator | 4 / 4 | 4 | 0 | nsjail isolated, not degraded | 0 | 21% | 393 / 958 MiB (41%) |
| `r9-val-3` | ok, validator | 4 / 4 | 4 | 0 | nsjail isolated, not degraded | 0 | 25% | 390 / 958 MiB (40%) |
| `r9-val-4` | ok, validator | 4 / 4 | 4 | 0 | nsjail isolated, not degraded | 0 | 21% | 389 / 958 MiB (40%) |
| `r9-val-5` | ok, validator | 4 / 4 | 4 | 0 | nsjail isolated, not degraded | 0 | 21% | 389 / 958 MiB (40%) |

Other observed health fields: `publisher_allowlist_enabled=false`,
`publisher_allowlist_size=0`, build features `default,phase-c-real-fleet`,
`validator_set_sync.mode=chain-authoritative`, `state=synced`,
`last_error=null`.

## 5. Packages and storage

All four records return `verified`:

| Canonical | Status | Notes |
|---|---|---|
| `npm:creg-pilot-hello@1.0.0` | verified | External-style pilot; block 4 (`0xb965a172…`), `published_at=2026-12-22T04:00:51.858925750+00:00` |
| `npm:creg-self-test-benign@1.0.0` | verified | Internal self-test |
| `npm:creg-self-test-benign@1.0.1` | verified | Internal self-test |
| `npm:creg-self-test-benign@1.0.2` | verified | Internal self-test |

Pilot proof:

- IPFS CID: `QmSeZxEQ8sS42pmRRdPYxWvBVUwguRMDUoYybHiLvdTc3z`
- Content SHA-256: `5bd7e631b096664e08db3af52241b12e3e7fa4875c508f04db84335e097b2139`
  (re-fetched from `https://ipfs.testnet.cregnet.dev/ipfs/<cid>`; matches stored
  `content_hash`)
- Evidence digest: `d0ca94f4cfb4dfbea092cb89ddfeb81faf22cd199d99c880cde532516b01759b`;
  `block_phase=committed`, `evidence_phase=quorum-reached`, `chain_status=verified`
- Deterministic risk: band `low`, score 2, deterministic score 0, advisory score 30,
  disposition `accept`, 0 deterministic / 2 advisory findings, 0 critical/high/medium/
  low findings. Advisory reasons cite publisher reputation deltas.

## 6. Public services

| Service | Check | Result |
|---|---|---|
| Edge API health | `GET /v1/health` | 200 (`r9-val-3` answered via edge) |
| Explorer | `https://explorer.testnet.cregnet.dev/` | 200, title "Chain Registry Explorer" |
| Faucet | `GET /api/stats` | 200, `status=available`, `ledger_reconciled=true`; drip 100 tCREG, cooldown 60 s, cap 500 tCREG/address; balance 9,999,100 tCREG + 1.05 Sepolia ETH; 9 drips / 6 unique addresses / 900 tCREG distributed; 0 unresolved |
| Chain spec / signature | `chain-spec.json`, `.json.sig` | 200 / 200 (Ed25519 detached signature; nodes report `spec_signature_verified=true`) |
| IPFS read gateway | `/ipfs/<pilot CID>` | 200, SHA-256 matches pilot `content_hash` |
| Metrics | public `GET /v1/public/metrics/history?range=5m`; advertised `services.metrics` `/metrics`; validator-local `/metrics` | **200** `status=ready`, `queried_series=7`; `/metrics` **404** at edge (ADR-019 ECA-39, intentional); validator-local `/metrics` **401** without private credentials (remediated 05:35 UTC, §11) |

## 7. L1 / Sepolia posture

- Validator-set sync: enabled, chain-authoritative, `synced`, last finalized
  source block **12,387,443** (probe time; cursor advancing), no error.
- Legacy L1 anchoring: `l1_block=0`, checkpointing disabled by the Phase 0 safety
  freeze (expected for R9.1).
- Feature flags: `ml_validation=true`, `wasm_sandbox=true`,
  `private_registries=true`; `cross_chain`, `insurance`, `threshold_encryption`,
  `zk_validation` disabled.
- R9.1 contracts: staking `0x5F165997262589B80025A1D210Afcd9CFb404dAE`, tCREG
  token `0x28d9D64dC8D360Fb9f33D93E7986C5676A8750eb`; registry
  `0x12df892e332dcf6F472B21C1C04c717274a2B19e`; governance
  `0x2D7cd8Ff9c8641aae6abaab3fd716c86156c0bcf`; reputation
  `0xE7f2C4B764D73c975c554c4E2d78E9e39bF364dD`.

## 8. Log audit (last 2 hours per node)

- Each node logged ~6,100–6,511 lines in 2 h; 0 restarts.
- All ERROR/WARN lines were inspected in normalized form. Every node logged
  ~1,860–2,014 `P2P Outgoing connection error` lines per node per 2 h (about
  16/min), mostly followed by `yamux` broken-pipe warnings. The initial snapshot
  suspected one stale peer; remediation established the real cause (§11):
  **not** a stale peer, but seed multiaddrs without `/p2p/<peer_id>` suffixes,
  causing the 10 s seed re-dial loop to redial all four already-connected
  validators. After adding peer IDs to the seeds and rolling restarts, sampled
  windows show **0** `P2P Outgoing connection error` lines per node.
  There are **no consensus, block-production, storage or finalization errors**.
- The other WARN class is startup-only sandbox host setup: absent `/etc/subuid`
  and `/etc/subgid` ranges (fallback to sandboxd UID) and cgroup scope creation
  warnings. The sandbox health remains `isolated=true`, `degraded=false`.

## 9. Findings and recommended actions

| # | Severity | Finding | Recommendation |
|---|---|---|---|
| 1 | High (decentralization) | All 5 active validators and quorum keys are in one operator domain; independent admission is documented but not yet exercised with a third-party operator. | Onboard an independent validator via [VALIDATOR_ONBOARDING_R9.md](../VALIDATOR_ONBOARDING_R9.md); keep 4-of-5 liveness and rotate cohort regularly. |
| 2 | Medium (observability) — public path resolved | Chain-spec `services.metrics` URL returns 404; local `/metrics` requires private credentials. | **Resolved operationally 05:35 UTC (§11):** edge collector + source-IP-gated query path; `/v1/public/metrics/history` returns 200 real 7-series history. `/metrics` remains 404 per ADR-019 ECA-39; update `services.metrics` in the next signed spec to point at the public history route. |
| 3 | Medium (operational noise) — resolved | Every node logs ~1.9k–2.0k `P2P Outgoing connection error` lines per 2 h because seed multiaddrs lacked `/p2p/<peer_id>` and the 10 s seed loop redialled connected peers. | **Resolved operationally 05:39 UTC (§11):** seed multiaddrs now include each validator's peer ID; all five nodes rolled one at a time; sampled outgoing-error rate is 0. Next node image should also stop redialling once `peer_count >= expected_peers` and skip already-connected seeds even without `/p2p`. |
| 4 | Low (onboarding) | Chain-spec `bootnodes` is empty (`[]`); external validators need operator-provided peer addresses. | Keep operator roster in the onboarding handshake; publish ≥2 independent bootnodes before open permissionless onboarding. |
| 5 | Low (spec/clarity) | Chain-spec `services.ipfs_api` names the read-only gateway; publisher uploads to it are rejected (403). | Use local Kubo as documented in [PUBLISHER_ONBOARDING_R9.md](../PUBLISHER_ONBOARDING_R9.md); split gateway and upload semantics in the next spec version. |
| 6 | Low (clarity) | `genesis_hash` means two different hashes in spec vs `/v1/chain/stats`. | Clients use signed spec value; document the distinction (this report + onboarding guides); rename in a later schema version. |
| 7 | Low (hygiene) | Sandbox startup warnings for missing subuid/subgid and cgroup delegation. | Configure host `/etc/subuid`, `/etc/subgid` and delegated cgroup scope to eliminate warnings; sandbox is currently isolated and not degraded. |
| 8 | Info (design) | On-demand blocks mean an idle tip can exceed `creg verify` default 1 h freshness; block 4 is 41 min old at audit end. | Keep `--max-tip-age-secs 86400` in onboarding; consider heartbeat or freshness redesign. |
| 9 | Info | Build health reports `image_digest=null` even though containers run a digest-pinned image. | Populate image digest metadata from the build/deploy pipeline for provenance checks. |
| 10 | Info | L1 anchoring disabled (`l1_block=0`) and publisher allowlist disabled. | Expected for R9.1 Phase 0 safety freeze; revisit with failover/anchor phase. |

## 10. References

- [PUBLISHER_ONBOARDING_R9.md](../PUBLISHER_ONBOARDING_R9.md)
- [VALIDATOR_ONBOARDING_R9.md](../VALIDATOR_ONBOARDING_R9.md)
- [VALIDATOR_SET_TRANSITION_RUNBOOK.md](./VALIDATOR_SET_TRANSITION_RUNBOOK.md)
- [PUBLIC_TESTNET_QUICKSTART.md](../PUBLIC_TESTNET_QUICKSTART.md)

## 11. Remediation log (2026-12-22 05:30–05:39 UTC)

1. **P2P seed redial noise — root cause and fix.** Every validator launcher
   generated `CREG_P2P_SEEDS` as bare `/ip4/<peer>/tcp/9001` multiaddrs. The
   node's 10 s seed re-dial loop (intended to restore a lost mesh) repeatedly
   dialled all four configured peers even while connected, because
   `P2PCommand::Dial` can only skip an already-connected peer when the multiaddr
   carries `/p2p/<peer_id>`. Each node was recreated with peer-ID-qualified seed
   multiaddrs. Rolling restart completed one node at a time (all five healthy,
   `peers=4`, `lag=0`, `validator_set_sync=synced`; tip and finalized height 4).
   Launch scripts backed up as `launch-r91-5node.sh.bak-r921` on each host.
   Code hardening for the next image: do not redial seeds when
   `peer_count >= expected_peers`, and track seed endpoint identity so connected
   seeds are skipped even if the operator omits `/p2p/<peer_id>`.

2. **Public metrics history — collector and query path.** Deployed an
   edge-private Prometheus v2.55.1 collector (15 s scrape of the public API
   node's authenticated `/metrics`, labels `chain_id`, signed-spec
   `network_genesis_hash` without `0x`, `metrics_source=explorer-primary`;
   15-day retention; no published host port). The edge API host exposes a
   `/prom-internal/*` query path only to the public API node's source address
   (all other clients get 404). The public API node (`r9-val-3`) now sets
   `CREG_PROMETHEUS_URL` to that path, with the default persisted in its launcher.
   `/v1/public/metrics/history?range=5m` returned **200**, `status=ready`,
   `sample_count=20`, `queried_series=7` (range 1 h also 200, `sample_count=13`).
   `/metrics` remains blocked 404 at the edge per ADR-019 ECA-39; the signed spec
   still advertises that blocked path until the next spec version. Edge
   Caddyfile backed up as `Caddyfile.bak-r921`.

3. **Operational caveats found during rollout.** `rollout_one.sh` takes a node
   ID (`r9-val-N`), not a container name. One host had only digest-untagged
   `ipfs/kubo` image metadata; the existing digest-pinned image was locally
   retagged as `ipfs/kubo:latest` before rollout (no image content changed).
   Post-remediation check: all five nodes `health=ok`, validator, lag 0,
   `peer_count=4`, `active_validators=5`, tip == finalized == 4, and **0**
   `P2P Outgoing connection error` lines in 25 s sampled windows.
