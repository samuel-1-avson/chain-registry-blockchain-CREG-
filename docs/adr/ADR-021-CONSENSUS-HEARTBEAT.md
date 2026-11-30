# ADR-021: Consensus heartbeat for an idle chain

- **Status:** Proposed. No implementation decision yet; the options are recorded for the maintainer.
- **Context/problem (R-07, AUD-14):** the chain produces blocks only when finalized work exists. The producer skips the round when `finalized_tx::pending_buffer_depth() == 0 && !active_round && !certified_view` (`crates/node/src/block_producer.rs` ~571) and skips proposing when `pending_txs.is_empty() && !certified_view` (~866). On an idle network that is correct and cheap, but it removes every liveness signal: the tip stops, `creg_pbft_active_rounds` stays 0, and a validator that is down looks identical to a network with nothing to do. The chain has sat at tip 23 for a long time for exactly this reason. The observer-side consequence is visible in the project report: "public status is out of date ... a degraded sync", and in practice the R7 fleet could lose validators without any alert that reflects it.
- **What exists today:** WP-3.2 added observed liveness from accepted signed messages (`creg_validator_last_seen_age_seconds`, `creg_validators_seen_recently` inside `CREG_LIVENESS_WINDOW_SECS`, default 900 s) and rewired `CregPbftQuorumLost` / `CregPbftFaultMarginConsumed` to it, conditioned on pending work so an idle chain does not page. `CregChainIdle` (`creg_chain_tip_age_seconds`) already exists and its comment suggests a canary publish. Those signals are only meaningful while rounds run, which is the gap this ADR addresses.
- **Options:**
  - (a) **Metrics only** — keep WP-3.2 as the whole answer. Observers infer liveness from accepted messages; nothing is added to consensus.
  - (b) **Operator-run canary transaction** at a fixed interval (for example every 15 minutes) from a funded publisher key. No consensus change; the full publish → vote → finalize path runs, so every existing metric and alert becomes meaningful again.
  - (c) **Periodic empty blocks** at a fixed interval behind a consensus activation height. The producer proposes an empty block when idle, so finality is continuous and tip age becomes a hard liveness signal.
  - (d) **Signed validator liveness beacons** outside blocks: each validator signs and gossips a beacon every interval; observers authenticate it against the certified set.
- **Decision:** leave to the maintainer. This ADR fixes the vocabulary and the constraints; it does not choose.
- **Security implications:** (c) changes consensus and block production, so it needs this ADR, an activation height approved by the maintainer, and the golden-vector and signed-message rules to stay untouched. (d) adds a new signed message: it must be domain-separated (`creg-liveness-v1`), replay-proof (validator id, height, timestamp or epoch, chain id), and verified against the **certified** set at the time of the beacon, never the local bootstrap set; from the ADR-017 activation height it must be hybrid Ed25519 + ML-DSA-44, or a classical beacon becomes an unauthenticated liveness claim. (a) and (b) add no signing surface; (b) spends money from a funded key and must not be the validator key.
- **Operational implications:** (b) needs a funded publisher, a scheduler the operator can see, and a way to stop it; a stuck canary that submits and fails would itself fill the mempool. (c) increases block count and storage on every host and changes the meaning of `CregChainIdle`; dashboards and the explorer's "idle" interpretation need updating with it. (d) needs a fleet-wide upgrade before the first trusted beacon, and a mis-signed beacon must be impossible to confuse with a vote.
- **Migration implications:** (a) none. (b) none beyond the funded key and a cron entry. (c) consensus activation: signed spec, activation height, fleet rollout, and a rollback plan (disable by height is not possible; disable by flag before activation is). (d) a new gossip topic and message type, negotiated by feature flag, plus alert rewiring from the WP-3.2 count to the beacon count.
- **Rejected alternatives:** producing empty blocks unconditionally (no activation gate) is rejected: it changes block timing for every deployment without consent and breaks the "no work, no block" rule that keeps an idle testnet quiet. A public HTTP canary against `/v1/health` is rejected as a liveness signal: it proves the API is up, not that validators participate, and it is exactly the confusion that produced the stale project status.
- **Revisit conditions:** the fleet gains independent operators (then a beacon or empty-block heartbeat is worth its cost), or an idle period lasts longer than the alert window and makes participation unobservable, or a liveness incident occurs that WP-3.2's signals cannot distinguish from idleness.

## 1. What the code does today

`crates/node/src/block_producer.rs` has two idle exits:

| Line | Condition | Effect |
|---|---|---|
| ~571 | `pending_buffer_depth() == 0 && !active_round && !certified_view` | resets the stall clock and `continue`s: no round, no timeout, no block |
| ~866 | `pending_txs.is_empty() && !certified_view` | skips proposing: no empty block |

Both are deliberate: an idle chain must not burn views or storage. The consequence is that every consensus signal (rounds, votes, tip age) is a function of **work**, not of **validators being alive**. WP-3.2's `creg_validators_seen_recently` narrows the gap but, with no rounds, no validator is ever "seen" — which is why the alert is conditioned on pending work rather than paging on idleness.

## 2. Options compared

| | (a) Metrics only | (b) Operator canary | (c) Empty blocks | (d) Signed beacons |
|---|---|---|---|---|
| Consensus change | none | none | **yes** (block production, activation height) | no block change; new gossip message |
| Works while idle | **no** | yes | yes | yes |
| Cost | none | gas per canary, funded publisher key | storage + block count on every host | new message type, fleet upgrade |
| Who can start it | — | operator | maintainer (activation) | maintainer + fleet |
| Failure mode | liveness unobservable when idle | canary key stuck or unfunded looks like a stall | block spam if the interval is wrong; alert semantics change | beacon signing surface; must not be confusable with a vote |
| Reversible | — | yes (stop the cron) | only before activation | yes (feature flag) |

## 3. Constraints any option must satisfy

1. **No new signing surface without domain separation.** A beacon (d) signs `creg-liveness-v1` with chain id, validator id and epoch/height; from the ADR-017 activation height it must be hybrid Ed25519 + ML-DSA-44, and it must never be accepted where a PBFT vote is expected.
2. **Authenticate against the certified set.** A beacon or empty block must be checked against the validator set certified for that height, not the local bootstrap set (the rule the equivocation work already follows).
3. **No consensus change without an activation height.** Option (c) must not ship as a default-on behaviour; the signed chain spec and the activation process are the gate.
4. **Never reuse the validator key for the canary.** Option (b) uses a publisher key, not a validator signing key; running a validator key twice is a double-sign.
5. **Alerts keep their names.** A new signal must feed the existing `CregPbftQuorumLost` / `CregPbftFaultMarginConsumed` / `CregChainIdle` rules rather than adding near-duplicates.

## 4. Recommended sequencing

1. Keep **(a)** as the baseline: it costs nothing and is already wired.
2. If the operator wants a live signal without touching consensus, **(b)** is the cheapest next step; it exercises the real path and makes the existing alerts meaningful during idle periods.
3. Consider **(c)** or **(d)** only when the fleet has independent operators and an idle chain would otherwise hide a real outage. Between the two, (d) is smaller (no block production change) but adds a signed message; (c) is stronger (continuous finality) but is a consensus change with an activation.

