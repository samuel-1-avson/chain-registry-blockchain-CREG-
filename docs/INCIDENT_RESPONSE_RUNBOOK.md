# Incident Response Runbook

> Track: MAIN-003 (public alpha gate)  
> Scope: CREG invite-only alpha network, working name **R9**, launched from `main` — node fleet, contracts on Sepolia, IPFS, explorer, faucet, spec server, prober  
> Out of scope: `creg-testnet-1` and R7 (the retired phase-C testnet). R7 is archived; its keys, node IDs and containers must never be reused or restarted.  
> Companion docs: [SECURITY_OPS_RUNBOOK.md](./SECURITY_OPS_RUNBOOK.md), [VALIDATOR_ONBOARDING_CHECKLIST.md](./VALIDATOR_ONBOARDING_CHECKLIST.md), [CREG_LIMITATIONS_PUBLIC_READINESS_PLAN.md](./archive/CREG_LIMITATIONS_PUBLIC_READINESS_PLAN.md) (archived 2026-09-19)

## Severity Levels

| Sev | Definition | Examples | Response target |
| --- | --- | --- | --- |
| SEV-1 | Active harm to users or trust root | Malicious package verified and installable; validator key compromise; contract exploit | Acknowledge < 1h, mitigate < 4h |
| SEV-2 | Core function degraded, no active harm | Consensus halt, IPFS outage for verified packages, RPC outage breaking validator-set sync | Acknowledge < 4h, mitigate < 24h |
| SEV-3 | Partial degradation | Explorer down, faucet drained, spec server stale, waitlist down | Acknowledge < 24h |

Roles (alpha-scale): **Incident lead** (maintainer on point), **Operator** (infra access: GCP, contracts, keys), **Comms** (status + user notification). One person may hold multiple roles; name them in the incident notes.

## General Procedure (all incidents)

1. **Triage** — confirm the report, assign severity, open an incident note (timestamped log; GitHub issue or private doc for security-sensitive cases).
2. **Contain** — stop ongoing harm first (revoke, pause, isolate). Do not destroy evidence: snapshot logs/state before restarting containers.
3. **Communicate** — post user-facing status (explorer banner / GitHub issue / waitlist email for broad impact). Never overclaim; state what is known.
4. **Remediate** — fix root cause, redeploy, verify health.
5. **Post-mortem** — within 5 days: timeline, root cause, what failed, follow-up tasks filed in [PROTOCOL_PROGRESS.md](./PROTOCOL_PROGRESS.md) ([NEXT_WORK.md](./archive/NEXT_WORK.md) and [REMEDIATION_BACKLOG.md](./archive/REMEDIATION_BACKLOG.md) archived 2026-09-19).

Evidence to preserve in every incident: container logs (`docker logs`), node data-dir snapshots if state-related, relevant L1 tx hashes, package IDs/CIDs, vote records (evidence digests), and the incident timeline.

---

## Scenario 1: Malicious Package Approved (SEV-1)

A package with malicious behaviour reached `verified` status.

**Contain**

1. Record package ID, version, CID, evidence digest, and the validator votes that approved it.
2. Revoke/quarantine the package via the operator API so `creg install` refuses it and explorer shows revoked status:
   - Use the operator revocation endpoint (`/v1/operator/*`, requires `CREG_OPERATOR_API_KEY`).
3. Unpin the CID from operator IPFS infrastructure if the payload itself is dangerous (`ipfs pin rm <cid>`), after archiving a copy for analysis in an isolated location.

**Communicate**

4. Publish a revocation notice: package name/version, why it was revoked, what users who installed it should do. Template: MAIN-005.
5. If installs likely happened, notify through every available channel (explorer banner, GitHub issue, waitlist email).

**Remediate**

6. Reproduce the miss against the malicious-fixture suite (MAL-002); add the evasion pattern as a new fixture + scanner rule.
7. Determine whether any validator voted without consensus-grade evidence (dev bypass, stale scanner profile) — if so, follow Scenario 2 (validator misbehaviour/compromise path).
8. Rescan related packages from the same publisher; consider publisher suspension.
9. Post-mortem includes: detection gap, time-to-revoke, and whether vote transparency data was sufficient.

## Scenario 2: Validator Key Compromise Or Misbehaviour (SEV-1)

A validator Ed25519 key (or operator EOA) is exposed, or a validator emits provably bad votes.

**Contain**

1. Identify the validator (node ID, EVM address, pubkey) and freeze its participation: the operator with governance access removes/suspends it from the active set (consensus removal path), or at minimum the affected operator stops the node immediately.
2. If an EOA holding stake is compromised: move/lock what can be saved and treat the staked position as hostile — coordinate slashing/suspension on the Staking contract.
3. Rotate keys per [SECURITY_OPS_RUNBOOK.md → Rotation procedure](./SECURITY_OPS_RUNBOOK.md): new Ed25519 key, re-register identity, re-admit via consensus.

**Investigate**

4. Pull the validator's vote history; flag votes signed after the suspected exposure window.
5. Re-validate packages whose quorum depended on the compromised validator's votes; revoke any that no longer meet quorum with clean votes (Scenario 1).

**Remediate**

6. Document the slashing/suspension evidence trail (VAL-007) even if executed manually during alpha.
7. Post-mortem: how the key was exposed, whether hot-key rules were followed, monitoring gaps.

## Scenario 3: Contract Pause / L1 Contract Issue (SEV-1/2)

A bug or exploit in Staking, Registry, Governance, token, or ZK verifier contracts.

1. Confirm the issue on Sepolia (tx hashes, state reads). Snapshot relevant state with `cast call`.
2. If pause controls exist on the affected contract, the governance owner pauses it (AUD-007 checklist documents pause controls and ownership for each deployment).
3. Set validators to a safe mode if the contract feeds consensus inputs (e.g., validator-set sync frozen at last good block — document the block number).
4. Announce: which contract, what is frozen, what user actions are unsafe (staking, registration).
5. Fix path: contracts are not yet audited (SEC-401 pending) — any redeployment targets fresh Sepolia addresses, with chain spec + compose defaults + docs updated together, and the old addresses marked deprecated.
6. Post-mortem feeds the SEC-401 audit scope.

## Scenario 4: IPFS Outage / Verified Content Unavailable (SEV-2)

Verified packages cannot be fetched (operator IPFS node down, gateway failing, or content unpinned).

1. Check operator IPFS container/VM health (`docker ps`, `ipfs swarm peers`, gateway probe on `https://ipfs.testnet.cregnet.dev`).
2. Restart or restore the IPFS node; verify the pinset is intact (`ipfs pin ls --type=recursive`).
3. If pins were lost: re-pin all accepted/verified CIDs from the registry index (IPFS-001 pinning job is the source of truth for the expected pinset).
4. Verify availability end-to-end: fetch a verified package through the public gateway and check its hash (`creg verify` / `creg install`).
5. If outage exceeds 1h, post a status notice — installs are degraded even though chain state is fine. Use the Track 3 messaging: trust records are on-chain; availability depends on pinning.
6. Post-mortem: add/repair the CID availability checker alerts (IPFS-002) if they failed to catch it.

## Scenario 5: RPC Outage / Validator-Set Sync Degraded (SEV-2)

Sepolia RPC failures break `validator_set_sync`, staking checks, or bridge anchoring.

1. Confirm: node logs show `eth_getLogs` errors or `validator_set_sync_state=degraded`; check provider status page.
2. Switch `CREG_ETH_RPC` to a backup provider (keep at least one alternate configured; archive-capable required). For GCP observers this is a `sepolia-fleet.env` update followed by `deploy-observer-pool.ps1 -Confirm`.
3. Internal Geth option: point GCP observers/faucet at the internal Sepolia Geth VM once its sync is verified (`eth_getCode` at the Registry address) — see `testnet/gcp/deploy-sepolia-geth.ps1`. Independent validators must update their own provider configuration.
4. Validators keep operating on the last finalized validator set during the outage; new registrations and stake changes queue until sync recovers.
5. Verify recovery: `validator_set_sync_state` healthy, `validator_set_last_finalized_source_block` advancing.

## Scenario 6: Public Endpoint Outage (SEV-2/3)

API, explorer, faucet, spec server, or waitlist down.

1. Identify the failing layer: DNS/Cloudflare → Caddy edge (`creg-testnet-vm`) → observer ILB/API or edge container.
2. Edge checks: `testnet/gcp/ssh-vm.ps1 -Command "docker ps"`; observer checks: IAP SSH to an observer MIG instance and `curl http://127.0.0.1:28182/v1/health`.
3. Restart the failed GCP service via `start-remote-stack.sh` or `start-observer-pool-gcp.sh`; independent validators are restarted by their own operators.
4. Spec server outage is consensus-sensitive: nodes fall back to cached chain spec (`CREG_CHAIN_SPEC_OFFLINE` path) — restore before cache-less nodes restart.
5. Faucet drained or abused: rotate `FAUCET_PRIVATE_KEY` per the security runbook, refund, and consider rate-limit tightening.

## Scenario 7: Chain Stalled Or Halted (SEV-2)

No block reaches finality while enough validators should be online to do so.

**Detect**

1. The prober pages on finality age. Separate *idle* from *stalled*: idle means nothing is pending (tip age grows, no canary outstanding); stalled means a canary has been pending past its deadline (15 minutes) or published packages are not finalizing.
2. Confirm from two independent nodes, not one: `/v1/health` gives `finalized_height`, tip age, `validator_set_sync.state` and peer count.

**Triage**

3. Do the quorum arithmetic first: `floor(2n/3) + 1`. At genesis `n = 4` that is 3 signers; at `n = 7` it is 5. With 4 validators, one may be down; two may not.
4. Establish which validators are actually signing. A validator whose container is "up" but whose last signed height is frozen is worse than one that is down — check its log and journal for a COMMIT conflict at the same height with the same key.
5. Check the topology rule: at most one validator per host at `n = 4`. If a host carries two and it goes away, finality is impossible until it returns.

**Restore without a double-sign**

6. Snapshot before touching anything: copy each affected data dir, and record the last finalized height and hash.
7. Prove one key, one place before any restart: run the key-location check (key prefix per host) and confirm each validator key appears on exactly one host. A key that might still be running elsewhere is never started.
8. Restart one validator at a time. After each: finality advances, the journal shows no conflict, peers recover. A node whose journal is behind the finalized head is left to sync; never force it forward.
9. Lesson from R7: five validators ran on a single PC; when that PC stopped, the chain halted for days and nobody noticed. Liveness is measured by a canary, never inferred from containers being "up".

## Scenario 8: Chain Split Or Equivocation Evidence (SEV-1)

Two chains claim the same network, or one validator signed two different blocks at the same height.

1. Gather evidence before acting: both conflicting headers/blocks, the validator's votes, and its key prefix. `creg evidence verify-equivocation` checks that the pair is a genuine equivocation.
2. **Caveat:** evidence is not chain-bound until G-29 (`open-testnet-plan/02-GAPS.md`), so a pair produced on one chain can implicate a key that also signed a different chain. Before any action, check whether a second chain signed with the same key, and whether the operator already retired that chain.
3. Never apply a penalty or slash on your own judgement. Present the evidence to the operator; the operator decides and signs.
4. If a split is live: keep both sides running (do not restart a node into the wrong chain), freeze publishing, and record which validators are on which side.

## Scenario 9: Bad Release / Rollback (SEV-1/2)

A release misbehaves and the fleet must go back.

1. A mixed-version fleet cannot finalize when admission or evidence logic changed (`docs/sandbox-evidence/2026-12-01-sbx-hotfix-image/README.md:164`). Cut over in one window: stop publishing, upgrade every validator, then the observers.
2. Before the window, keep the previous image tagged and pullable on every host, and snapshot journals.
3. Decide the rollback trigger before the window opens: finality older than 10 minutes with a canary pending, a validator that will not start, or `/v1/health` reporting a state the previous release did not.
4. Roll back by restoring the previous image tag on every node; restore journals only if the new release wrote state the old one cannot read. Verify finality with a canary before reopening publishing.
5. Record both image digests in the incident note.

---

## Communication Templates (MAIN-005 stubs)

**Incident notice**

> [CREG testnet] Incident — <component>: <one-line impact>. Started <UTC time>. Current status: <investigating/mitigating/resolved>. User action: <none/specific>. Updates: <link>.

**Package revocation notice**

> Package <ecosystem>:<name>@<version> has been revoked (<reason class>). If you installed it after <date>, <action>. Evidence digest and vote record: <explorer link>.

**Resolution notice**

> [CREG testnet] Resolved — <component>. Root cause: <short>. Duration: <window>. Follow-ups: <issue links>. Post-mortem: <link, within 5 days>.

## Drill Requirements (Public Alpha Gate)

Before L2 public alpha, run and archive evidence for:

- [ ] One revocation drill (Scenario 1 on a benign test package) — output saved (MAL-005).
- [ ] One validator removal/rotation dry run (Scenario 2 steps 1–3 on a dev validator).
- [ ] One IPFS unpin/repin recovery on a test CID (Scenario 4).
- [ ] One RPC failover (Scenario 5) on the fleet.

Record drill dates and evidence paths here when completed:

| Drill | Date | Evidence |
| --- | --- | --- |
| Revocation | TBD | TBD |
| Validator rotation | TBD | TBD |
| IPFS recovery | TBD | TBD |
| RPC failover | TBD | TBD |
| Genesis host-down (drill #1: stop one genesis host, prove finality survives) | not yet run — prompt 03 | to be recorded in `open-testnet-plan/NEW-NETWORK-GENESIS-EVIDENCE-<date>.md` |
| Host-off (one validator host stopped while a canary is pending) | TBD | TBD |
