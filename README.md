## GitHub

**Canonical repository:** [chain-registry-blockchain-CREG-](https://github.com/samuel-1-avson/chain-registry-blockchain-CREG-) — protocol, testnet, explorer, hub, and ops in one tree. Waitlist SPA: [Creg-waitlist](https://github.com/samuel-1-avson/Creg-waitlist).

---

# Chain Registry (CREG)

A decentralized package registry that replaces single-authority trust (npm, PyPI, Cargo, and similar) with **independent validator consensus**. Packages are content-addressed, analyzed through a multi-stage security pipeline, and finalized by PBFT quorum. Sepolia hosts staking, registry, and governance contracts. This is a **public alpha**, not mainnet, and not operational Byzantine fault tolerance.

**Network:** `creg-phase-c-testnet-2026-09-26-r7` on Sepolia · **Phase:** public alpha · **Live status (observed 2026-12-01):** the public API serves the R7 chain at finalized height 23 with seven active validators, all run by the maintainer on concentrated hosting; L1 validator-set sync `synced` (cursor 12,249,217); the faucet is not running in the operator stack today — see [status](#status-november-2026) and the [v0.5.0 whitepaper](docs/WHITEPAPER.md)

---

## What problem this solves

Supply-chain attacks exploit one compromised maintainer or stolen API token. Chain Registry treats every publish as a **consensus decision**. At scale, analysis is performed by a small mandatory committee (VRF-seeded, stake-weighted, operator-capped) selected at admission time; any validator may contribute voluntarily. Packages reach **verified** status only after quorum of consensus-grade evidence + PBFT block finality. Consumers install against cryptographic verdicts and on-chain committee records, not publisher reputation alone.

---

## How it works

1. **Publish** — A staked publisher signs a package, pins it to IPFS, and submits to the network.
2. **Validate** — Validators run a three-stage pipeline (static → sandbox → deep scan).
3. **Finalize** — A `⌊2n/3⌋+1` PBFT quorum records the verdict on the chain (RocksDB).
4. **Install** — The `creg` CLI reads **verified** status before delegating to npm/pip/cargo shims.
5. **L1** — Sepolia holds staking, registry, and governance. The legacy Groth16 rollup checkpoint is retired; `zk_validation` is off on the public-alpha spec.

```mermaid
flowchart LR
    Publisher[Publisher] -->|IPFS + signed publish| Node[Validator network]
    Node --> Pipeline[Security pipeline]
    Pipeline --> PBFT[PBFT consensus]
    PBFT --> Chain[(Chain store)]
    Chain --> CLI[creg CLI]
    Chain --> L1[Sepolia staking and registry]
```

| Layer | Technology |
|-------|------------|
| Validator runtime | Rust · libp2p · axum |
| Consensus | PBFT · Ed25519 |
| Content addressing | IPFS |
| Smart contracts | Solidity on Sepolia (staking, registry, governance, ZK verifier) |
| CLI | `creg` — publish, install, stake, audit, multisig |
| ZK | Groth16 circuits (Circom) |

---


## Public surfaces

| Surface | URL |
|---------|-----|
| **Waitlist** | https://waitlist.cregnet.dev |
| **Contribution Arena** | https://contribute.cregnet.dev | Separate educational/simulation product; not the protocol |

**Binaries:** [v0.4.8-testnet](https://github.com/samuel-1-avson/chain-registry-blockchain-CREG-/releases/tag/v0.4.8-testnet) provides signed `creg` and `creg-node` archives for Windows amd64, Linux amd64, and macOS amd64. [v0.4.9-testnet](https://github.com/samuel-1-avson/chain-registry-blockchain-CREG-/releases/tag/v0.4.9-testnet) is the corrected R7-aware CLI release ([release status](docs/RELEASE-STATUS-2026-10-01.md)). [v0.4.10-testnet](https://github.com/samuel-1-avson/chain-registry-blockchain-CREG-/releases/tag/v0.4.10-testnet) carries Windows installers for the Validator Console 0.1.0 (not code-signed). The public API (`api.testnet.cregnet.dev`) serves the R7 chain (observed 2026-11-30); the only verified packages are internal test packages, and the network has no independent operators.

Chain parameters (live R9.1 network): [`chain-registry/testnet/phase-c/r9/chain-spec.json`](chain-registry/testnet/phase-c/r9/chain-spec.json) and its detached signature. The older [`chain-spec.sepolia.json`](chain-registry/testnet/chain-spec.sepolia.json) describes the retired `creg-testnet-1` network and its earlier contract addresses.

---

## On GitHub

This repo is organized like other public blockchains — **protocol and consensus first**, not product web apps or hosting runbooks.

| What to explore | Where |
|-----------------|-------|
| **Repository** | [chain-registry-blockchain-CREG-](https://github.com/samuel-1-avson/chain-registry-blockchain-CREG-) |
| **Whitepaper** | [docs/WHITEPAPER.md](docs/WHITEPAPER.md) |
| **Public documentation** | [docs/README.md](docs/README.md) |
| **ZK circuits** | [circuits/](circuits/) |
| **Release binaries** | [Releases](https://github.com/samuel-1-avson/chain-registry-blockchain-CREG-/releases) |

The alpha waitlist is live at [waitlist.cregnet.dev](https://waitlist.cregnet.dev). Contribution Arena is a **separate** educational/simulation product and is not part of the protocol workstream.

---

## Who this is for

| Audience | Start here |
|----------|------------|
| **Publishers & developers** | [docs/PUBLIC_TESTNET_QUICKSTART.md](docs/PUBLIC_TESTNET_QUICKSTART.md) |
| **Validators & node operators** | [docs/VALIDATOR_ONBOARDING_CHECKLIST.md](docs/VALIDATOR_ONBOARDING_CHECKLIST.md) |
| **Maintainers (what's next)** | [docs/PROTOCOL_PROGRESS.md](docs/PROTOCOL_PROGRESS.md) (current briefing; [WHAT_TO_DO_NEXT.md](docs/archive/WHAT_TO_DO_NEXT.md) archived 2026-09-19) |
| **Auditors & researchers** | [chain-registry/DEEP_DIVE_ANALYSIS.md](chain-registry/DEEP_DIVE_ANALYSIS.md) |
| **Testnet expectations** | [docs/archive/TESTNET_PHASE_SCOPE.md](docs/archive/TESTNET_PHASE_SCOPE.md) (archived 2026-09-19) |

---

## Quick start (developers)

The installers verify release signatures with [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) and refuse unsigned releases. No signed release for R9.1 exists yet, so build from source for now: add `-BuildFromSource` (Windows) or `--build` (Linux/macOS).

```powershell
# Windows
.\chain-registry\scripts\install-creg.ps1 -Version v0.4.8-testnet
```

```bash
# Linux/macOS
./chain-registry/scripts/install-creg.sh --version v0.4.8-testnet

# Or build from source
cd chain-registry && cargo build --release -p cli
```

```bash
# Public API serves the maintainer-run R7 chain (observed 2026-11-14).
# To run your own node, see chain-registry/testnet/QUICKSTART.md.
export CREG_NODE_URL=https://api.testnet.cregnet.dev
creg doctor
```

---

## Repository layout (blockchain core)

This repository follows the same pattern as other open blockchains: **protocol code and public docs are visible**; web apps, waitlist infrastructure, and cloud deploy runbooks are not promoted from the default README.

| Path | Contents |
|------|----------|
| [`chain-registry/`](chain-registry/) | Rust workspace, contracts, testnet compose, CLI — **[start here](chain-registry/README.md)** |
| [`circuits/`](circuits/) | ZK Groth16 circuits (Circom) |
| [`docs/README.md`](docs/README.md) | Documentation index |

---

## Documentation

| Document | Purpose |
|----------|---------|
| [docs/archive/TESTNET_SCALE_ARCHITECTURE.md](docs/archive/TESTNET_SCALE_ARCHITECTURE.md) | Future scale-topology design (archived 2026-09-19) — not a current deployment claim |
| [docs/CREG-COMPLETE-DOCUMENTATION.md](docs/CREG-COMPLETE-DOCUMENTATION.md) | **Start here** — architecture, workflow, validator architecture, tokenomics, blockchain structure and the publisher, validator and consumer flows, with a Live/Built/Design/Retired tag on every capability |
| [docs/CREG-DEEP-DIVE-AUDIT-2026-11-14.md](docs/CREG-DEEP-DIVE-AUDIT-2026-11-14.md) | **Current** — audit, live state, testnet readiness and the recommended implementation route |
| [docs/PROTOCOL_PROGRESS.md](docs/PROTOCOL_PROGRESS.md) | **Maintainers** — protocol briefing as of 2026-09-20 (live-network sections superseded by the 2026-11-14 audit) |
| [docs/README.md](docs/README.md) | Documentation index |
| [docs/README.md](docs/README.md) | Full maintainer doc index |
| [WHITEPAPER.md](docs/WHITEPAPER.md) | Public-alpha technical whitepaper (v0.5.0, 2026-11-30) |
| [DEEP_DIVE_ANALYSIS.md](chain-registry/DEEP_DIVE_ANALYSIS.md) | Technical architecture and issue registry |
| [contracts/README.md](chain-registry/contracts/README.md) | Solidity contract status |
| [circuits/README.md](circuits/README.md) | ZK circuit build and verification |
| [CREG-Contribution-Arena/README.md](CREG-Contribution-Arena/README.md) | Separate educational/simulation product — not protocol |

---

## Status (November 2026)

Live values below were read from the public API and the running containers on 2026-12-01 (tip and finalized height 23, 11 packages = 8 revoked + 3 verified, validator-set sync `synced` at L1 block 12,249,217). The faucet row keeps its last observed state and says when it was last running. The protocol description and status tags are in the [v0.5.0 whitepaper](docs/WHITEPAPER.md); the previous assessment is [docs/CREG-DEEP-DIVE-AUDIT-2026-11-14.md](docs/CREG-DEEP-DIVE-AUDIT-2026-11-14.md).

| Milestone | Status |
|-----------|--------|
| Sepolia contracts | Fresh Phase C deployment — addresses in [`phase-c/r7/chain-spec.json`](chain-registry/testnet/phase-c/r7/chain-spec.json) and [`deployment-manifest.json`](chain-registry/testnet/phase-c/deployment-manifest.json). Staking, Registry and ValidatorRewards predate the current source (the 2026-11-14 fixes are not deployed); Governance is the original 2-of-3 `Governance.sol` without the execution delay that the source now has |
| Validator set | Seven voting validators (5-of-7 PBFT), grown from four through automatic admission and certified transitions at heights 22–24, plus four non-voting observers. **All operated by the maintainer**, with concentrated hosting: real finality, but not independent Byzantine fault tolerance |
| Real sandbox engine | Done (Tier 2 nsjail with seccomp-BPF and a digest-pinned rootfs; no development bypass) |
| Public API | Serves R7 at finalized h23 (blocks 21–23 on 2026-11-26/27; no blocks while idle — 24 blocks total); 11 packages (8 revoked in September, 3 verified internal test packages); validator-set sync `synced`, cursor at L1 block 12,249,217 (read 2026-12-01) |
| Faucet | Not running in the operator stack at the time of reading (2026-12-01). Last observed live (2026-11-30): open, ledger reconciled; 100 tCREG per claim, 24 h cooldown, 100 tCREG lifetime cap per address |
| Slashing, rewards, fees | Not live — equivocation is detected (one observer) but not penalized; no rewards paid |
| Post-quantum signatures | Hybrid Ed25519 + ML-DSA-44 built (ADR-017); no activation height scheduled |
| Binary release | [v0.4.8-testnet](https://github.com/samuel-1-avson/chain-registry-blockchain-CREG-/releases/tag/v0.4.8-testnet) (Windows, Linux, and macOS); [v0.4.10-testnet](https://github.com/samuel-1-avson/chain-registry-blockchain-CREG-/releases/tag/v0.4.10-testnet) Validator Console 0.1.0 for Windows |
| Public alpha waitlist | Live — [waitlist.cregnet.dev](https://waitlist.cregnet.dev) |
| Contribution Arena | Separate educational/simulation product — [contribute.cregnet.dev](https://contribute.cregnet.dev) (`0.4.0-public-testnet` deployed 2026-09-20) |
| Phase 1 remediation (gossip, batch, relays) | Done — Iteration 6 |
| Genesis | R7 `genesis_time` 2026-09-26; signed network identity `0x1852b9a8…`; block-zero hash `0f2a3b10…` (served by the live API) |
| External security audit | Open — not started |

This is a **public alpha**, not mainnet. Historical participant expectations: [TESTNET_PHASE_SCOPE.md](docs/archive/TESTNET_PHASE_SCOPE.md) (archived 2026-09-19).

---

## Contributing

Build and test from `chain-registry/`:

```bash
cargo test --workspace
cd contracts && forge test
```

Reference issue IDs from [DEEP_DIVE_ANALYSIS.md](chain-registry/DEEP_DIVE_ANALYSIS.md) in pull requests.

---

## License

MIT — see [LICENSE](LICENSE).
