# Chain Registry (CREG) Technical Whitepaper

> Version: 0.5.0-public-testnet
> Date: 2026-11-30
> Network: `creg-phase-c-testnet-2026-09-26-r7` (R7) on Ethereum Sepolia
> Status: Public alpha testnet, not production BFT. Seven active validators and finalized height 23 observed on 2026-11-30. Every validator and observer is run by the project maintainer, so R7 is not yet independent BFT. Slashing, rewards and fees are not live.
> Related resources: Public testnet quickstart, [CREG-COMPLETE-DOCUMENTATION.md](./CREG-COMPLETE-DOCUMENTATION.md), [CREG_SYSTEM_WORKFLOW.md](./CREG_SYSTEM_WORKFLOW.md), [Architecture Decision Records](./adr/), Contribution Arena
>
> **What changed in 0.5.0:** this edition describes the R7 network and the architecture built since September: hybrid Ed25519 + ML-DSA-44 signatures (ADR-017), the four-zone validator runtime and agentic review (ADR-018), proof-carrying clients and a shared read model (ADR-019), the consensus/operational storage boundary (ADR-020), automatic validator admission, equivocation evidence (ADR-016), and the Validator Console. The dated correction notices that accumulated at the top of 0.4.0 are folded into the text and summarized in [Appendix C](#appendix-c-document-history).

This whitepaper is technical documentation for the Chain Registry public testnet. It is not an offer to sell tokens, investment advice, or a claim of mainnet economic security. tCREG is a testnet token with no monetary value. The external security audit (SEC-401) has not started; production and mainnet claims require audit closure, independent operators, operational hardening, and legal/compliance review.

Where this whitepaper and the signed R7 chain spec or the repository source differ, the spec and the source govern. The consolidated, status-tagged system description is [CREG-COMPLETE-DOCUMENTATION.md](./CREG-COMPLETE-DOCUMENTATION.md); design decisions are recorded in [docs/adr](./adr/).

### How to read the status tags

Features are tagged by how far they have progressed on the live network:

| Tag | Meaning |
| --- | --- |
| **[LIVE]** | Running on the R7 network and observed on 2026-11-30 |
| **[BUILT]** | Implemented and tested in the repository, but not activated or not deployed on R7 |
| **[PROPOSED]** | Designed in an ADR; no implementation decision yet |
| **[RETIRED]** | Removed from the live path; kept only for research or migration analysis |

## Abstract

Modern software depends on package registries whose trust model is often centered on publisher accounts, centralized registry infrastructure, and local package-manager policy. Chain Registry (CREG) introduces an evidence-backed, validator-consensus package registry for open software ecosystems. Publishers submit signed, content-addressed packages; validators reproduce security analysis in isolated environments; consensus-grade votes bind the package identifier, content hash, scanner profile, and evidence digest; finalized records are written to a PBFT-backed CREG chain whose validator set changes only through certified, quorum-signed transitions. Clients verify proofs rather than trusting an API response. Sepolia hosts staking, the token, multisig governance and the registry contracts. CREG's signatures are built to move to a hybrid classical + post-quantum scheme behind an activation height. The legacy L1 batch checkpoint is retired and is not a settlement or anchoring path.

CREG is not a promise that malicious code can never pass a registry. It is a protocol for reducing single-party trust, making package risk evidence transparent, and turning package approval into an auditable, economically accountable network decision.

## 1. Executive Summary

Chain Registry is a decentralized package-integrity network for software supply chains. It targets package publishers, developers, validators, and security researchers who want a verifiable package status layer across ecosystems such as npm, PyPI, Cargo, and similar registries.

The current public testnet is **R7** (`creg-phase-c-testnet-2026-09-26-r7`), launched on 2026-09-26 with fresh Sepolia contracts. On 2026-11-30 the public API reported finalized height 23 with zero finalization lag, a verified chain-spec signature, seven active validators in the L1-synced set, four publishers and eleven package records. Validator-set growth from four to seven validators happened entirely through the automatic admission path: stake on Sepolia, validator attestations, and certified validator-set transitions for heights 22, 23 and 24 **[LIVE]**; the last takes effect with the next block.

The protocol has three layers:

- **Package verdicts.** A deterministic, VRF-seeded mandatory committee analyzes each admitted package in isolation and signs domain-separated votes over the exact bytes and evidence. A `floor(2M/3)+1` quorum of consensus-grade votes decides the verdict **[LIVE]**.
- **Block finality.** A PBFT engine with a durable, crash-safe signing journal finalizes blocks with `floor(2n/3)+1` of the validator set. Validator-set changes are themselves certified by the outgoing set **[LIVE]**.
- **Proof-carrying clients.** The `creg` CLI, resolver and package-manager shims verify proofs, keep an anti-rollback journal, and refuse anything that is not verified. The released CLI does this today **[LIVE]**; the ADR-019 resolver (proof bundles v2, journal v2, quarantine handling, bounded downloads) is in the source but not yet in a CLI release **[BUILT]**.

Since the 0.4.0 edition the project has added:

| Area | Addition | Status |
| --- | --- | --- |
| Cryptography | Hybrid Ed25519 + ML-DSA-44 signatures for PBFT, transitions, evidence, trust roots and publisher signatures (ADR-017) | **[BUILT]**; no activation height is scheduled |
| Validator runtime | Four-zone validator: gateway, consensus/key custody, kernel sandbox and AI agent runner, joined by authenticated IPC (ADR-018) | **[BUILT]**; R7 runs the single-process node with the Tier 2 `nsjail` sandbox |
| Package review | Three-tier kernel sandbox and a contained AI investigator whose findings compile into deterministic, replayable trigger witnesses (ADR-018) | Tier 2 sandbox **[LIVE]**; the rest **[BUILT]** |
| Clients and services | Shared read model, proof bundles, proof-carrying resolver, standalone indexer, L1 services (ADR-019) | Indexer route **[LIVE]**; v4 wire additions **[BUILT]**, activation-gated |
| Storage | Hard boundary between consensus state (RocksDB) and operational state (PostgreSQL) (ADR-020) | **[LIVE]** |
| Accountability | Equivocation detection with self-contained, verifiable evidence (ADR-016) | Detection **[LIVE]** on one observer; Phase 1 governance penalty path **[BUILT]**, not exercised on R7 |
| Admission | Automatic validator admission: L1 stake, EIP-712 attestations, `approveByConsensus`, certified transition | **[LIVE]** |
| Operations | Validator Console desktop app, `creg validator doctor`, quorum L1 reads, project-run Sepolia nodes | Console released for Windows, not code-signed; Sepolia nodes **[LIVE]**; quorum reads **[BUILT]** |

**Honest status.** R7 proves that the protocol machinery works on real hosts. It does not yet prove decentralization. All seven validators and all four observers are operated by the project maintainer, and validator hosting is concentrated on a small number of machines, so a single host failure can halt finality. The three verified packages are internal test packages. Stake is bonded but has never been slashed: a governance penalty path is built (ADR-016 Phase 1) but has not been exercised on R7, and no rewards have been paid. These limits are the main subject of the roadmap in §20.

### 1.1 Committee model

At scale (thousands of validators), full redundant analysis would be impractical. CREG therefore uses a **hybrid mandatory + voluntary committee model**:

- A **mandatory core** (`M = n` for sets of up to 50; capped at 100 above that) is selected deterministically the moment a package is admitted.
- Selection is seeded from a recent finalized block's `vrf_output` (falling back to its hash) combined with package identity, then biased by on-chain stake, reputation and a performance score, and capped at four slots per `eth_address`.
- Only the mandatory core runs the full pipeline. Their consensus-grade votes form the package quorum `floor(2M/3)+1`.
- Voluntary analysis is part of the design, but on R7 only the mandatory committee analyzes and votes.
- The committee (size, ordered members, seed, effective size, and a performance snapshot at finalization) is stored in the `ChainRecord` and exposed via `GET /v1/packages/:canonical/committee` and `creg chain-record`.

The full validator set still provides PBFT block finality. The block-header VRF construction is scheduled to be replaced by an RFC 9381 ECVRF before VRF output is relied on more heavily (ADR-017 decision 7, open).

### 1.2 Certified committee authority and weak subjectivity

A new validator set is accepted only through a transition signed by a distinct quorum (`floor(2n/3)+1`) of the preceding set. The certificate binds the effective height, the prior block anchor, both validator-set hashes and the next set. Its logical transition ID excludes the replaceable signature list, so independently valid quorum subsets converge rather than conflict. Every recipient verifies the full witness, prior-set quorum, identity uniqueness and local continuity before accepting or relaying it **[LIVE]**. A newer rule makes a validator fence the target height before approving a transition, so that two transitions cannot race for it (ADR-017 §10.9) **[BUILT]**.

A fresh or rebuilt node can be configured with a known-good signed validator-set checkpoint. From then on it accepts committee authority only from a certificate history continuous with that exact checkpoint. Checkpoint installation validates the whole certified tail before one atomic replacement. `CREG_REQUIRE_CERTIFIED_COMMITTEES=true` makes admission fail closed when no checkpoint-anchored authority exists. A publication and verification tool exists **[BUILT]**, but no real, independently verified checkpoint has been published, and the live multi-operator long-range and reorg rehearsal has not run.

### 1.3 What CREG combines

- Content-addressed submission (IPFS CIDs and SHA-256) with publisher and validator staking on Sepolia.
- A multi-stage, deterministic evidence pipeline (fetch, bounded unpack, static analysis, kernel sandbox, diff, threat-intel) with advisory AI review kept out of the trust root.
- Hybrid mandatory + voluntary committees with performance snapshots in the chain record.
- PBFT finality with a durable signing journal, certified validator-set transitions, and equivocation evidence.
- Proof-carrying clients that fail closed on unknown, quarantined, revoked or rolled-back state.
- Scheme-agile cryptography with a hybrid post-quantum path behind an activation height.
- Sepolia contracts for staking, governance, token and registry; legacy L1 checkpointing and package-ZK qualification are retired.
- A public alpha with a signed chain spec, documented limits, ADRs, runbooks and evidence records.

The design goal is practical: a developer should be able to ask, "Was this exact package artifact verified by a quorum of accountable validators, under which rules, with which evidence, and is the content still available?" and check the answer without trusting the server that gave it.

## 2. Problem Definition

Software supply-chain attacks frequently exploit gaps between identity, artifact integrity, package-manager behavior, and end-user trust. A compromised maintainer account, stolen API token, malicious dependency update, obfuscated install script, or typosquat can reach downstream developers quickly. Traditional registry trust models often make one organization or one publisher credential the effective root of trust for package availability and install decisions.

The core problems CREG addresses are:

| Problem | Why it matters | CREG response |
| --- | --- | --- |
| Publisher account compromise | A legitimate account can publish hostile artifacts | Require package signatures, on-chain publisher stake, and validator verification before "verified" status |
| Registry centralization | One registry policy or outage can control package trust | Store independent package verdicts on a validator chain with public proofs |
| Weak artifact reproducibility | Users may not know which exact bytes were reviewed | Bind verdicts to canonical package id, content hash, manifest hash, and IPFS CID |
| Non-transparent security review | Scanners may produce opaque or non-reproducible decisions | Attach scanner profile digests, evidence digests, and findings to validator votes |
| Validator or reviewer capture | A single reviewer can be wrong or malicious | Require quorum from staked validators and expose vote metadata |
| Evasive malware | Time-bombs, CI-gated triggers and native droppers evade static review | Kernel-level sandboxing and replayable trigger witnesses (§8.5, §8.9) |
| Long-lived signatures | A future quantum computer could forge today's Ed25519 signatures | Hybrid Ed25519 + ML-DSA-44 signatures behind an activation height (§9.9) |
| Content disappearance | Content-addressed hashes do not guarantee bytes remain retrievable | Operator pinning and availability checks; pinning incentives are designed but not live |

CREG is a package verdict layer, not a replacement for source review, reproducible builds, dependency minimization, or secure runtime controls. It complements those practices by making package approval accountable and machine-verifiable.

## 3. Design Principles

### 3.1 Evidence Before Reputation

Publisher reputation matters, but package approval should be grounded in evidence about a specific artifact. CREG votes bind to the package canonical id, content hash, scanner profile digest, and evidence digest. A package with the same name and version but different bytes is a different trust object.

### 3.2 Determinism For Consensus

Consensus decisions must not depend on live, inconsistent external calls. CREG separates consensus-grade evidence from advisory evidence. Pinned local snapshots, deterministic scanners, and reproducible sandbox profiles can contribute to quorum; live lookups and LLM analysis are advisory unless converted into a pinned, reproducible artifact such as a trigger witness. Consensus encoding is a single canonical form (`creg-sorted-json-v1`) pinned by frozen golden vectors.

### 3.3 Defense In Depth

No scanner catches all malware. CREG combines static analysis, kernel-level sandbox behavior, diffing, ecosystem-specific rules, vulnerability signals, reputation, AI-assisted investigation, quarantine, revocation, and appeal mechanisms.

### 3.4 Fail Closed

When a check cannot be completed, the system refuses rather than proceeds: admission, sandbox bypass, spec signatures, L1 reads, the faucet ledger, and the client install gate all stop on doubt. An unrecognized status is treated as untrusted.

### 3.5 Isolation By Trust Zone

Code that parses untrusted input should not share an address space with signing keys. The validator runtime separates public ingress, consensus and key custody, package execution, and AI review into separate processes with authenticated, least-privilege links (§6.2).

### 3.6 Cryptographic Agility

Every signature carries a scheme identifier, and scheme changes take effect only at a signed activation height so that history before it stays verifiable. This is how CREG moves to hybrid post-quantum signatures without rewriting the past (§9.9).

### 3.7 Transparent Trust Assumptions

The whitepaper and public docs must state where CREG is strong, where it is alpha, and where it depends on external controls such as validator diversity, IPFS pinning, Ethereum L1 availability, key management, and external audits.

### 3.8 Progressive Decentralization

The public alpha starts as a maintainer-run testnet with visible readiness gates. Mainnet-class decentralization requires a larger independent validator set, closed audit findings, governance operations, monitoring, and legal/compliance review.

## 4. Network Roles

| Role | Responsibility | Trust boundary |
| --- | --- | --- |
| Publisher | Signs and submits package artifacts; stakes tCREG before publishing | Must protect the Ed25519 (and, after activation, ML-DSA-44) publish key and the Ethereum EOA |
| Validator | Runs the analysis pipeline, signs votes, participates in PBFT finality and validator-set transitions | Must run the agreed scanner profile and sandbox; must never run its key in two places |
| Observer | Syncs and verifies the chain, serves read APIs, and can run equivocation detection without voting | Not a trust root for package approval |
| Developer / consumer | Queries package status, installs with `creg`, verifies proofs | Chooses which CREG endpoint and checkpoint to trust |
| Governance signer | Holds one key of the 2-of-3 governance multisig | Must protect multisig keys and avoid unilateral control |
| Witness | Co-signs transparency-log heads so a log cannot show different histories to different clients | Independent witnesses are being recruited; none run independently today |
| Auditor / researcher | Reviews contracts, cryptography, protocol, and evidence | Not part of runtime consensus, but critical for confidence |
| Pinning operator | Keeps content-addressed package bytes retrievable | Availability depends on replication and pinning |

## 5. Protocol Overview

### 5.1 Lifecycle

```mermaid
flowchart LR
    A[Package author] --> B[creg publish]
    B --> C[IPFS add + content hash]
    B --> D[Publisher signature]
    D --> E[Node admission]
    C --> E
    E --> F[Pending pool]
    F --> G[Mandatory committee pipeline]
    G --> H[Consensus-grade votes]
    H --> I[Package vote quorum]
    I --> J[PBFT block finality]
    J --> K[CREG chain record]
    K --> L[Proof-carrying CLI and resolver]
    K --> M[Indexer, explorer, hub]
```

The protocol moves package records through a small state machine:

| State | Meaning |
| --- | --- |
| `UNKNOWN` | The node has no package record and no pending submission |
| `pending` | The node admitted the package and it awaits validator finality |
| `verified` | A validator quorum accepted the package and the CREG chain stored it |
| `quarantined` | A hard block with a reason and a deadline, used for findings that need more time; it cannot be overridden by `--unverified` |
| `quarantine_expired` | A quarantine that reached its deadline without a verified release; permanent, like revoked |
| `revoked` | Governance or the publisher revoked the package, or consensus rejected it |

Clients block `revoked` packages, and an anti-rollback journal keeps them blocked even when the node is unreachable. The quarantine states and their client handling are in the source and arrive with the next CLI release **[BUILT]**. Users should set `CREG_NODE_URL` to a public or operator endpoint they trust.

### 5.2 Publish Path

1. The publisher prepares a package artifact and manifest.
2. The CLI computes a content hash and pins or uploads the artifact to IPFS.
3. The publisher signs the canonical payload with an Ed25519 key from `creg keygen` or derived from their wallet through `creg login`. Publisher, namespace-controller and revocation signatures can also be hybrid (§9.9).
4. The publisher's Ethereum EOA must have publisher stake in `Staking.sol`.
5. The node verifies admission requirements, stores the package as pending, and exposes pending status. Publisher-authorized packages are voted under the `creg-vote-v3` domain.

### 5.2.1 Authoritative Namespace Ownership (CR-07)

CR-07 replaces first-submitter ownership of npm and PyPI names with upstream-verified ownership, while keeping consensus deterministic:

1. The proposed controller signs a fresh intent binding chain ID, genesis hash, purpose (`claim` or `recover`), canonical namespace, current and proposed controllers, a durable nonce, and an expiry. The intent excludes its enclosing artifact digest.
2. A new upstream release contains that exact intent. Each attesting validator independently fetches the official evidence and artifact (redirects disabled, bounded sizes), computes the registry-native artifact identity (SHA-512 for npm, SHA-256 for PyPI), and runs a hash-pinned verifier sidecar outside consensus to check registry signatures, pinned policy and trust material, and exact intent inclusion.
3. Each validator retains the evidence and artifact under local quotas and signs an authority statement bound to a recent canonical block and its validator-set hash.
4. A `floor(2n/3)+1` certificate from the preceding set is attached to the v4 first claim or recovery. Consensus verifies the certificate, policy pins, controllers and fork anchor without contacting npm or PyPI, so replay, restart and reorg remain deterministic.

After activation, `delegate`, `transfer` and `recover` lifecycle actions require the matching signatures and single-use nonces, and the same reducer runs at proposal, pre-prepare, insertion, rebuild, sync and reorg preflight. The private attestation routes require an operator API key in addition to validator signatures. Since ADR-017 Increment 5a/5c, authority certificates and controller signatures can be hybrid **[BUILT]**.

**Status.** The mechanism is implemented as a fail-closed boundary, and its activation manifest is checked in **disabled** **[BUILT]**. It is not production upstream authority: official npm evidence does not distinguish trusted (OIDC) publishing from a token-based publish that requested provenance, so the npm verifier deliberately cannot return success; both ecosystems still need reviewed production policy and trust roots, positive production fixtures, a signed activation, an operator rehearsal, sandboxed verifier deployment, and independent review.

### 5.3 Validation Path

Mandatory committee members fetch the exact artifact bytes by CID, verify hashes, unpack them with bounded decompression, execute the security pipeline, produce a deterministic risk summary, sign a vote, and gossip it. A vote is consensus-grade only when it includes complete bundle references, a non-degraded scanner profile, and a non-empty evidence digest.

### 5.4 Finality Path

CREG uses two related consensus layers:

| Layer | Purpose | Signature domain |
| --- | --- | --- |
| Package vote accumulator | Decides whether a package can become verified | `creg-vote-v2`, `creg-vote-v3` (publisher-authorized); `creg-vote-v4` after activation **[BUILT]** |
| Block PBFT engine | Finalizes CREG chain blocks containing package records | `creg-pbft-v1`, plus view-change and re-proposal domains |

Notation: **n** is the active validator-set size. **M** is the mandatory analysis-committee size (`M = n` when `n ≤ 50`, capped at 100 above that). Package evidence uses **M**. Block PBFT and validator-set certificates use **n**. Block PBFT quorum is `floor(2n/3) + 1`; package evidence quorum is `floor(2M/3) + 1` mandatory-committee approvals. With R7's seven validators, both are 5.

### 5.5 Install And Verify Path

Developers query package status with the `creg` CLI before installation. The released CLI verifies light-client proofs (package record, Merkle proof and PBFT signatures), enforces install freshness and an anti-rollback journal, and its PATH shims fail closed **[LIVE]**. The current source goes further **[BUILT]**; the latest CLI release (`v0.4.9-testnet`) predates this work. In the source, the resolver runs one install-grade path for `install`, `audit`, `status` and `verify`:

- It verifies `ProofBundleV2` (package record, Merkle proof, PBFT signatures and committee quorum certificate) against the validator set for that height, using the same committee QC verifier as the node.
- It keeps an fsync'd anti-rollback journal (journal v2) so a node cannot roll a package back from revoked or quarantined to verified.
- Positive cache entries live at most five minutes, and `UNKNOWN` is never cached.
- Downloads go through a bounded verifying downloader: strict CID grammar, timeouts, streaming SHA-256, a 64 MiB default cap, and a private temporary directory.
- Node-supplied text is sanitized before it reaches the terminal.
- Package-manager shims fail closed, but direct `creg install` remains the strictest path.

## 6. System Architecture

```mermaid
graph TD
    Publisher[Publisher CLI] --> IPFS[(IPFS)]
    Publisher --> GW[Zone 1: gateway / node API]
    GW --> Admission[Admission and rate limits]
    Admission --> Pending[Pending pool]
    Pending --> Pipeline[Mandatory committee pipeline]
    Pipeline --> Sandbox[Zone 3: kernel sandbox]
    Pipeline --> Agent[Zone 4: AI agent runner]
    Pipeline --> Vote[Signed validator vote]
    Vote --> P2P[libp2p Gossipsub]
    P2P --> Consensus[Zone 2: PBFT, vote accumulator, signing keys]
    Consensus --> Store[(RocksDB consensus store)]
    Store --> View[registry-view read model]
    View --> Resolver[Proof-carrying resolver and CLI]
    View --> Indexer[Standalone indexer]
    Indexer --> PG[(PostgreSQL operational store)]
    View --> Explorer[Explorer, hub, Validator Console]
    Consensus -->|validator set, staking, admission| L1[Sepolia contracts]
```

### 6.1 Implementation Stack

| Layer | Current implementation |
| --- | --- |
| Node runtime | Rust (pinned toolchain), Tokio, axum, tonic |
| Networking | libp2p 0.56 Gossipsub, Kademlia, Noise, Yamux |
| Consensus storage | RocksDB, single writer, 19 column families |
| Operational storage | PostgreSQL via `sqlx` for the faucet, relayer, L1 signer and indexer only |
| Consensus | PBFT block finality with a durable signing journal; package vote accumulator |
| Signatures | Ed25519 (strict verification) today; hybrid Ed25519 + ML-DSA-44 behind activation; secp256k1 for Ethereum |
| Content addressing | IPFS CIDs and SHA-256 content hashes |
| Contracts | Solidity on Sepolia: token, staking, governance, registry, reputation, appeal, validator rewards |
| Sandbox | Firecracker + eBPF, hardened `nsjail` + seccomp, `wasmtime` 48 |
| Observability | Prometheus metrics and alert rules, Grafana, health endpoints with build provenance |
| User tools | `creg` CLI, explorer, hub, Validator Console, testnet runbooks |

### 6.2 Validator Runtime: Four Zones (ADR-018)

The original node was one process that terminated public traffic, held signing keys, executed untrusted packages and committed blocks. ADR-018 splits it into four zones, each with only the environment and capabilities it needs **[BUILT]**:

```mermaid
flowchart LR
    Pub["Public HTTP / P2P"] --> Z1["Zone 1: creg-gateway"]
    Z1 -->|zone-ipc| Z2["Zone 2: creg-consensusd (signing keys, PBFT, RocksDB)"]
    Z2 -->|zone-ipc| Z4["Zone 4: creg-agent-runner (AI review)"]
    Z4 -->|zone-ipc| Z3["Zone 3: creg-sandboxd (Firecracker / nsjail / wasmtime)"]
    Sup["creg-node-supervisor"] -.->|spawns, contains, reports status| Z1
    Sup -.-> Z2
    Sup -.-> Z3
    Sup -.-> Z4
    Op["Operator tools"] -->|read-only operator role| Z1
```

| Zone | Process | Holds | Exposure |
| --- | --- | --- | --- |
| 1 | `creg-gateway` | No keys | Public HTTP and P2P ingress |
| 2 | `creg-consensusd` | Validator signing keys, PBFT state, the consensus store | Internal IPC only |
| 3 | `creg-sandboxd` | No keys | Executes untrusted packages inside the kernel sandbox |
| 4 | `creg-agent-runner` | No validator keys; model credentials by reference | Calls operator-configured models through a proxy |

Inter-zone frames are authenticated with HMAC under per-link keys derived by HKDF, carry replay windows, and the operator role is limited to read-only diagnostics. The supervisor contains its children (Job Objects on Windows, parent-death signals on Linux), publishes a versioned status file, and honours a graceful stop request.

**Status.** The four-zone runtime is Linux-only, and Tier 1 needs KVM. The R7 fleet still runs the single-process node image with the Tier 2 `nsjail` sandbox.

### 6.3 Shared Read Model And Clients (ADR-019)

One versioned read model, `registry-view`, feeds the node API, indexer, resolver, CLI, explorer and Validator Console, so every surface interprets status the same way. ADR-019 delivered:

- v4 read routes, SSE v2 and an OpenAPI description, with a per-package status index and `status_root`;
- certified status transitions and `ProofBundleV2` with shared committee QC verification;
- the proof-carrying resolver with journal v2 and the bounded downloader (§5.5);
- CLI evidence panels and offline `creg evidence verify-witness`;
- the standalone indexer serving `/v1/index/*` through the public edge **[LIVE]**;
- L1 services and a supply-chain dependency burn-down;
- explorer and hub hardening: strict security headers, Trusted Types and Sign-In with Ethereum hardening.

The v4 wire additions are bundled into the same activation as hybrid signatures and are not active on R7 **[BUILT]**.

### 6.4 Storage Boundary (ADR-020)

RocksDB is the only source of truth for consensus state (blocks, packages, namespaces, transparency log, reorg journal, finalized work), opened single-writer by the node. PostgreSQL holds operational state only (faucet ledger, relayer, L1 nonce ledger and writer lease, indexer read model), and every table must be reconstructible from chain data or expendable. No crate on the consensus path links a PostgreSQL client. A database outage therefore degrades services such as the faucet but never blocks block production or finality **[LIVE]**.

### 6.5 L1 Services

- **Quorum reads.** Security-critical L1 reads (validator-set sync, staking, faucet reconciliation, the pinner) can require agreement across several configured RPC providers instead of trusting the first answer **[BUILT]**. How many independent providers each live node is configured with has not been verified.
- **Single-writer L1 signer.** `l1-tx` allocates nonces from a durable ledger under a writer lease, so two signers can never reuse a nonce, and it fails closed when the ledger is unavailable **[BUILT]**.
- **Project-run Sepolia nodes.** The project runs its own Sepolia execution and consensus clients (Geth with Lighthouse, Nethermind with Teku) **[LIVE]**. Moving every service off third-party RPC providers and onto them is still in progress.
- **Bridge.** Legacy L1 checkpointing is disabled by the Phase 0 safety freeze **[RETIRED]**.

### 6.6 Operator Tooling

The **Validator Console** is a Tauri v2 desktop app for operators. It discovers local validators, shows health and a source-aware admission status, enrolls and manages validators through the CLI's browser-wallet flow (with an EIP-6963 multi-wallet picker), shows four-zone diagnostics, edits AI configuration with revision checks, streams logs and events, and shows evidence and the quarantine queue. The `v0.4.10-testnet` release carries Windows installers for console 0.1.0, which are not code-signed. The later remediated console, with a reproducible, self-identifying release pipeline and a matching bundled CLI, has not been released yet. The CLI adds `creg validator doctor`, evidence inspection commands, and a read-only check that warns when one host or operator holds too much voting power.

## 7. Package Record And Evidence Model

A CREG package record centers on a canonical package id:

```text
<ecosystem>:<name>@<version>
```

Examples:

```text
npm:example@1.2.3
pypi:example@1.2.3
cargo:example@1.2.3
```

The key invariant is that validator decisions are bound to exact artifact bytes and the evidence profile used to evaluate them.

| Field | Purpose |
| --- | --- |
| Canonical id | Stable package key across API, contracts, CLI, and explorer |
| Content hash | Binds the verdict to exact artifact bytes |
| IPFS CID | Content-addressed retrieval path |
| Manifest hash | Binds declared package metadata where available |
| Publisher signature | Proves submission authority under the publisher key |
| Publisher EOA | Binds submission to on-chain stake |
| Namespace authority certificate | Binds a v4 first claim or recovery to verified upstream evidence and a preceding-set quorum (§5.2.1) |
| Scanner profile digest | Commits to rule, model and profile versions used by the validator |
| Evidence digest | Commits to deterministic findings used in the vote |
| Validator signature | Commits a validator's approval or rejection vote |
| Analysis committee | Ordered members, seed, effective size and performance snapshot at finalization |
| Quarantine fields | Reason, content hash and deadline for a quarantined record |
| Trigger witness | A deterministic, replayable reproduction of a dangerous behavior (`creg-trigger-witness-v1`) **[BUILT]** |
| PBFT signatures | Commit finalized blocks to validator consensus |

## 8. Validator Security Pipeline

CREG's validator pipeline is designed to make package approval hard to fake and easy to audit. At large validator set sizes, the expensive parts of the pipeline (IPFS fetch, sandbox execution and full evidence production) are performed only by the publicly verifiable **mandatory analysis committee**.

### 8.1 Committee Selection

- Computed deterministically at admission, persisted with the pending package, and reused by the pipeline; validators do not apply a second sampling step.
- Seeded from a recent finalized block's `vrf_output` combined with package identity and chain tip.
- Ordered by stake, reputation and performance, with a cap of four slots per `eth_address`.
- Stored as an `AnalysisCommittee` in the pending entry and later in the `ChainRecord`.

### 8.2 Mandatory vs Voluntary

Only the mandatory core must produce consensus-grade evidence for the package quorum. The design lets any validator run the pipeline voluntarily and contribute recorded votes (`is_mandatory=false`) that help during committee expansion. On R7, only the mandatory committee analyzes and votes. R7's `max_validators` is 50, so today `M = n`.

### 8.3 Admission

Before a package enters consensus, admission checks include:

- Publisher signature verification and publisher authentication on every ingress path, including P2P submissions.
- On-chain publisher stake.
- Canonical id and content-hash validation.
- IPFS fetchability.
- Bounded unpacking (`creg-unpack`): decompression limits, path and manifest validation, and non-UTF-8 content that cannot silently blind scanners.
- Rate limits and operator API controls.
- Pre-mempool rule gates for high-risk patterns.

### 8.4 Static Analysis

Static analysis examines package contents for dangerous APIs, install hooks, obfuscation, credential exfiltration patterns, typosquatting signals, ecosystem-specific files, high-entropy blobs, pinned vulnerability advisories, and YARA-X rule matches. Consensus-relevant analysis uses pinned or local data so different validators reproduce the same result.

### 8.5 Behavioral Sandbox

The sandbox executes package behavior under kernel isolation, in three tiers:

| Tier | Engine | Host requirement | Status |
| --- | --- | --- | --- |
| 1 | Firecracker microVM with in-guest eBPF tracing | Linux with KVM | **[BUILT]** |
| 2 | Hardened `nsjail` with seccomp-BPF and a digest-pinned Alpine rootfs | Linux | **[LIVE]** on R7 |
| 3 | `wasmtime` with capability-gated WASI and resource limits | Any | **[BUILT]**; fallback |

Sandboxes fail closed: an unmounted tarball, missing rootfs or degraded engine produces a degraded (non-consensus-grade) result rather than a clean one. `CREG_DEV_SANDBOX` bypass requires a testnet profile and is reported in health; the public R7 health endpoint reports `nsjail`, `dev_bypass: false` and `isolated: true`. Depending on the tier, sandbox evidence can include network hosts and TLS SNI, filesystem writes, process spawns, kernel-level evasion such as `memfd_create`, `ptrace` and `io_uring` (Tier 1 tracing), canary-secret access, timeouts and manifest violations.

### 8.6 Differential Analysis

Validators compare a new version against prior verified behavior. An update that adds a network beacon, install script, filesystem write, or obfuscated code path can receive elevated risk even if each behavior is not independently conclusive.

### 8.7 Vulnerability And Malware Signals

The validator stack supports YARA-X rules, threat-intel hashes, and OSV advisory data. Live external lookups stay out of the deterministic consensus path unless they are pinned or otherwise made reproducible.

### 8.8 PGP, Reputation, And Publisher Context

CREG can verify detached PGP signatures and track publisher and validator reputation. Reputation influences review context and committee ordering, but it does not replace package-specific evidence.

### 8.9 AI-Assisted Investigation

ADR-018 replaces the earlier one-shot LLM review with a contained investigator in Zone 4 **[BUILT]**:

- Operators choose local models (Ollama, vLLM, llama.cpp, LM Studio) or API providers (Anthropic, Gemini, OpenAI, OpenRouter) in `validator-ai.toml`, with credentials held by reference.
- The investigator follows a CaMeL-style split between control and data, so package content cannot issue instructions to the agent.
- Its output is advisory. It never blends into the deterministic risk score.
- When it finds a dangerous behavior, it compiles the finding into a `TriggerWitnessV1`: a small, signed, deterministic recipe that any peer can replay in its own sandbox with no LLM call (at most two replays per package). A replayed witness is consensus-grade evidence; the model's opinion is not.
- Findings that cannot be turned into a witness can hold a package in **Class C quarantine** for at most 72 hours, after which it fails closed to revoked unless a verified release clears it.

Witness voting, semantic votes and Class C holds use the `creg-vote-v4` wire format and activate with it. Public surfaces label AI output separately from deterministic findings.

## 9. Mechanical Consensus And Finality

CREG uses "mechanical consensus" to mean deterministic, machine-checkable agreement over package status and validator membership. Validators evaluate explicit rules, sign bounded, domain-separated messages, and let contracts or nodes verify threshold agreement.

CREG has four consensus surfaces:

| Surface | What it decides | Primary verifier | Threshold |
| --- | --- | --- | --- |
| Validator admission | Whether a pending applicant joins the active set | `Staking.approveByConsensus`, then a certified transition | At least two thirds of active validators |
| Package evidence | Whether exact package bytes become verified or rejected | CREG vote accumulator | `floor(2M/3) + 1` mandatory-committee approvals |
| Block PBFT finality | Whether a CREG block is finalized | PBFT engine | `floor(2n/3) + 1` of the validator set |
| Optional L1 package finalization | Whether an L1 package record becomes verified | `Registry.finalizePackage` | Contract `quorumPct`, default 67%; not used on R7 |

Every canonical child block must have a timestamp strictly later than its parent. Live PBFT proposals use whole Unix seconds and must be within 60 seconds of the receiving node's clock; replay, sync and reorg validation use parent-child monotonicity only.

### 9.1 Validator Admission

Validator admission admits new operators without relying on one privileged key. On R7 it runs automatically **[LIVE]**:

1. The applicant generates consensus keys, starts a node, approves the staking contract, and calls `applyToBeValidator` with at least 100 tCREG. The application is `Pending`.
2. The operator registers the node identity with `POST /v1/validators/register`, proving control of the staking wallet (EIP-191) and of the consensus key (Ed25519), with a timestamped nonce. The registration also carries the validator's ML-DSA-44 key binding (`creg-pq-binding-v1`).
3. Active validators independently evaluate the applicant against a versioned rule set (stake present, identity registered, cooldown respected, application not expired, rule-set version current) and sign an EIP-712 attestation over `(applicant, stake, nonce, ruleSetVersion, validatorSetEpoch)`.
4. Any node holding attestations from at least two thirds of the active set submits the sorted bundle to `Staking.approveByConsensus`, which checks signer activity and ordering, signature recovery, nonce freshness, pending state, application timeout, epoch and quorum.
5. After the activation is final on Sepolia (six blocks), the current validator set signs a certified validator-set transition effective at a fenced height (§1.2).

On-chain invariants:

| Invariant | Purpose |
| --- | --- |
| Applicant must be `Pending` | Prevents re-approving active, rejected, withdrawn, or nonexistent accounts |
| Stake must meet `minValidatorStake` | Keeps admission economically bonded |
| Application must be inside `APPLICATION_TIMEOUT` | Prevents stale approvals |
| Nonce must be unused | Prevents replay of an old bundle |
| Signed validator-set epoch must equal the live epoch | Invalidates a bundle after any membership change |
| Signers must be active, strictly sorted, and recover correctly | Prevents duplicates and forgeries |
| `signerCount * 3 >= activeValidatorCount * 2` | Enforces the two-thirds quorum |

Governance keeps an emergency approve/reject path while enabled; it can be permanently disabled so admission becomes consensus-only. Admission telemetry reports conflicts when the wallet seen on L1 differs from the wallet a node reports.

### 9.2 Package Evidence Vote Messages

Package votes are signed over domain-separated messages. The base format is:

```text
creg-vote-v2|<canonical>|<content_hash>|<approved>|<validator_pubkey>|<scanner_profile_digest>|<evidence_digest>
```

Publisher-authorized votes use `creg-vote-v3`. After activation, `creg-vote-v4` envelopes add hybrid signatures, trigger witnesses and quantized semantic votes **[BUILT]**. The pre-activation formats are frozen by golden-vector tests and stay byte-identical until the activation height.

### 9.3 Consensus-Grade Package Votes

A vote counts toward quorum only if it comes from a known active validator, carries a valid signature, a non-empty evidence digest, complete analysis bundle references, and a non-degraded scanner profile, and agrees with the quorum on the evidence/profile bundle. Degraded votes are stored for transparency but excluded. Duplicate votes do not count twice. Enough rejections make approval impossible and reject the package.

| Assigned validators | Required quorum |
| --- | --- |
| 4 | 3 |
| 5 | 4 |
| 7 | 5 |
| 10 | 7 |

### 9.4 PBFT Block Finality

Finalized package decisions become CREG chain transactions. The PBFT engine runs PRE-PREPARE, PREPARE and COMMIT with signatures under the `creg-pbft-v1` domain:

```text
creg-pbft-v1:<phase>:<block_hash>
```

| Phase | Mechanic | Failure handling |
| --- | --- | --- |
| PRE-PREPARE | Selected proposer broadcasts the candidate block | Non-selected proposers are rejected |
| PREPARE | Validators verify and sign the block hash | Quorum moves the round to COMMIT |
| COMMIT | Validators commit to the prepared block | Quorum finalizes and stores the block |

Safety properties:

- **Durable signing journal.** Before signing, a validator records the vote in an fsync'd journal bound to its identity, so a crash and restart cannot make it sign a conflicting value **[LIVE]**.
- **Certified view changes.** For `n = 3f + 1`, a replacement proposer must carry a new-view certificate with `2f + 1` signed view-change messages (`creg-pbft-view-change-v1`) and re-propose the highest prepared value (`creg-pbft-reproposal-v1`). A local timeout alone only starts a signed view-change vote.
- **Strict verification.** Consensus signatures are verified with `verify_strict`, which rejects malleable encodings.
- **Frozen formats.** Block hashing, canonical encoding and signed message formats are pinned by golden vectors.

The security assumption is standard for PBFT: safety holds while fewer than one third of the validators are Byzantine, under network assumptions that allow timely view changes. A three-validator set requires unanimity unless an explicit local/testnet flag opts into a 2-of-3 bootstrap quorum; that shortcut is not a mainnet assumption. A durable-COMMIT crash-replay drill and chaos, partition and soak testing have not yet been run.

### 9.5 Optional L1 Package Finalization

The current Solidity `Registry.finalizePackage` source verifies EIP-712 `PackageVerdict` signatures that bind the chain and Registry deployment, canonical package key, content hash, decision, the exact `Staking.validatorSetEpoch`, the current `quorumPct`, and an issuance window of at most 15 minutes. Required approvals are `ceil(activeValidators * quorumPct / 100)`, with `quorumPct` defaulting to 67. This path is separate from the CREG vote accumulator and is not used on R7, whose deployed Registry predates the current source (§10).

### 9.6 Validator Set

The signed chain spec contains the bootstrap validator set. After genesis, the validator set changes only through certified transitions driven by L1 staking state (§9.1, §1.2). On R7, the set grew from four to five at height 22 and six at height 23, and a transition to seven is certified for height 24 **[LIVE]**. Nodes verify historical blocks against the validator set certified for that height, and validator-set sync is chain-authoritative.

### 9.7 Equivocation Evidence (ADR-016)

A validator that signs two conflicting messages for the same slot equivocates. CREG's detector produces self-contained evidence that anyone can verify, for Ed25519 and hybrid votes, with `creg evidence verify-equivocation`. Detection is permissionless and can run on any node, including observers; on R7 it has run opt-in on one observer since 2026-11-15 **[LIVE]**. In current fleet builds every validator runs it and cannot switch it off, while observers opt in **[BUILT]**.

Penalties follow ADR-016's three phases. Phase 1 — governance-mediated penalties — is **[BUILT]**: the decisions are resolved (Critical, 30% per proven offense), `creg evidence slash-proposal` builds the Governance proposal offline from verified evidence, contract tests drill execution end to end, and an operator runbook covers verification, deduplication and confirmation. It has not been exercised on R7: no evidence has been recorded against the live set and no slash proposal has been submitted, so equivocation on R7 is still detectable and provable but has cost no validator anything. Contract-enforced penalties wait for the next contract migration **[PROPOSED]**, and trustless on-chain proof would be added only if mainnet requires it.

### 9.8 Liveness Signals (ADR-021)

The chain produces blocks only when there is finalized work. That keeps an idle testnet quiet but makes an idle chain look like a stalled one. Validator liveness metrics derived from accepted signed messages, and alerts that only page when there is pending work, are **[BUILT]**. ADR-021 records four heartbeat options (metrics only, an operator canary transaction, periodic empty blocks behind an activation height, or signed liveness beacons under a `creg-liveness-v1` domain) **[PROPOSED]**; the choice is an open maintainer decision.

### 9.9 Hybrid Post-Quantum Signatures (ADR-017)

Every CREG-native signature is Ed25519 today. A large enough quantum computer could recover an Ed25519 private key from its public key, and every validator and publisher key is public. ADR-017 therefore moves CREG to a **hybrid** scheme, `hybrid-ed25519-mldsa44-v1`: each signature carries both an Ed25519 and an ML-DSA-44 (FIPS 204) signature, and both must verify. Ed25519 protects against a bug in young ML-DSA implementations; ML-DSA-44 protects against a quantum attacker. Forging a hybrid signature requires breaking both.

| Increment | Scope | Status |
| --- | --- | --- |
| 1–2 | Scheme-agile crypto module; ML-DSA-44 and hybrid primitives; ACVP and malformed-input corpora; v2 key files; `creg keygen --scheme hybrid`; a JavaScript verifier with Rust/JS differential tests | **[BUILT]** |
| 3, 3b, 3c | ML-DSA-44 keys bound to each validator's Ed25519 identity in the spec, registration, gossip and admission; quorum-certified enrollment for existing validators | **[BUILT]** |
| 4a–4c | Height-gated hybrid PBFT, view-change, re-proposal and transition signatures; the activation mechanism; quorum-certified ML-DSA key rotation | **[BUILT]**; a local four-validator run crossed the activation height |
| 5a–5c | Hybrid equivocation evidence and CR-07 certificates; dual-signed chain spec, transparency log, witnesses and checkpoints; publisher, namespace-controller, revocation and rotation signatures | **[BUILT]** |

Consequences:

- **Activation.** The switch happens at a signed `hybrid_signature_activation_height`. No R7 chain spec schedules it, and no hybrid spec-signing key exists yet.
- **History.** Blocks before the activation height stay Ed25519-only and remain verifiable. They gain protection against a future quantum forger only through hybrid-signed checkpoints taken after activation.
- **Size.** ML-DSA-44 public keys are 1,312 bytes and signatures 2,420 bytes; a hybrid signature is 2,484 bytes. Consensus messages grow by roughly 40 times.
- **Custody.** Each validator holds a second secret, `CREG_VALIDATOR_PQ_KEY`, with the same custody as its Ed25519 key.
- **Upgrades.** The ML-DSA library (RustCrypto `ml-dsa`, pinned exactly) is young; any upgrade becomes a consensus change.

## 10. Ethereum L1 Contracts

R7 uses a fresh set of Sepolia contracts deployed for the network launch on 2026-09-26. The addresses below are pinned in the signed R7 chain spec, except where noted. On 2026-11-30 each deployed contract's runtime bytecode was compared, read-only, with a build of the current source (CBOR metadata stripped, constructor immutables masked).

| Contract | R7 Sepolia address | Deployed code vs current source | Role |
| --- | --- | --- | --- |
| `CregToken.sol` (tCREG) | `0xbC2a72107C6765364D0A822a88A6e6C61f30EAa6` | Matches | ERC-20 testnet token with a 42M cap and permit support |
| `Governance.sol` | `0x0AB4Db22A9902B8Ef678aBd408889af22277d24E` | **Differs** since the execution delay was added to the source; it matched `Governance.sol` on 2026-11-30 | 2-of-3 multisig; owns the token and controls parameters |
| `Staking.sol` | `0x61c00EBe7C46f0bcE63942F7E15Bcc434DFC9B7C` | **Differs** | Publisher and validator stake, admission, unbonding, slashing |
| `Registry.sol` | `0x23c7FB8e6fd932C1078Ff76244470557E5e6bd99` | **Differs** | L1 package lifecycle and EIP-712 finalize/revoke paths |
| `Reputation.sol` | `0x0106D8696B110aBbe0DFa7476b58104fF4c3e5f7` | Matches | Validator and publisher scoring (0–100; new accounts start at 50) |
| `Appeal.sol` | `0x277958bcaEb9aE728755F9dA97861cab7d7D6611` | Matches | Appeal bonds, panel votes, pull-payment refunds |
| `ValidatorRewards.sol` | `0xf616699ff68E2a310549fa4280475589B0EB0E49` | **Differs** | Work-based reward distribution (not dispatched; §11.7) |
| `PinningRewards.sol` | `0xC35C52315492e5A062f3280829Ba714442216B46` | Not checked; not pinned in the signed spec | Pinning incentives (no funded pool; §11.9) |
| `VRF.sol`, `ZKVerifier.sol` | Not deployed (zero address) | — | — |

What the differences mean:

- **Staking and Registry predate the 2026-11-14 contract fixes.** Those fixes (validator-list de-duplication, slash-pool share accounting across epochs, and release of self-revocation bonds) are in the source with proof-of-concept tests, but the R7 contracts were deployed before them and are not upgradeable in place. They apply only after a coordinated redeployment.
- **Governance has no execution delay on R7.** The deployed contract is the original `Governance.sol`, so an approved proposal executes immediately once two of three signers approve. `Governance.sol` in the source now queues approved proposals for at least 48 hours **[BUILT]**; it applies only after a coordinated redeployment.
- **ValidatorRewards** differs from the current source; reward dispatch is not live in any case.

Other accounts: the treasury/deployer EOA is `0x3A3206D683441AA91cCA7CD5757B1F0ca463213A` and the faucet wallet is `0x721C8dBD8208CA9dBdcC12AE9339225458608B81`. The addresses of the retired `creg-testnet-1` network (beginning `0x3060`, `0x167A`, `0x122B`, `0x0fC1` and `0xD0F4`) must not be used.

### 10.1 Committee Randomness

`VRF.sol` (Chainlink VRF with a Fisher-Yates shuffle over the active set) exists in the source but is not deployed on R7. Committee randomness on R7 comes only from the node-side, block-header `vrf_output` used for proposer and committee seeding (§8.1). Replacing that construction with RFC 9381 ECVRF is an open ADR-017 decision.

### 10.2 Reputation Scoring

`Reputation.sol` scores each account from 0 to 100 from recorded approvals, rejections and weighted mistakes; new accounts start at 50. Scores feed committee ordering, slash-pool redistribution and review context, but never replace package-specific evidence.

### 10.3 Appeals

`Appeal.sol` lets a publisher bond 0.1 ETH to reopen a rejected package before a governance-approved panel. Panelists post 0.01 ETH per vote; three agreeing votes resolve the appeal within seven days. Winners withdraw via pull-payment; forfeited bonds go to governance.

## 11. Tokenomics And Incentive Design

The CREG token is the economic coordination asset of the contract system: it bonds publishers and validators, parameterizes participation, can be slashed for misconduct, and can fund ecosystem programs. On the testnet it is `tCREG`, a token with no monetary value, and none of the parameters below are finalized mainnet economics.

### 11.1 Token Purpose

| Function | Explanation | R7 status |
| --- | --- | --- |
| Publisher stake | Publishers bond tCREG before submission so malicious packages can carry consequences | **[LIVE]** as a gate; never slashed |
| Validator stake | Validators bond tCREG before joining consensus | **[LIVE]** as a gate; never slashed |
| Slashing and redistribution | Penalties accumulate in a slash pool that can reward honest validators | Governance penalty path **[BUILT]** (§9.7); never exercised on R7 |
| Governance-controlled growth | The unminted reserve can be released by governance for approved programs | No release decided |

CREG is not gas. Sepolia transactions still require Sepolia ETH.

### 11.2 Supply Model

| Parameter | Value |
| --- | --- |
| Token name / symbol / decimals | `Chain Registry Token` / `CREG` (tCREG on testnet) / 18 |
| Maximum supply | 42,000,000 |
| Minted at deployment | 20,000,000 |
| Unminted capacity | Up to 22,000,000, by governance proposal only |
| Mint authority | The Governance contract (owner) |
| Burn | Holders can burn their own tokens |
| Permit | EIP-712 `permit` for allowances |

The cap is enforced as `totalSupply + mintAmount <= 42,000,000`. It is a cap on **outstanding** supply: burning tokens lowers `totalSupply` and reopens mint headroom. A cumulative-issuance cap would need a future token version. The reserve is never emitted automatically.

### 11.3 Initial Allocation And Custody

The token constructor accounts the 20,000,000 minted tokens in four buckets:

| Allocation bucket | Amount | Percent of max supply |
| --- | ---: | ---: |
| Team | 4,000,000 | ~9.52% |
| Investors | 3,000,000 | ~7.14% |
| Community | 5,000,000 | ~11.90% |
| Treasury | 8,000,000 | ~19.05% |
| Unminted capped reserve | 22,000,000 | ~52.38% |
| Maximum supply | 42,000,000 | 100.00% |

**Custody on R7.** The buckets are constructor accounting, not separate wallets. All four were minted to a single treasury account, which still holds nearly all of the supply apart from operational transfers such as the faucet float. There is no vesting, lockup or beneficiary reconciliation, and the bucket names describe intended categories only. These are testnet tokens; a real allocation, custody and vesting policy is a mainnet prerequisite (§11.11).

### 11.4 Staking Roles And Minimums

| Role | Minimum | Contract path | Purpose |
| --- | ---: | --- | --- |
| Publisher | 1 tCREG | `stakeAsPublisher` | Required before publishing packages |
| Validator | 100 tCREG | `applyToBeValidator` | Required before validator admission |
| Light validator | 50 tCREG | Contract constant present | Future or specialized role; not used |

Minimums are governance-configurable through `updateMinStakes`; the R7 spec mirrors the 1 and 100 tCREG values. The validator onboarding flow is described in §9.1.

### 11.5 Validator Lifecycle

| State | Meaning |
| --- | --- |
| `None` | No validator record |
| `Pending` | Stake escrowed; waiting for consensus (or emergency governance) admission |
| `Active` | Validator can participate in consensus |
| `Unbonding` | Validator has exited or been ejected; stake remains locked and slashable |
| `Withdrawn` | Stake withdrawn after unbonding |
| `Rejected` | Pending application rejected and stake refunded |
| `Expired` | Pending application timed out and stake refunded |

| Parameter | Value | Purpose |
| --- | ---: | --- |
| `APPLICATION_TIMEOUT` | 7 days | Pending applications expire if not approved |
| `UNBONDING_PERIOD` | 14 days | Validators cannot withdraw immediately after exit |
| `RESTAKE_COOLDOWN` | 7 days | Ejected validators wait before re-applying |
| `MAX_SLASH_COUNT` | 3 | Repeated slashing can auto-eject a validator |
| Publisher liability window | 30 days | Publisher stake stays at risk after a publish |

### 11.6 Slashing Model

The staking contract supports severity-based and exact-amount slashing:

| Severity | Slash percentage | Example use |
| --- | ---: | --- |
| Low | 2% | Minor protocol or policy violation |
| Medium | 10% | Serious operational or validation fault |
| Critical | 30% | Malicious approval, equivocation, or high-impact incident |

Authorized slashers are the Registry (for publishers when governance revokes a malicious package), Governance, and governance-authorized slasher contracts. Active validator stake is slashed first, then publisher stake. Each Active-set validator slash increments `slashCount`; at three the validator is auto-ejected into unbonding, and at zero stake it is withdrawn. One Critical slash on a minimum-stake (100 tCREG) validator leaves 70 tCREG — below the admission minimum, which the contract does not recheck — and the validator stays active until the third slash. `slashSeverity` percentages use publisher stake for a non-active account, so an unbonding validator is slashed with the exact-amount `slash` instead; nothing can be slashed after withdrawal.

**Status.** No slash has been triggered on R7. The Phase 1 governance path for equivocation is **[BUILT]** (§9.7): resolved policy (Critical per proven offense), offline proposal tooling, local contract drills and an operator runbook. Detection still never slashes by itself, each live submission needs explicit maintainer approval, and stake on R7 has never been taken.

### 11.7 Validator Rewards (Designed, Not Live)

CREG's incentive design is work-based: no block rewards and no time-based issuance. The designed analysis reward, paid only on Verified finalization through `ValidatorRewards.distributeWorkRewards(..., isMandatory[])`, is:

- a base of 0.00001 tCREG per package, plus 0.000005 for a correct vote and a reputation bonus (base × rep / 500, capped near 20%); incorrect votes take a tiny penalty (floor 0.000001);
- reputation points of 25 (mandatory) or 10 (voluntary), ×1.2 if correct, ×(rep/100);
- a performance score (participation, correctness, mandatory duty, timeliness, quality) as a moving average with ×0.985 decay after five contributions, clamped to 1–1000, snapshotted into the chain record at finalization.

**Status.** The node skips L1 reward dispatch until a durable, authorized finality path exists, and no tCREG has been paid. The formulas above are design parameters. Per-package amounts are deliberately tiny so the fixed cap can last at large package volumes.

### 11.8 Fees

| Item | Value | Notes |
| --- | ---: | --- |
| Package publish fee | None | No protocol fee on R7 |
| `zkValidationFee` | 0 | Legacy storage value; the ZK qualification entry point reverts |
| Batch operations | No protocol fee | `BatchOperations.sol`; max 50 items per call |
| Appeal bond | 0.1 ETH | Refunded on success |
| Panelist vote bond | 0.01 ETH | Correct voters split losers' bonds |
| Insurance base premium | 1% of coverage | `insurance` flag disabled |
| Pinning minimum stake | 1,000 tCREG | `PinningRewards.MIN_STAKE` |
| Pinning reward rate | 0.01 tCREG per GB per day | Governance-adjustable; no funded pool |

Any production treasury policy must define approval processes, reporting, spend limits, multisig or DAO controls, and conflict-of-interest handling.

### 11.9 Pinning And Availability Incentives (Designed, Not Live)

`PinningRewards.sol` defines a separate availability market: pinners stake at least 1,000 tCREG, register pins, report access, and are verified by oracles; failures slash about 1% of stake into the pool. Rewards are `(size_bytes × days × rate / 1e9) × popularity multiplier × reliability`. The R7 pinning reward pool is empty and no payable pinning program has been announced. Availability on R7 relies on operator pinning (§13).

### 11.10 Testnet Faucet

The R7 faucet distributes tCREG for testing from a reconciled ledger **[LIVE]**:

| Policy | Value |
| --- | --- |
| Claim size | 100 tCREG |
| Cooldown | 24 hours |
| Lifetime cap per address | 100 tCREG |
| Recipient balance ceiling | A claim is refused if it would leave the recipient above 1,000 tCREG |
| Daily program cap | 50,000 tCREG |
| Hot-wallet float | At most 100,000 tCREG |
| Sepolia ETH drip | None |

Statistics count only confirmed receipts and canonical logs; claims stop whenever the ledger cannot be reconciled with Sepolia.

### 11.11 Tokenomics Risks And Mainnet Requirements

Current tokenomics are alpha parameters. Before mainnet, CREG needs:

- External audit of token, staking, registry, governance and slashing contracts.
- A formal issuance and reserve-release policy, including custody of the unminted 22,000,000.
- Real allocation, custody, vesting and lockup disclosure for every bucket.
- Validator reward modeling under realistic validator counts and package volume, and a durable dispatch path.
- Penalty governance, evidence standards and appeal rules wired to the equivocation evidence.
- Legal and compliance review for token distribution, public communications and jurisdiction-specific obligations.
- A public risk register that distinguishes utility, governance, staking and speculative market risks.

No section of this whitepaper should be read as a promise of profit, yield, listing, liquidity or token price behavior.

## 12. Governance

On R7, on-chain authority is the deployed `Governance.sol`, a 2-of-3 multisig that owns the token and controls contract parameters. It has no execution delay (§10). Governance responsibilities include:

- Contract parameter updates and minting.
- Emergency pause and unpause, with co-signing.
- Relay allowlists where enforcement is enabled.
- The emergency validator admission path.
- Security incident response, audit scope and release gating.

ADR-012 separates emergency powers from ordinary governance. In the source, `Governance.sol` queues an approved proposal for at least 48 hours, accepts its cancellation by as many signers as approve one, and lets it expire 14 days after the delay. Emergency pause, unpause and package revocation do not wait **[BUILT]**. The delay gives notice; it does not stop two compromised signers of three. Adopting it requires a coordinated contract migration. `GovernanceV2` is a separate token-voting design and is not active.

### 12.1 Open Decisions

These decisions shape what CREG can promise. None has been made; this whitepaper records them without committing to an outcome:

| Decision | Where it is recorded |
| --- | --- |
| Which liveness heartbeat, if any, to adopt | ADR-021 |
| Contract-enforced (Phase 2) equivocation penalties and reporter rewards — Phase 1 governance penalties are decided and built (§9.7) | ADR-016 §9 |
| When to activate hybrid post-quantum signatures, and the replacement VRF | ADR-017 §9 |
| Custody and release of the 22,000,000 unminted tCREG | Tokenomics implementation plan |
| Faucet program ceiling, reward and pinning budgets | Tokenomics implementation plan |
| Redeploying the fixed contracts and moving to timelocked governance | Contract migration plan |
| Production policy and activation for npm/PyPI namespace authority | CR-07 activation manifest |

Progressive decentralization should reduce maintainer concentration by expanding independent validators, formalizing public governance procedures, and publishing audit and remediation artifacts.

## 13. Availability And Data Retention

CREG separates verdict integrity from content availability. The chain can prove that a package record was accepted, but developers still need the package bytes.

IPFS provides content addressing, not permanence. Package bytes remain available only while pinned or replicated. The public alpha therefore relies on:

- Operator pinning of accepted package CIDs.
- Scheduled CID availability checks.
- Availability fields in the API and explorer.
- Publisher pinning guidance.
- A pinning-reward design that is not yet funded (§11.9).

Validators also retain namespace-authority evidence under local byte and entry quotas with minimum retention and pressure-based collection that fails closed. Shared-filesystem coordination, capacity alerting, backup and restore, disaster recovery and legal retention remain deployment responsibilities. A node image upgrade that adds RocksDB column families is one-way, so upgrades require a verified snapshot (ADR-020).

A verified package can still become unavailable if nobody stores it.

## 14. Privacy And Shielded Publish

CREG includes experimental shielded-publish and threshold-encryption code. In the R7 chain spec, `threshold_encryption` and `cross_chain` are disabled. `private_registries` is enabled as a flag, but without threshold encryption it is not a privacy feature, and shielded publish is not a production privacy claim.

The intended model is that publishers submit encrypted packages for validator-only review, validators decrypt through threshold-controlled shares (hybrid-signed after activation), and public records reveal the verdict and required commitments, not private content. This needs further implementation, audit, key-management design and operational review.

## 15. ZK Research Surface

The repository retains Groth16 proof infrastructure for research and migration analysis **[RETIRED]** from the live path:

| Circuit / proof area | Intended role |
| --- | --- |
| Package validation attestations | Experimental circuit; not an active package-qualification path |
| Double-sign evidence | Experimental proof design; the live equivocation evidence (§9.7) does not use it |
| Legacy batch proofing | Retired settlement experiment; not a state-transition validity proof |

The Registry qualification and legacy checkpoint entry points revert, every shipped chain spec sets `zk_validation: false`, and no ZK verifier is deployed on R7. ZK is not a trust root. Any future use requires a protocol decision, circuit and contract audit, trusted-setup and verification-key review, reproducible proving tests, and precise public-input semantics.

## 16. Security Model

### 16.1 Threats In Scope

| Threat | Mitigation |
| --- | --- |
| Unstaked publisher submits a package | On-chain publisher stake check |
| Unauthenticated submission or revocation over P2P | Publisher authentication on every ingress path |
| Package bytes differ from reviewed bytes | Content hash and CID binding |
| Fake validator vote | Active validator set plus strict signature verification |
| Degraded scanner participates in quorum | Consensus-grade vote filter |
| Decompression bombs or scanner-blinding input | Bounded `creg-unpack`; non-UTF-8 handling |
| Evasive or conditional malware | Kernel-level sandbox, differential analysis, replayable trigger witnesses |
| Prompt injection against AI review | CaMeL-style control/data split; AI output stays advisory; witnesses are deterministic |
| Compromised parser or package reaching signing keys | Four-zone isolation with authenticated, least-privilege IPC **[BUILT]** |
| Validator double-signing after a crash | Durable, identity-bound signing journal |
| Validator equivocation | Verifiable evidence; governance penalties **[BUILT]**, unexercised on R7 |
| Forged validator-set change or long-range history | Certified transitions, transition fence, checkpoint-anchored history |
| Rollback of a revoked or quarantined package | Client anti-rollback journal |
| Lying or failing L1 RPC provider | Quorum reads across providers; project-run Sepolia nodes |
| Public API and RPC abuse | Rate limits, operator ACLs, JSON-RPC method allowlist, body caps |
| Chain-spec substitution | Signed chain spec with a pinned public key; dual-signed after activation |
| Future quantum forgery of signatures | Hybrid Ed25519 + ML-DSA-44 **[BUILT]** |
| First-submitter namespace takeover | CR-07 upstream-verified authority certificates **[BUILT]** |
| IPFS content loss | Pinning and availability checks |

### 16.2 Threats Not Fully Solved

| Threat | Current status |
| --- | --- |
| Single operator and concentrated hosting | All validators are run by one party on few hosts; one host can halt finality. R7 is not independent BFT |
| Validator cartel above the quorum threshold | Reduced by staking, transparency and diversity; not eliminated, and not yet economically deterred |
| Equivocation without penalty | Detected and provable; governance slashing path built but unexercised on R7 |
| Novel malware missed by scanners | Reduced by defense in depth; not eliminated. Detection quality on real-world packages is not yet measured |
| L1 contract bugs | No external audit; known fixes are not deployed on R7; the governance execution delay is built but not deployed |
| Post-quantum transition | Hybrid signatures are built but not activated; ML-DSA libraries are young and not externally reviewed |
| Validator key exposure in one process | The four-zone runtime is not deployed on R7 |
| Silent outage while idle | No heartbeat; idle and stalled look alike (ADR-021) |
| Long-range sync attacks | Certified history and checkpoint tooling exist; no real checkpoint has been published, and no live multi-operator long-range or reorg rehearsal has run |
| Untested failure modes | No chaos, partition, soak, load or durable-COMMIT crash drill yet |
| Upstream namespace verifier gaps | npm does not expose an official trusted-publishing signal; production policy and review are outstanding |
| IPFS unavailability | Needs redundant pinning and funded incentives |
| Legal and regulatory uncertainty | Requires jurisdiction-specific review before any token or mainnet program |

## 17. Standards And Research Alignment

CREG draws from blockchain, distributed systems, cryptography and software supply-chain security research.

| Source area | How CREG applies it |
| --- | --- |
| Bitcoin-style append-only ledgers | Hash-linked records and public verification of history |
| Ethereum-style smart contracts | Stake, governance, registry and appeal contracts |
| PBFT and Tendermint-family consensus | Quorum finality among known validators, certified view changes |
| NIST FIPS 204 (ML-DSA) and RFC 8032 (Ed25519) | Hybrid post-quantum signatures |
| NIST SSDF | Secure development, vulnerability handling and release discipline |
| SLSA | Provenance and reproducibility for artifacts and releases |
| The Update Framework | Threshold trust, metadata, and rollback/freeze awareness |
| Certificate Transparency-style logs | Transparency log with witness co-signing |
| CaMeL (prompt-injection defense by design) | Control/data separation for the AI investigator |
| IPFS | Content addressing with explicit pinning requirements |
| OSV and OpenSSF ecosystem work | Vulnerability intelligence and security-score signals |
| Groth16 and Circom | Retained succinct-proof experiments |
| MiCA-style disclosure awareness | Clear risk disclosure for crypto-asset communication where applicable |

CREG does not claim conformance certification to these frameworks. They are design references and evaluation lenses.

## 18. Technology Stack And Attribution

This section names the first-order technologies, protocols, standards, libraries, frameworks, and infrastructure platforms intentionally used in CREG development and operation. It is included for attribution, reader clarity, and anti-plagiarism hygiene. Product names, project names, trademarks, and standards remain the property of their respective owners. Mentioning a technology does not imply endorsement by that project or vendor.

For exact dependency versions and transitive packages, consult the project manifests and lockfiles. This section is not a substitute for a formal open-source license audit before a commercial or mainnet release.

### 18.1 Core Language, Runtime, And Rust Application Stack

| Technology | Where CREG uses it | Attribution |
| --- | --- | --- |
| [Rust](https://www.rust-lang.org/) | Node, CLI, consensus, validator zones, resolver, indexer, relayer, faucet, L1 signer | Systems programming language |
| [Cargo](https://doc.rust-lang.org/cargo/) | Rust workspace build, package management, tests | Rust package manager and build tool |
| [Tokio](https://tokio.rs/) | Async runtime for node, API, networking, background workers | Asynchronous Rust runtime |
| [axum](https://docs.rs/axum/latest/axum/) | Node, gateway, indexer, faucet and relayer HTTP APIs, SSE/WebSocket | HTTP routing and request handling |
| [Tower](https://docs.rs/tower/latest/tower/) and [tower-http](https://docs.rs/tower-http/latest/tower_http/) | Middleware, CORS, service composition | Rust service/middleware ecosystem |
| [tonic](https://docs.rs/tonic/latest/tonic/) | Node gRPC paths | Rust gRPC implementation |
| [Protocol Buffers / prost](https://docs.rs/prost/latest/prost/) | Node protobuf messages | Rust protobuf implementation |
| [Serde](https://serde.rs/) and `serde_json` | JSON serialization for chain specs, APIs, reports, configs | Rust serialization framework |
| [sqlx](https://docs.rs/sqlx/latest/sqlx/) | PostgreSQL access for operational services only | Async SQL toolkit |
| [clap](https://clap.rs/) | `creg` CLI argument parsing | Rust CLI argument parser |
| [tracing](https://docs.rs/tracing/latest/tracing/) and `tracing-subscriber` | Structured logs and diagnostics | Rust instrumentation ecosystem |
| [reqwest](https://docs.rs/reqwest/latest/reqwest/) | HTTP clients for IPFS, APIs, and integrations | Rust HTTP client |
| `anyhow` and `thiserror` | Error handling across Rust crates | Rust error handling crates |
| `chrono`, `uuid`, `hex`, `sha2`, `rand`, `hmac`, `hkdf` | Time, IDs, encoding, hashing, randomness, zone-IPC authentication | Rust ecosystem crates |

### 18.2 Networking, Storage, And Content Addressing

| Technology | Where CREG uses it | Attribution |
| --- | --- | --- |
| [libp2p](https://libp2p.io/) | Peer discovery, Gossipsub votes, blocks, submissions, transitions | Modular peer-to-peer networking stack |
| [IPFS](https://ipfs.tech/) / [Kubo](https://docs.ipfs.tech/install/command-line/) | Package artifact storage and retrieval by CID | Content-addressed storage protocol and node implementation |
| [RocksDB](https://rocksdb.org/) | Consensus chain store and indexes | Embedded persistent key-value store |
| [PostgreSQL](https://www.postgresql.org/docs/) | Faucet, relayer, L1 nonce ledger and indexer read model | Relational database |
| [SQLite](https://www.sqlite.org/docs.html) / [better-sqlite3](https://github.com/WiseLibs/better-sqlite3) | Hub API local database path | Embedded SQL database and Node.js binding |
| [OpenAPI](https://www.openapis.org/) | API description and type generation | API specification format |
| [JSON Schema](https://json-schema.org/) | Evidence bundle and scanner profile schemas | JSON validation standard |

### 18.3 Blockchain, EVM, Contracts, And Wallet Tooling

| Technology | Where CREG uses it | Attribution |
| --- | --- | --- |
| [Ethereum](https://ethereum.org/developers/docs/) | Staking, registry, governance, token | Public blockchain platform |
| [Ethereum Sepolia](https://ethereum.org/developers/docs/networks/#sepolia) | Public alpha L1 test network | Ethereum test network |
| [Geth](https://geth.ethereum.org/), [Nethermind](https://www.nethermind.io/), [Lighthouse](https://lighthouse.sigmaprime.io/), [Teku](https://consensys.io/teku) | Project-run Sepolia execution and consensus clients | Ethereum client implementations |
| [Solidity](https://docs.soliditylang.org/) | Smart contracts | EVM smart contract language |
| [Foundry](https://www.getfoundry.sh/) | Contract testing, deployment scripts, gas reports | Ethereum development framework |
| [Alloy](https://docs.rs/alloy/latest/alloy/) | Rust EVM RPC, contract bindings, event sync | Rust Ethereum library suite |
| [viem](https://viem.sh/) | TypeScript Ethereum client in web surfaces | TypeScript Ethereum interface |
| [SIWE](https://login.xyz/) | Hub API sign-in-with-Ethereum path | Sign-In with Ethereum standard |
| [WalletConnect](https://www.walletconnect.network/) | Wallet provider support in explorer surfaces | Wallet connectivity protocol |
| [EIP-712](https://eips.ethereum.org/EIPS/eip-712) | Typed admission attestations, verdicts and permits | Typed structured data signing standard |
| [EIP-6963](https://eips.ethereum.org/EIPS/eip-6963) | Multi-wallet discovery in validator onboarding | Multi-injected provider discovery |
| secp256k1 / ECDSA | Ethereum EOAs, contract signatures, staking wallets | Ethereum signing primitive |

### 18.4 Consensus And Cryptography

| Technology / Standard | Where CREG uses it | Attribution |
| --- | --- | --- |
| [PBFT](https://pmg.csail.mit.edu/papers/osdi99.pdf) | Validator block finality and package quorum reasoning | Practical Byzantine Fault Tolerance research |
| [Tendermint-family BFT concepts](https://docs.tendermint.com/master/spec/consensus/consensus.html) | Reference model for quorum and finality language | BFT consensus documentation |
| [Ed25519](https://ed25519.cr.yp.to/) / [ed25519-dalek](https://docs.rs/ed25519-dalek/latest/ed25519_dalek/) | Package, vote, PBFT and transition signatures | Edwards-curve signatures and Rust implementation |
| [ML-DSA (FIPS 204)](https://csrc.nist.gov/pubs/fips/204/final) / [RustCrypto `ml-dsa`](https://docs.rs/ml-dsa/latest/ml_dsa/) | Post-quantum half of hybrid signatures | NIST module-lattice signature standard and Rust implementation |
| [SHA-2](https://csrc.nist.gov/projects/hash-functions) | Content and evidence hashing | NIST hash function family |
| [Groth16](https://eprint.iacr.org/2016/260) | Retained experimental circuits | zk-SNARK proving system |
| [BN254](https://eips.ethereum.org/EIPS/eip-196) | Pairing curve for retained Groth16 verifier paths | EVM precompile-supported pairing curve |
| [arkworks](https://arkworks.rs/) | Rust Groth16, BN254, R1CS libraries | Rust zkSNARK ecosystem |
| [Circom](https://docs.circom.io/), [circomlib](https://github.com/iden3/circomlib), [snarkjs](https://github.com/iden3/snarkjs) | Retained circuit sources and tooling | ZK circuit language, library and tooling |
| [Poseidon hash](https://eprint.iacr.org/2019/458) | ZK-friendly circuit hashing | Hash function research |
| [OpenPGP](https://www.openpgp.org/) | Optional package signature checks | OpenPGP ecosystem |

### 18.5 Validation, Sandbox, And Security Analysis Tooling

| Technology | Where CREG uses it | Attribution |
| --- | --- | --- |
| [YARA-X](https://virustotal.github.io/yara-x/) | Malware and supply-chain pattern scanning | VirusTotal rule-matching engine |
| [OSV](https://google.github.io/osv.dev/) | Vulnerability advisories and pinned snapshots | Open-source vulnerability database |
| [Firecracker](https://firecracker-microvm.github.io/) | Tier 1 microVM sandbox | Lightweight virtualization |
| [eBPF](https://ebpf.io/) | In-guest kernel tracing for Tier 1 | Linux kernel instrumentation |
| [nsjail](https://github.com/google/nsjail) and seccomp-BPF | Tier 2 hardened Linux sandbox (live on R7) | Process isolation and syscall filtering |
| [Wasmtime](https://wasmtime.dev/) / [WASI](https://wasi.dev/) | Tier 3 sandbox with capability-gated WASI | WebAssembly runtime and system interface |
| [gVisor](https://gvisor.dev/) | Legacy sandbox profile option | Application kernel sandbox |
| [Docker](https://docs.docker.com/) | Validator, node, explorer and testnet packaging | Container tooling |
| [ONNX](https://onnx.ai/), [ONNX Runtime](https://onnxruntime.ai/), [tract](https://github.com/sonos/tract), [Tokenizers](https://github.com/huggingface/tokenizers) | Optional feature-based ML scoring | ML model format, runtimes and tokenization |
| [Anthropic](https://docs.anthropic.com/), [Google Gemini](https://ai.google.dev/), [OpenAI](https://platform.openai.com/docs/), [OpenRouter](https://openrouter.ai/docs) | Optional API model providers for advisory AI investigation | LLM provider ecosystems |
| [Ollama](https://ollama.com/), [vLLM](https://docs.vllm.ai/), [llama.cpp](https://github.com/ggml-org/llama.cpp), [LM Studio](https://lmstudio.ai/) | Optional local model runtimes for advisory AI investigation | Local LLM runtimes |

### 18.6 Infrastructure, Deployment, Supply Chain, And Observability

| Technology | Where CREG uses it | Attribution |
| --- | --- | --- |
| [Docker Compose](https://docs.docker.com/compose/) | Local, testnet, validator, observability and public-alpha stacks | Multi-container orchestration |
| [Kubernetes](https://kubernetes.io/docs/home/) | Manifests for validator, ingress, monitoring, backup and partition tests | Container orchestration platform |
| [nginx](https://nginx.org/en/docs/) and njs | Explorer and hub serving, JSON-RPC allowlist | Web server and scripting module |
| [Caddy](https://caddyserver.com/docs/) | Public HTTPS edge | Web server with automatic HTTPS |
| [Google Cloud](https://cloud.google.com/docs) / [Cloud Run](https://cloud.google.com/run/docs) | VM hosting for observers and validators, hub API deployment | Cloud infrastructure |
| [Cloudflare](https://developers.cloudflare.com/) | DNS/TLS/public edge integration in runbooks | Internet edge and DNS platform |
| [Firebase](https://firebase.google.com/docs) / [Firestore](https://firebase.google.com/docs/firestore) | Waitlist and Arena backends | App backend and NoSQL database |
| [reCAPTCHA Enterprise](https://cloud.google.com/recaptcha-enterprise/docs) | Waitlist anti-abuse assessments | Abuse-prevention service |
| [Sigstore cosign](https://docs.sigstore.dev/) | Signed release checksums | Software signing |
| [cargo-deny](https://embarkstudios.github.io/cargo-deny/) and [Dependabot](https://docs.github.com/en/code-security/dependabot) | Dependency advisory, licence and source gates; update automation | Supply-chain tooling |
| [Prometheus](https://prometheus.io/docs/introduction/overview/) and [Alertmanager](https://prometheus.io/docs/alerting/latest/alertmanager/) | Metrics, alert rules and routing | Monitoring system |
| [Grafana](https://grafana.com/docs/grafana/latest/), [Loki](https://grafana.com/docs/loki/latest/), [Tempo](https://grafana.com/docs/tempo/latest/) | Dashboards, logs and traces | Observability platform |
| [OpenTelemetry](https://opentelemetry.io/docs/) | Collector configuration and telemetry pipeline | Observability standard |

### 18.7 Web, API, Desktop, And Public Product Surfaces

| Technology | Where CREG uses it | Attribution |
| --- | --- | --- |
| [TypeScript](https://www.typescriptlang.org/docs/) | Hub API, hub web, Validator Console frontend, waitlist functions | Typed JavaScript language |
| [Node.js](https://nodejs.org/en/learn/getting-started/introduction-to-nodejs) | Web builds, functions, scripts, desktop tests | JavaScript runtime |
| [Tauri](https://tauri.app/) v2 | Validator Console desktop app | Desktop application framework |
| [React](https://react.dev/) and [React DOM](https://react.dev/reference/react-dom) | Explorer, hub web, Validator Console, waitlist UI | UI library |
| [React Router](https://reactrouter.com/) | Frontend routing | React routing library |
| [Vite](https://vite.dev/guide/) | Frontend build tooling and dev servers | Web build tool |
| [Tailwind CSS](https://tailwindcss.com/docs/installation/using-vite) | Waitlist styling | CSS utility framework |
| [TanStack Query](https://tanstack.com/query/latest/docs/framework/react/overview) | Hub web data fetching | Async state management for React |
| [Recharts](https://recharts.org/) | Explorer charts | React charting library |
| [Lucide](https://lucide.dev/), [Motion](https://motion.dev/), [lit-html](https://lit.dev/docs/libraries/standalone-templates/) | Waitlist icons, animation and templates | UI libraries |
| [Hono](https://hono.dev/) | Hub API service framework | Web framework |
| [Playwright](https://playwright.dev/) | Explorer end-to-end and security-header tests | Browser automation testing |
| [Lighthouse](https://developer.chrome.com/docs/lighthouse/overview) | Explorer performance and accessibility audits | Web quality auditing tool |
| [Workbox](https://developer.chrome.com/docs/workbox) | Explorer PWA integration | Service worker toolkit |

### 18.8 Attribution Boundaries

CREG is an original protocol implementation that composes open protocols, open-source libraries, public standards, and cloud services. The project is released under the MIT licence and should continue to:

- Keep third-party project names and official links visible in public technical documents.
- Preserve upstream copyright and license files where required.
- Run a license inventory before any mainnet or commercial release.
- Avoid implying that any referenced project, vendor, or standards body endorses CREG.
- Maintain lockfile-based dependency review for exact package/version attribution.

## 19. Public Alpha Status

Observed on 2026-11-30 from the public API, faucet and explorer. See [CREG-COMPLETE-DOCUMENTATION.md](./CREG-COMPLETE-DOCUMENTATION.md) §17 for the maintained status and known limitations.

| Area | Current public-alpha status |
| --- | --- |
| Network | R7, `creg-phase-c-testnet-2026-09-26-r7` on Sepolia; signed chain spec verified |
| Chain | Finalized height 23 (blocks 21–23 produced 26–27 November); finalization lag 0; no new blocks while idle |
| Validators | Seven active in the L1-synced set; certified transitions at heights 22, 23 and 24; all operated by the maintainer, with concentrated hosting |
| Observers | Four non-voting observers; one serves the public API and one runs equivocation detection |
| Packages | 11 records: 8 revoked (September), 3 verified (November); the verified packages are internal test packages |
| Publishers | 4 |
| L1 validator-set sync | Synced (chain-authoritative) |
| Sandbox | Tier 2 `nsjail` with seccomp-BPF and a digest-pinned rootfs; no dev bypass |
| Faucet | Open; ledger reconciled; 7 claims to 7 addresses |
| Explorer, indexer | Explorer up; standalone indexer routed at `/v1/index/*` |
| L1 checkpointing | Disabled (legacy path retired) |
| Release binaries | `v0.4.9-testnet` R7-aware CLI; `v0.4.8-testnet` signed `creg`/`creg-node` archives for Windows, Linux and macOS; `v0.4.10-testnet` Windows Validator Console 0.1.0 installers (not code-signed) |
| Hybrid post-quantum signatures | Built; not activated |
| Four-zone runtime | Built; not deployed |
| Slashing, rewards, fees | Not live |
| Contracts | Staking, Registry, ValidatorRewards and Governance predate current source; the deployed governance has no execution delay |
| External audit | SEC-401 scoped; not started |
| Mainnet | Not launched |

The operating principle is unchanged: invite participation while keeping every public claim bounded by testnet status, known limitations and audit state.

## 20. Roadmap

### Phase A: Public Alpha Hardening

- Spread validators across independent hosts so that no host holds a third or more of the voting power, then recruit independent operators.
- Enforce the project's release gates automatically on every change.
- Publish a signed Validator Console release paired with its CLI.
- Decide the ADR-021 liveness signal and route alerts end to end.
- Start a curated publishing program with invited publishers and real packages, measuring throughput and false positives.
- Keep public status, the README and this whitepaper current.

### Phase B: Public Beta Candidate

- At least three independent validator operators on their own hardware.
- Governance-mediated penalties exercised end to end on a live drill (ADR-016 Phase 1 is built; contract-enforced penalties ride the contract migration below).
- Redeploy the fixed Staking and Registry contracts and adopt timelocked governance; retire unused contracts from the deployment manifest.
- Deploy the four-zone runtime on Linux/KVM validators.
- Activate hybrid post-quantum signatures on a staging chain, then on the public testnet, after external review of the ML-DSA integration.
- Run soak, chaos and partition tests, including the durable-COMMIT crash drill.
- Publish a real, independently verified weak-subjectivity checkpoint and recruit independent witnesses.
- Complete the SEC-401 external audit on a frozen tag.

### Phase C: Mainnet Candidate

- Finalize token economics, custody, vesting and the governance model.
- Publish the audit report summary and a residual risk register.
- Harden key management with KMS, Vault or HSM-backed operations.
- Activate CR-07 namespace authority with reviewed production policy.
- Establish incident response, revocation and communication processes.
- Complete legal and compliance review for any token distribution or public offering.

## 21. Risk Disclosure

CREG is security infrastructure. It should be evaluated with a conservative mindset.

Key risks:

- A package marked verified can still contain malicious behavior missed by validators.
- A validator quorum can collude or make correlated mistakes. On R7 every validator is run by one party, so a verdict reflects that party's operation, not independent consensus.
- Concentrated validator hosting means a single host failure can halt finality, and a single host compromise could affect consensus.
- Stake has never been slashed: the governance slashing path is built but unexercised on R7, and no rewards are paid.
- Public alpha infrastructure can degrade, restart, or expose inconsistent pending state.
- IPFS content must be pinned to remain retrievable.
- The L1 contracts are not externally audited, known fixes are not deployed on R7, and the deployed governance contract has no execution delay.
- Hybrid post-quantum signatures are not active; until they are, every signature is classical Ed25519.
- Authoritative npm/PyPI ownership is not production-ready, and the official npm authentication-mode signal is unavailable.
- Weak-subjectivity tooling does not replace a real, independently verified checkpoint and a live multi-operator rehearsal.
- Token parameters and allocations are testnet implementation details, not finalized mainnet economics.
- Regulatory requirements may apply to any future token sale, public distribution or mainnet launch.

Users should not treat alpha verification as proof that a package is safe. Validators, auditors and developers should treat the current network as a live testbed for improving the protocol.

## 22. Conclusion

Chain Registry reframes package trust as a consensus and evidence problem. Instead of asking developers to trust only a publisher account or a centralized registry, CREG asks a network of staked validators to review exact package bytes in isolation, sign reproducible evidence, finalize the result, and expose a record that clients verify for themselves.

Since 0.4.0 the protocol has gained a hybrid post-quantum signature path, a four-zone validator runtime with kernel sandboxing and contained AI review, proof-carrying clients, equivocation evidence, and automatic validator admission that has already grown the live set from four to seven. The engineering is ahead of the operation: R7 is still a single-operator network without economic penalties. The next steps are therefore not new features but independence and assurance: independent operators, enforced gates, penalties, activation of what is built, and an external audit, with continued discipline around honest public claims.

## Appendix A: Current Public Alpha Parameters

| Parameter | Value | Source |
| --- | --- | --- |
| CREG chain id | `creg-phase-c-testnet-2026-09-26-r7` | Signed spec |
| Genesis hash | `0f2a3b109318f0979807f3d921f72775b2a37ce4eb28415a62d9f53b3766eed4` | Public API |
| Spec signing algorithm | Ed25519 (hybrid dual signature after activation) | Signed spec |
| L1 network | Ethereum Sepolia, chain id `11155111`, 6 finality blocks | Signed spec |
| Consensus encoding | `creg-sorted-json-v1` | Signed spec |
| Block time target | 5 seconds | Signed spec |
| Vote timeout | 10,000 ms in the spec; the node floors it at 120 s | Spec, node config |
| PBFT phase timeout / max view changes | 30 s / 3 | `pbft.rs` |
| Live proposal clock window | 60 s | PBFT validation |
| Max reorg depth | 64 blocks | `sync.rs` |
| Forced-inclusion delay | 5 blocks | `forced_inclusion.rs` |
| Max validators | 50 | Signed spec |
| Block quorum / package quorum | `floor(2n/3)+1` / `floor(2M/3)+1` | `pbft.rs`, `vote_accumulator.rs` |
| L1 quorum percentage | 67% (bounds 51–100) | Signed spec, `Registry.sol` |
| Mandatory committee | `M = n` up to 50, capped at 100; 4 slots per EVM address | Committee selection |
| Risk thresholds | Block 85 · review 55 · LLM 40 | `risk.rs` |
| Class C quarantine | 72 hours, then revoked | `vote_v4.rs` **[BUILT]** |
| Trigger witness replays | At most 2 per package | `vote_v4.rs` **[BUILT]** |
| Client download cap | 64 MiB (`CREG_MAX_DOWNLOAD_BYTES`) | Resolver |
| Hybrid signature activation height | Not scheduled | Signed spec |
| Token max supply / minted | 42,000,000 / 20,000,000 | `CregToken.sol` |
| Publisher / validator / light validator stake | 1 / 100 / 50 tCREG | `Staking.sol`, spec |
| Application timeout / unbonding / restake cooldown | 7 / 14 / 7 days | `Staking.sol` |
| Publisher liability window | 30 days | `Staking.sol` |
| Slash tiers | 2% / 10% / 30%; eject at 3 | Spec, `Staking.sol` |
| Faucet | 100 tCREG per claim, 24 h cooldown, 100 tCREG lifetime cap | Faucet |
| Analysis reward base (designed, not paid) | 0.00001 tCREG + 0.000005 correct-vote bonus | `ValidatorRewards.sol` |
| Points / performance decay (designed) | 25 / 10 ×1.2 correct ×(rep/100); ×0.985 after 5 | Node |
| Pinning rate / stake (designed) | 0.01 tCREG per GB per day / 1,000 tCREG | `PinningRewards.sol` |
| Feature flags | `zk_validation` false · `ml_validation` true · `wasm_sandbox` true · `private_registries` true · `cross_chain` false · `insurance` false · `threshold_encryption` false | Signed spec |

## Appendix B: Glossary

| Term | Meaning |
| --- | --- |
| CREG | Chain Registry protocol and token symbol |
| R7 | The current public testnet, `creg-phase-c-testnet-2026-09-26-r7` |
| Canonical id | Stable package id such as `npm:name@1.0.0` |
| CID | IPFS content identifier |
| Consensus-grade vote | Vote with a valid validator identity, signature, scanner profile and evidence digest |
| Mechanical consensus | Deterministic validator agreement over membership or package status, verified by node logic or contracts |
| Evidence digest | Hash commitment to deterministic findings used by validators |
| Certified transition | A validator-set change signed by a quorum of the preceding set |
| Equivocation | A validator signing two conflicting messages for the same slot |
| Hybrid signature | An Ed25519 and an ML-DSA-44 signature over the same message; both must verify |
| ML-DSA-44 | NIST post-quantum signature scheme (FIPS 204, security category 2) |
| Activation height | The block height at which a signed consensus change takes effect |
| Four-zone validator | The ADR-018 split into gateway, consensus, sandbox and agent-runner processes |
| Trigger witness | A deterministic, replayable reproduction of a dangerous package behavior |
| Quarantine | A time-limited hard block on a package pending further evidence |
| Weak-subjectivity checkpoint | A known-good signed validator set used as a trust anchor by new nodes |
| Fail closed | On doubt or error, refuse rather than proceed |
| PBFT | Practical Byzantine Fault Tolerance; quorum-based finality |
| Publisher | Account that submits packages and stakes tCREG |
| Validator | Staked operator that analyzes packages and signs votes |
| Observer | Non-voting node that verifies the chain and serves APIs |
| Slash pool | Accumulated slashed tokens that can be distributed to honest validators |
| tCREG | Testnet CREG token on Sepolia, with no monetary value |
| L1 | Ethereum Sepolia in the current alpha |
| ZK | Retained Groth16/Circom proof research, not on the live path |

## Appendix C: Document History

| Version / date | Change |
| --- | --- |
| 0.5.0, 2026-11-30 | Rewritten for R7 and the November architecture: status tags; hybrid post-quantum signatures (ADR-017); four-zone validator, kernel sandbox tiers and AI investigation (ADR-018); read model and proof-carrying clients (ADR-019); storage boundary (ADR-020); automatic admission; equivocation evidence (ADR-016); liveness options (ADR-021); Validator Console. R7 contract table with an on-chain bytecode comparison; token custody and faucet disclosure; open-decisions register; updated status, roadmap, risks, parameters and stack. Earlier correction notices folded into the text. |
| 2026-11-14 (corrections) | Reward dispatch and slashing were marked not live; `creg-testnet-1` addresses retired in favour of R7; the network was disclosed as single-operator. |
| 2026-09-30 | Network changed to R7; R29 faucet with a reconciled ledger and bounded claims. |
| 2026-09-25 (deployment note) | Acceptance target set to four validators on independent hosts plus four observers. |
| 2026-09-21 | Governance, contract table, fee table and verification snapshot corrected on `creg-testnet-1`. |
| 2026-09-20 | Status re-verified; document links repaired. |
| 0.4.0, 2026-09-19 | External validator onboarding on Sepolia with dual EVM + Ed25519 identity proofs. |

## References

### Project References

- [CREG-COMPLETE-DOCUMENTATION.md](./CREG-COMPLETE-DOCUMENTATION.md): consolidated, status-tagged system description
- [CREG_SYSTEM_WORKFLOW.md](./CREG_SYSTEM_WORKFLOW.md): implementation workflow and improvement log
- [Architecture Decision Records](./adr/): ADR-001 to ADR-021 and ADR-KMS
- Public Testnet Quickstart Guide
- Signed R7 chain spec: `chain-registry/testnet/phase-c/r7/chain-spec.json`
- Ethereum smart contract directory: `chain-registry/contracts/`

### External Research And Standards

- Satoshi Nakamoto, "Bitcoin: A Peer-to-Peer Electronic Cash System": https://bitcoin.org/bitcoin.pdf
- Gavin Wood, "Ethereum: A Secure Decentralised Generalised Transaction Ledger": https://ethereum.github.io/yellowpaper/paper.pdf
- Miguel Castro and Barbara Liskov, "Practical Byzantine Fault Tolerance": https://pmg.csail.mit.edu/papers/osdi99.pdf
- Tendermint consensus documentation: https://docs.tendermint.com/master/spec/consensus/consensus.html
- NIST FIPS 204, Module-Lattice-Based Digital Signature Standard: https://csrc.nist.gov/pubs/fips/204/final
- RFC 8032, Edwards-Curve Digital Signature Algorithm (EdDSA): https://www.rfc-editor.org/rfc/rfc8032
- RFC 9381, Verifiable Random Functions (VRFs): https://www.rfc-editor.org/rfc/rfc9381
- Debenedetti et al., "Defeating Prompt Injections by Design" (CaMeL): https://arxiv.org/abs/2503.18813
- NIST SP 800-218, Secure Software Development Framework: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218.pdf
- SLSA specification v1.2: https://slsa.dev/spec/v1.2/
- The Update Framework specification: https://theupdateframework.github.io/specification/latest/
- IPFS pinning documentation: https://docs.ipfs.tech/how-to/pin-files/
- OSV vulnerability database documentation: https://google.github.io/osv.dev/
- Groth16 paper: https://eprint.iacr.org/2016/260
- Circom documentation: https://docs.circom.io/
- Regulation (EU) 2023/1114 on markets in crypto-assets: https://data.europa.eu/eli/reg/2023/1114/oj
