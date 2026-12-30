# Chain Registry — Deep Dive Technical Analysis

> Version: 0.1.0 (chain-spec alpha / creg-testnet-1) | Analysis Date: 2026-06-06

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [System Architecture](#2-system-architecture)
   - 2.1 [Overall Architecture](#21-overall-architecture)
   - 2.2 [Publish-to-Finalization Data Flow](#22-publish-to-finalization-data-flow)
3. [Subsystem Deep Dives](#3-subsystem-deep-dives)
   - 3.1 [Validator Pipeline](#31-validator-pipeline)
   - 3.2 [Consensus & Blockchain](#32-consensus--blockchain)
   - 3.3 [Smart Contract System](#33-smart-contract-system)
   - 3.4 [CLI System](#34-cli-system)
   - 3.5 [Explorer System](#35-explorer-system)
   - 3.6 [Supporting Infrastructure](#36-supporting-infrastructure)
4. [Issue Registry](#4-issue-registry)
5. [Improvement Roadmap](#5-improvement-roadmap)
6. [Strengths & Positive Observations](#6-strengths--positive-observations)
7. [Glossary](#7-glossary)

---

## 1. Executive Summary

Chain Registry is a **decentralized software supply-chain registry** implemented as a Rust workspace (`chain-registry/`) with an Ethereum L1 settlement layer. Publishers submit content-addressed packages (IPFS CIDs, SHA-256 hashes) to validator nodes; each package enters a **pending pool**, passes a multi-stage **validator pipeline** (static analysis, behavioral sandbox, differential analysis, optional LLM review, PGP, reputation), and is voted on by economically staked validators using **Ed25519 domain-separated signatures**. Approved packages are finalized into a **PBFT-backed append-only chain** stored in **RocksDB**, gossiped over **libp2p Gossipsub**, and periodically batched to L1 via a **Groth16 rollup bridge** that submits state transitions through **Governance.sol**. The canonical L1 package ledger lives in **Registry.sol** on Sepolia testnet (chain id 11155111), with companion contracts for staking, reputation, ZK verification, and governance.

The codebase is architecturally ambitious: seventeen Rust crates cover consensus, ZK proofs (arkworks Groth16), ML/YARA scanning, WASM sandboxing, threshold encryption (feature-flagged off on testnet), cross-chain scaffolding, faucet, relayer, indexer, and secrets management. **June 2026 remediation (Iterations 5–6)** mitigated gossip/PBFT fallbacks (ISSUE-002/006/007), fixed BatchOperations publisher identity (ISSUE-003), and hardened finalize relay controls (ISSUE-008). Residual alpha risks: ZK circuit regen/trusted setup (ISSUE-001), bridge resilience, and CrossChain adapter ACL (ISSUE-010).

**Operational posture today:** The primary `docker-compose.yml` targets **Sepolia** with IPFS, signed chain-spec server, node, PostgreSQL, indexer, faucet, relayer, and web explorer (port 3007). Local three-validator clusters and Kubernetes manifests exist for broader testing. Feature flags in `chain-spec.sepolia.json` enable ZK, ML, and WASM validation while **cross-chain, insurance, and threshold encryption remain disabled**.

This analysis was produced by reading the workspace manifest, Docker topology, node entrypoint, common block/package types, Registry.sol, seventeen subsystem source files, production Solidity contracts, and automated grep sweeps for panics, TODOs, and hardcoded localhost defaults. Every issue entry cites a verified file path and line number from the current tree dated 2026-06-06.

**Risk summary:** Five critical/high findings center on ZK soundness gaps, gossip signature fallbacks, bridge startup panics, and broken batch/on-chain publisher identity. Medium findings include simplified P2P PBFT validation, incomplete VRF on-chain selection, and permissionless `finalizePackage`. The system’s core value proposition—consensus-gated installs—is real and partially implemented end-to-end, but operators should treat testnet deployments as **alpha** until ZK binding, validator-set sync, and contract edge cases are closed.

---

## 2. System Architecture

### 2.1 Overall Architecture

```mermaid
graph TD
    Publisher[Publisher] --> CLI[creg CLI]
    CLI --> IPFS[(IPFS Kubo)]
    CLI -->|HTTP/gRPC| NodeAPI[Node API :8080]
    NodeAPI --> PendingPool[Pending Pool]
    PendingPool --> ValidatorPipeline[Validator Pipeline]
    ValidatorPipeline --> Static[Static Analysis]
    ValidatorPipeline --> Sandbox[Behavioral Sandbox]
    ValidatorPipeline --> ML[ML / YARA Deep Scan]
    ValidatorPipeline --> LLM[LLM Review optional]
    ValidatorPipeline --> PGP[PGP Verify]
    ValidatorPipeline --> Reputation[Reputation API]
    ValidatorPipeline --> VoteAcc[Vote Accumulator]
    VoteAcc --> PBFT[PBFT Consensus Engine]
    PBFT --> BlockProducer[Block Producer]
    BlockProducer --> ChainStore[(RocksDB Chain Store)]
    BlockProducer --> P2P[P2P Gossipsub]
    ChainStore --> Indexer[PostgreSQL Indexer]
    ChainStore --> Bridge[Ethereum Bridge]
    Bridge --> L1Registry[Registry.sol Sepolia]
    Bridge --> L1Gov[Governance.sol]
    L1Registry --> L1Staking[Staking.sol]
    NodeAPI --> WebExplorer[Web Explorer :3007]
    NodeAPI --> TUIExplorer[TUI Explorer creg console]
    Faucet[Sepolia Faucet] --> L1Token[CregToken.sol]
    Relayer[Relayer Paymaster] --> L1Staking
    SpecServer[Signed Chain Spec nginx] --> NodeAPI
```

The node (`crates/node`) is a single async Tokio binary that wires HTTP (axum), gRPC (tonic), libp2p, RocksDB, optional ZK/ML/WASM subsystems, and background tasks (validator pipeline, block producer, bridge, sync, validator-set sync). Docker Compose binds host port **8090→8080** for the API and **3007** for the standalone React explorer proxied through nginx.

### 2.2 Publish-to-Finalization Data Flow

```mermaid
sequenceDiagram
    participant Publisher
    participant CLI as creg CLI
    participant IPFS
    participant NodeAPI as Node REST/gRPC
    participant Admission as package_admission
    participant Pending as Pending Pool
    participant Pipeline as Validator Pipeline
    participant P2P as P2P Gossip
    participant PBFT as PBFT / Vote Accumulator
    participant BP as Block Producer
    participant Store as Chain Store
    participant Bridge as L1 Bridge
    participant Registry as Registry.sol

    Publisher->>CLI: creg publish tarball + manifest + stake addr
    CLI->>CLI: SHA-256 tarball, Ed25519 sign canonical payload
    CLI->>IPFS: ipfs add (pin)
    CLI->>NodeAPI: Submit PublishRequest (gRPC or POST /v1/publisher/packages)
    NodeAPI->>Admission: verify sig, stake, YARA gate, policy
    Admission->>Pending: enqueue by canonical id
    Pending->>Pipeline: validator tick (if CREG_IS_VALIDATOR)
    Pipeline->>IPFS: cat tarball
    Pipeline->>Pipeline: static → sandbox → diff → LLM → PGP → reputation
    Pipeline->>P2P: gossip VoteGossip (commit phase)
    Pipeline->>PBFT: record_prepare / record_commit votes
    PBFT-->>Pipeline: quorum Verified or Rejected
    alt Approved quorum
        Pipeline->>Store: queue Transaction::Publish
        BP->>PBFT: PRE-PREPARE block with txs
        BP->>P2P: PBFT Prepare/Commit gossip
        PBFT->>Store: insert_block + PBFT signatures
        Bridge->>Store: poll new blocks
        Bridge->>Bridge: Merkle batch + Groth16 proof
        Bridge->>Registry: submitRollupBatch via Governance
    else Rejected
        Pipeline->>Pending: cleanup + optional Revoke tx
    end
    Note over Registry: L1 finalizePackage (ECDSA validator sigs)<br/>parallel path for direct on-chain finalization
```

---

## 3. Subsystem Deep Dives

### 3.1 Validator Pipeline

The validator pipeline (`crates/node/src/validator_pipeline.rs`) is the security-critical path from pending pool to finalized chain records. Non-validator nodes **do not** drain the pool (`CREG_IS_VALIDATOR=false`), preventing observer nodes from consuming work meant for staked validators.

#### 3.1.1 Stage 1 — Static Analysis (extended)

`crates/validator/src/static_analysis.rs` implements tarball extraction, regex/entropy heuristics, configurable pattern files (`CREG_PATTERNS_FILE`), typosquat checks (Levenshtein against `data/typosquat.json`), rule-based ML scoring, and YARA-X deep scan integration via `ml-validator`. OSV dependency lookups are **intentionally disabled** (line 511: `pkg_info = None`) to preserve deterministic consensus across validators—validators must not call non-deterministic external APIs during consensus rounds unless all nodes share identical cached responses.

Pattern matching covers high-risk idioms: `eval`, subprocess spawns, credential exfiltration URLs, obfuscated JavaScript, and ecosystem-specific install hooks. Entropy analysis flags base64 blobs and nested encoding. Typosquat detection refreshes from `CREG_TYPOSQUAT_URL` hourly with merge-only updates to avoid flip-flopping verdicts mid-round. Evidence is grouped into `EvidenceGroup` structures with determinism flags so the risk aggregator can separate reproducible vs advisory findings.

The static stage emits `AnalysisBundleRefs` populated from on-disk bundle manifests (`validator/src/bundle.rs`), enabling downstream votes to cite exact policy versions. When deep scan returns `is_mock: true`, static analysis adds finding **ML001** so operators can distinguish real YARA hits from degraded-mode placeholders.

#### 3.1.2 Stage 2 — Behavioral Sandbox

`crates/validator/src/sandbox.rs` attempts isolation in order: **nsjail → gVisor → Docker → WASM → fail-closed**. Manifest declarations (`PackageManifest`) gate network hosts, filesystem writes, and process spawns (SB001–SB004). `CREG_DEV_SANDBOX=true` injects a High-severity finding (SB012) but still returns metrics—useful for dev, dangerous if misconfigured in production. Engine-specific seccomp profiles ship under `config/sandbox/`. Results are cached keyed by canonical package id for the diff stage.

#### 3.1.3 Stage 3 — ML Deep Scan

`crates/ml-validator/src/deep_scan.rs` runs YARA-X rules, optional OSV (env-gated), and content-hash threat intel. ONNX inference was retired; `mock_result()` and `timeout_result()` return `is_mock: true` with `ThreatClassification::Degraded`, which propagates to static analysis as finding ML001. Validators exclude non–consensus-grade votes when `ml_model_version` starts with `degraded` or bundle refs are incomplete (`common::is_consensus_grade_vote`).

#### 3.1.4 Stage 4 — LLM-Assisted Review

`crates/validator/src/llm.rs` provides advisory-only analysis via Anthropic, OpenAI, OpenRouter, or Ollama with rate limiting and structured JSON output. When disabled, `LlmReview::degraded()` emits LLM-SKIP findings without blocking deterministic stages. LLM output never sole-sources rejection unless combined with deterministic thresholds in `validate_package`.

#### 3.1.5 Validator Pipeline Flowchart

```mermaid
flowchart LR
    Start([Pending package]) --> Fetch[Fetch IPFS tarball]
    Fetch --> Shielded{shielded?}
    Shielded -->|yes| Decrypt[X25519 decrypt key_bundle]
    Shielded -->|no| Validate
    Decrypt --> Validate[validator::validate_package]
    Validate --> S1[Static Analysis]
    S1 --> S2[Sandbox]
    S2 --> S3[Diff vs prior manifest/sandbox]
    S3 --> S4[LLM optional]
    S4 --> S5[PGP optional]
    S5 --> S6[Reputation HTTP]
    S6 --> Decision{Deterministic risk + vote}
    Decision -->|Approve| SignVote[Ed25519 sign ValidatorSignature]
    Decision -->|Reject| SignReject[Sign reject vote]
    SignVote --> Gossip[Gossip VoteGossip]
    SignReject --> Gossip
    Gossip --> Quorum{Vote accumulator quorum?}
    Quorum -->|yes| FinalTx[Transaction::Publish → block producer]
    Quorum -->|no / timeout| Cleanup[Remove from pending]
    ThresholdPath[[Threshold Shamir decrypt]] -.->|disabled feature flag| Decrypt
    DevSandbox[[CREG_DEV_SANDBOX]] -.->|bypass real sandbox| S2
    MockML[[deep_scan mock/timeout]] -.->|degraded vote| S1
```

Orchestration lives in `crates/validator/src/lib.rs` (`validate_package`), returning `ValidationResult` with vote, findings, PGP fingerprint, bundle refs, and risk summary. Optional AAA post-rejection audit calls an external HTTP endpoint when configured.

---

### 3.2 Consensus & Blockchain

#### 3.2.1 PBFT Three-Phase Protocol (extended)

`crates/consensus/src/pbft.rs` implements PRE-PREPARE → PREPARE → COMMIT with Ed25519 signatures over `creg-pbft-v1:{phase}:{block_hash}`. Quorum defaults to ⌊2n/3⌋+1 with optional 2-of-3 bootstrap for three-validator dev clusters (`CREG_PBFT_ALLOW_SMALL_CLUSTER_QUORUM`). View-change certificates require ⌊n/3⌋+1 participants. Terminal rounds are garbage-collected after a configurable TTL.

Package-level consensus uses a **separate** `VoteAccumulator` with message domain `creg-vote-v2`, binding votes to `(canonical, content_hash, validator_pubkey, scanner_profile_digest, evidence_digest)`. Degraded votes—those with incomplete bundle refs or `ml_model_version` prefixed with `degraded`—can be excluded from quorum tallies when `CREG_DEGRADED_VALIDATOR_WARN_RATIO` thresholds are exceeded, preventing mock-ML nodes from blocking honest supermajorities.

Block-level PBFT signatures are stored on each `Block` as `pbft_signatures: Vec<BlockSignature>` and exposed via light-client proofs for resolver verification. The engine rejects PRE-PREPARE messages from non-proposers unless the claimed proposer matches `select_proposer_deterministic` output for the epoch seed, tying block production to the validator set hash embedded in block headers.

#### 3.2.2 VRF Proposer Selection

`crates/consensus/src/vrf.rs` uses Ed25519 sign(seed) hashed as VRF output—not a full RFC 9381 VRF. `select_proposer` only uses VRF scores when **every** active validator supplies valid proofs; otherwise `select_proposer_deterministic` picks the lowest `SHA256(pubkey:epoch_seed)`. Block production (`block_producer.rs`) proves VRF locally but still compares against deterministic selection, keeping proposer rotation predictable across nodes.

#### 3.2.3 Block Production & Chain Store

`crates/node/src/block_producer.rs` ticks every `CREG_BLOCK_INTERVAL` seconds (default 5), drains finalized transactions, builds blocks with Merkle transaction roots, starts PBFT rounds, self-casts votes, and inserts blocks when local quorum is met. `crates/node/src/chain_store.rs` persists blocks and package index in RocksDB column families with atomic write batches for revocations and key rotations.

#### 3.2.4 Ethereum Bridge

`crates/node/src/bridge.rs` batches verified blocks, computes Merkle data roots, generates Groth16 proofs via `zk-validator`, and submits `submitRollupBatch` through **Governance** using a hot bridge key (`CREG_BRIDGE_KEY`). Bridge is disabled when governance address or bridge key is unset. L1 chain id is validated at startup (`validate_l1_chain_id` in `main.rs`).

#### 3.2.5 P2P Layer

`crates/node/src/p2p.rs` runs libp2p with Gossipsub topics for votes, blocks, submissions, and VRF proofs; Kademlia for peer discovery; identify for storage shard hints. Vote gossip is validated in `validate_vote_gossip_message` with consensus-grade checks. PBFT Prepare handling uses pubkey lookup from local validator set rather than full PBFT signature verification (noted at line 557). Rate limiting and temporary bans live in `p2p_rate_limit.rs`.

#### 3.2.6 PBFT Consensus Round

```mermaid
sequenceDiagram
    participant VRF as VRF / Deterministic Proposer
    participant Proposer as Proposer Node
    participant V2 as Validator 2
    participant V3 as Validator 3
    participant VN as Validator N
    participant BP as Block Producer

    Note over VRF,Proposer: select_proposer_deterministic(epoch_seed)<br/>or VRF if all proofs valid
    BP->>Proposer: produce_block when proposer_id == self
    Proposer->>Proposer: pbft_engine.start_round(block)
    Proposer->>V2: PRE-PREPARE (block hash + header)
    Proposer->>V3: PRE-PREPARE
    Proposer->>VN: PRE-PREPARE
    V2->>Proposer: PREPARE signature
    V3->>Proposer: PREPARE signature
    VN->>Proposer: PREPARE signature
    Proposer->>Proposer: quorum prepare >= ⌊2n/3⌋+1 ?
    Proposer->>V2: COMMIT request
    V2->>Proposer: COMMIT signature
    V3->>Proposer: COMMIT signature
    VN->>Proposer: COMMIT signature
    Proposer->>BP: Finalised → insert_block + pbft_signatures
    BP->>BP: emit finalized Transaction::Publish records
```

Package-level voting uses a parallel **`VoteAccumulator`** (`vote_accumulator.rs`) with domain `creg-vote-v2` before transactions reach block production.

---

### 3.3 Smart Contract System

#### 3.3.1 Contract Interaction Map

```mermaid
graph TD
    Gov[Governance.sol Active]
    Reg[Registry.sol Active]
    Stake[Staking.sol Active]
    Rep[Reputation.sol Active]
    ZKV[ZKVerifier.sol Active]
    Token[CregToken.sol Active]
    VRFc[VRF.sol Partial]
    Appeal[Appeal.sol Active]
    CCReg[CrossChainRegistry.sol Scaffold]
    GovV2[GovernanceV2.sol Planned]
    Batch[BatchOperations.sol Broken]
    Ins[PackageInsurance.sol Planned]
    Pin[PinningRewards.sol Optional]
    SlashEv[SlashingEvidence.sol Optional]
    ValRew[ValidatorRewards.sol Optional]
    ZKSlash[ZKSlashingVerifier.sol Standalone]

    Gov -->|onlyGovernance| Reg
    Gov -->|submitRollupBatch| Reg
    Reg -->|stakedBalance check| Stake
    Reg -->|recordApproval/Rejection| Rep
    Reg -->|verifyProof| ZKV
    Reg -->|slashSeverity on gov revoke| Stake
    Stake -->|CREG transfers| Token
    Appeal -->|slash| Stake
    CCReg -->|getPackage| Reg
    Batch -->|submitPackage as msg.sender| Reg
    Ins -->|getStatus slash| Reg
    Ins --> Stake
    VRFc -.->|incomplete callback| Stake
    GovV2 -.->|future migration| Gov
    ZKSlash -.->|not wired| SlashEv
```

#### Registry.sol (Active)

Core L1 ledger: `submitPackage`, `submitPackageWithZKProof`, `finalizePackage`, `verifyZKProof`, `revokePackage`, rollup batch submission. Uses custom reentrancy guard on `withdrawFees` only; ZK proof public inputs bind to `(canonical, contentHash, ipfsCid)` via `_packageZKBindingInputs`. **`finalizePackage` is callable by any address**—security relies entirely on ECDSA validator signature verification and staking membership checks inside the loop.

Historical L1 flow: (1) `submitPackage` requires `staking.stakedBalance(msg.sender) > 0`, recording `Pending` status; (2) off-chain validators run the Rust pipeline and PBFT; (3) a relayer or permissionless caller invokes `finalizePackage` with `ValidatorSig[]`; and (4) a quorum sets a legacy `Verified` status. The ZK qualification and batch-settlement entry points are retired: they cannot establish package safety or a validity proof. The replacement target is a witnessed transparency-log checkpoint, not a rollup.

Revocation allows governance (with `slashSeverity`) or publisher self-revoke without slash. Dependency tracking via `dependentCounts` is governance-set only—not automatically derived from package manifests.

#### Staking.sol (Active)

Publisher and validator staking in CREG token; EIP-712 consensus admission; slashing with severity tiers; unbonding and withdraw with `nonReentrant` guards. Gates Registry publishes via `stakedBalance > 0`.

#### Governance.sol (Active)

M-of-N multisig proposals with timelock patterns, pause co-signing, arbitrary `target.call` on execution. Canonical governance for production Sepolia deployment.

#### ZKVerifier.sol + Groth16Verifier.sol (Active)

On-chain Groth16 verification via BN254 precompiles; governance rotates verifying keys.

#### Auxiliary contracts

- **VRF.sol**: Fixed on Sepolia (ISSUE-009); see contract tests.
- **BatchOperations.sol**: Fixed — uses `submitPackageFor(msg.sender, …)` with governance submit-relay allowlist (ISSUE-003).
- **CrossChainRegistry.sol**: Axelar adapter `setChainName` lacks access control (ISSUE-010; cross-chain disabled on testnet).
- **Appeal.sol**: ETH transfers without reentrancy guard.
- **GovernanceV2.sol**, **PackageInsurance.sol**: Present but not integrated with Rust node testnet path.

---

### 3.4 CLI System

#### 3.4.1 Command Taxonomy

The `creg` binary (`crates/cli/src/main.rs`, version 0.1.0) exposes 27+ subcommands including: `install`, `status`, `publish`, `submit-signed`, `recovery`, `setup-shims`, `audit`, `verify`, `watch`, `stake`, `console`, `blocks`, `doctor`, `multisig`, `advanced` (zk/ml/wasm), `batch`, `policy`, `chain-spec`, `testnet`, `keygen`, `search`, `info`, `graph`, `diff`, `sbom`, `update`, `init`, `config`, `completions`.

Global flags: `--unverified`, `CREG_NODE_URL`, `CREG_GRPC_URL`, `--output json`.

#### 3.4.2 Package Manager Shims

`setup-shims` installs ecosystem wrappers (`npm`, `pip`, `cargo`, etc.) that route installs through `creg install` with resolver cache and org policy (`~/.creg/policy.toml`).

#### 3.4.3 Multisig Workflow

`creg multisig init|sign|submit` implements Ed25519 threshold publishing with HMAC-protected session files. Submit posts to `/v1/packages` (legacy alias)—functionally equivalent to `/v1/publisher/packages` but bypasses publisher-specific route documentation; session init infers package id from filename rather than tarball metadata.

#### 3.4.4 TUI Dashboards & Explorer

`creg console` launches Ratatui explorer (`explorer_tui.rs`) against node HTTP APIs. Web explorer is a Vite/React app built separately (`explorer/`) and served on port 3007 in Compose.

---

### 3.5 Explorer System

**Web explorer** (`explorer/`): React SPA with nginx reverse proxy to node API, relayer, and faucet; Sepolia wallet integration via env-injected contract addresses. Operator endpoints require server-side `CREG_OPERATOR_API_KEY`; that credential is never embedded in the browser bundle, so public explorer calls to operator-only reads fail closed unless mediated by a trusted server-side proxy.

**Embedded UI** (`crates/node/src/explorer.rs`): Served at `/ui/` on the node when enabled.

**Indexer** (`creg-indexer` / `db-sync`): Polls RocksDB-backed chain data into PostgreSQL for search and analytics (`CREG_PG_URL`).

**Resolver** (`crates/resolver`): Client-side install trust via sled cache, live node queries, optional light-client Merkle + PBFT signature verification (`light_client.rs`).

---

### 3.6 Supporting Infrastructure (extended)

| Component | Location | Role |
|-----------|----------|------|
| Docker Compose (Sepolia) | `docker-compose.yml` | IPFS, spec-server, node, postgres, faucet, relayer, indexer, web-explorer |
| Sepolia bootstrap | `docker-compose.testnet.yml`, `testnet.ps1` | Local bootstrap host |
| Archived Anvil lab | `archive/anvil-lab/` | Retired local L1 (31337) |
| Kubernetes | `k8s/` | Namespace, validators 1–10, postgres, ipfs, ingress, monitoring, backup |
| Observability | `observability/prometheus.yml`, `docker-compose.observability.yml` | Node metrics, IPFS, OTEL/Loki/Tempo targets |
| Chain spec | `testnet/chain-spec.sepolia.json` | Signed network params, contract addresses, feature flags |
| Secrets | `crates/secrets` | Vault/env hot-key loading for bridge, faucet, relayer |
| Faucet | `crates/faucet` | Sepolia CREG + ETH drips with PoW optional |
| Relayer | `crates/relayer` | Sponsored staking/token txs via policy JSON |

**Docker Compose service graph (Sepolia):** `ipfs` and `spec-server` are health-gated dependencies for `node`. The node mounts `./circuits` and `./validators` read-only for ZK keys and WASM validators. The seccomp policy and sandbox rootfs come from the image. `indexer` shares `node-data` volume read-only to replicate chain state into PostgreSQL. `web-explorer` nginx config (`config/docker/explorer-nginx.sepolia.conf`) reverse-proxies node API, relayer, and faucet for browser same-origin access. `FAUCET_ADDRESS` is required at compose parse time—plan operator funding before `docker compose up`.

**Kubernetes:** Manifests under `k8s/` define a `crs` namespace pattern with separate validator StatefulSets (`20-validator.yaml`, `21-validators-2-5.yaml`, `22-validators-6-10.yaml`), Anvil for in-cluster L1 dev (`12-anvil.yaml`), ingress (`40-ingress.yaml`), and backup jobs (`60-backup.yaml`). ConfigMap `01-configmap.yaml` centralizes non-secret env; production deployments should mirror Sepolia env vars from compose.

**Observability:** Prometheus scrapes node `/metrics` every 10s (`observability/prometheus.yml`). Node exports sync state gauges (`disabled`, `syncing`, `synced`), validator pipeline counters, and admission rejection labels. Overlay compose adds Grafana/Alertmanager stacks documented in `observability/`.

**Admission and API surfaces:** Package submission flows through `package_admission.rs` with distinct surfaces for REST, gRPC, and gossip replay. Operator routes (`/v1/nodes`, `/v1/pending`, `/v1/runtime/config`) require `CREG_OPERATOR_API_KEY`. Publisher revoke requires validator or publisher Ed25519 authorization. Rate limits apply per IP and per publisher pubkey on hot paths.

**Insurance and IPFS pinning:** Crates `insurance` and `ipfs-pinner` exist in the workspace; feature flags disable insurance on Sepolia spec. Pinning rewards contract (`PinningRewards.sol`) is optional for incentivized IPFS persistence but not wired into the default compose stack.

---

## 4. Issue Registry

### 4.1 Critical Severity

### ISSUE-001: ZK package circuit does not bind content or manifest hashes

- **Severity**: Critical
- **File**: `crates/zk-validator/src/circuits.rs:17-21,65-112`
- **Description**: Module documentation and `PackageValidationCircuit` fields claim content/manifest hash verification, but `generate_constraints` never allocates or constrains `content_hash` / `manifest_hash` witnesses. Public inputs exposed via `PackageInputs::public_inputs()` omit hashes entirely; only score and boolean flags are proven.
- **Impact**: A malicious prover can generate valid Groth16 proofs for arbitrary packages while attesting passing scores, undermining ZK-fast-path trust if relied upon for admission.
- **Recommended Fix**: Add hash witnesses as public inputs (or commit in-circuit via Poseidon/SHA256 gadgets), constrain them against publisher-supplied values, and align `Registry.sol` `_assertPackageProofBinding` with circuit public signal layout. Regenerate trusted setup after circuit change.

### ISSUE-002: Gossip vote signature falls back on invalid validator key hex — **MITIGATED** (2026-06-26, Iteration 5)

- **Severity**: Critical (mitigated)
- **File**: `crates/node/src/validator_pipeline.rs`, `crates/node/src/p2p.rs`, `crates/node/src/config.rs`
- **Description**: Invalid `CREG_VALIDATOR_KEY` no longer decodes silently; validator startup fails fast; inbound gossip votes use `validate_vote_gossip_message` with domain-separated Ed25519 verification.
- **Fix**: Explicit errors on bad privkey hex; metrics `creg_gossip_votes_rejected_total`; VRF proof gossip skips when pubkey missing.
- **Verification**: `cargo test` — `validate_vote_*`, `rejects_*` unit tests; bad-key startup bail.

### ISSUE-003: BatchOperations breaks publisher stake identity — **FIXED** (2026-06-26, Iteration 6)

- **Severity**: Critical (resolved)
- **File**: `contracts/BatchOperations.sol`, `contracts/Registry.sol`
- **Description**: `batchSubmitPackages` calls `registry.submitPackageFor(msg.sender, ...)` so the staked publisher is recorded; relay must be governance-allowlisted via `setPackageSubmitRelay`.
- **Fix**: Forge tests `test_batchSubmitPackagesViaAuthorizedRelay`, `test_batchSubmitPackagesRejectsUnstakedPublisher`, `test_batchSubmitPackagesRejectsWithoutRelayAllowlist`; documented in `contracts/README.md`.

### ISSUE-004: Bridge panics on malformed RPC URL at runtime — **MITIGATED** (2026-08-23)

- **Severity**: Critical (mitigated)
- **File**: `crates/node/src/config.rs`, `crates/node/src/main.rs`, `crates/node/src/bridge.rs`
- **Description**: `rpc_url.parse().expect("CREG_ETH_RPC must be a valid URL")` used to panic the bridge task on a typoed env var.
- **Fix**: The bridge no longer panics; invalid URLs are retried only on the explicitly gated legacy research path. `NodeConfig::validate()` now rejects non-http(s) / unparseable `CREG_ETH_RPC` values, and `main.rs` treats `CREG_ETH_RPC is invalid` as a hard startup error. Tests: `malformed_eth_rpc_url_is_a_hard_config_error`, `default_eth_rpc_url_is_accepted`.
- **Residual**: Do not re-enable legacy checkpoint research. Production L1 anchoring remains witnessed-log / Registry finalize, not this bridge.

---

### 4.2 High Severity

### ISSUE-005: Production guard panics when ZK keys missing — **MITIGATED** (2026-08-23)

- **Severity**: High (mitigated)
- **File**: `crates/zk-validator/src/lib.rs`, `crates/node/src/config.rs`, `crates/node/src/main.rs`
- **Description**: `ZkValidator::new()` used to `panic!` when `CREG_PRODUCTION=true` and package-circuit key files were missing.
- **Fix**: Missing or incompatible keys return `ZkError` (no panic, including removal of `Default` `.expect`). `NodeConfig` copies `feature_flags.zk_validation` from the signed spec (env cannot enable it). When that flag is true, production missing keys are a hard startup error and `creg-node` loads keys **before spawning tasks**. Tests: `production_missing_keys_returns_err_instead_of_panic`, `production_zk_validation_requires_package_key_files`, `sepolia_like_config_does_not_require_zk_keys`. Compose/k8s document `CREG_ZK_KEYS_DIR`.
- **Residual**: Sepolia `zk_validation` stays **false**. This does not re-enable ZK qualification. `CREG_ZK_ENABLED` in compose is unused by `creg-node`.

### ISSUE-006: Empty gossip payload on JSON serialization failure — **MITIGATED** (2026-06-26, Iteration 5)

- **Severity**: High (mitigated)
- **File**: `crates/node/src/validator_pipeline.rs`
- **Description**: Gossip vote serialization failures return explicit errors instead of empty payloads.
- **Fix**: Aligned with Iteration 5 gossip hardening; covered by unit tests.

### ISSUE-007: P2P PBFT Prepare uses simplified signature validation — **MITIGATED** (2026-06-26, Iteration 5)

- **Severity**: High (mitigated)
- **File**: `crates/node/src/p2p.rs`, `crates/consensus/src/pbft.rs`
- **Description**: Inbound PBFT Prepare/Commit gossip routed through `validate_pbft_phase_message` → `consensus::pbft::verify_pbft_phase_signature`.
- **Fix**: Metric `creg_gossip_pbft_rejected_total`; signing centralized via `sign_pbft_phase` helper.

### ISSUE-008: Permissionless finalizePackage on L1 — **MITIGATED** (2026-06-26, Iteration 6)

- **Severity**: High (mitigated)
- **File**: `contracts/Registry.sol`
- **Description**: `enforceFinalizeRelays` defaults **true** on deploy; only `packageFinalizeRelays` may call `finalizePackage` when enforced. Per-validator replay blocked via `validatorSignedForPackage`.
- **Fix**: Forge tests `test_deployDefaultsEnforceFinalizeRelays`, `test_finalizePackageRejectsUnauthorizedWhenEnforcementOn`, `test_finalizePackageEnforcesAuthorizedRelay`, duplicate-sig/double-finalize tests; documented in `contracts/README.md`. Governance may relax enforcement on testnet.
- **Residual**: Per-package round nonce in `_sigDigest` not added; allowlist model chosen for testnet (see remediation plan Phase 1.3).

### ISSUE-009: VRF contract callback incomplete — **FIXED**

- **Severity**: High (resolved)
- **File**: `contracts/VRF.sol`, `contracts/test/VRF.t.sol`
- **Description**: Chainlink VRF fulfillment did not persist validator selections requested in `requestValidatorSelection`.
- **Fix**: Pending requests now store `packageCanonical` and `activeValidators` at request time; `fulfillRandomWords` runs Fisher-Yates shuffle via shared `_selectValidatorsWithSeed`, writes `selections`, and emits `ValidatorsAssigned` with the full set. Added `MockVRFCoordinator` + 5 forge tests.
- **On-chain (Sepolia)**: Deployed `0x21C18341065436Ec680b867ACfd8251fb88a1d28` via `UpgradeSepoliaVRF.s.sol` / `testnet/upgrade-sepolia-vrf.ps1`. Chain spec + Docker spec-server updated (genesis hash `0xa203c2e58f0a13a...`).
- **Deploy note**: `Registry` still holds the old immutable VRF pointer (`0x63e5...`); governance-driven selection uses chain-spec `contracts.vrf` and direct VRF calls.

### ISSUE-010: CrossChainRegistry Axelar adapter lacks access control — **FIXED**

- **Severity**: High (resolved)
- **File**: `contracts/CrossChainRegistry.sol`, `contracts/test/CrossChainRegistry.t.sol`
- **Description**: `AxelarAdapter.setChainName` was callable by anyone.
- **Fix**: Caller must equal `CrossChainRegistry(registry).governance()` or the call reverts `NotGovernance`. Covered by `test_axelarAdapterSetChainNameRequiresGovernance`. Adapter remains undeployed (`cross_chain: false`).

---

### 4.3 Medium Severity

### ISSUE-011: Publisher CLI uses placeholder ZK admission values — **MITIGATED** (2026-08-23)

- **Severity**: Medium (mitigated)
- **File**: `crates/cli/src/publish.rs`, `crates/node/src/grpc/server.rs`, `crates/cli/src/advanced.rs`
- **Description**: Publish historically generated a Groth16 attestation with hardcoded score 85 and `sandbox_safe: true` so any artifact satisfied the package circuit.
- **Fix**: `creg publish` sends only the retired empty/zero wire form (`retired_publisher_zk_attestation`). gRPC admission **rejects** leftover proof bytes or non-zero claimed scores instead of ignoring them. `creg advanced zk-proof` still exists as a local research command; it derives scores from static analysis/sandbox (fail-closed if sandbox is unavailable) and is labeled as not admission evidence (ADR-009).
- **Residual**: The package circuit still proves caller-selected inequalities, not that a named scanner ran. Do not re-enable `zk_validation` or L1 qualification from these proofs.

### ISSUE-012: ML deep scan returns mock results on invalid/timeout input — **MITIGATED** (2026-08-23)

- **Severity**: Medium (mitigated)
- **File**: `crates/ml-validator/src/deep_scan.rs`, `crates/validator/src/static_analysis.rs`, `crates/node/src/validator_pipeline.rs`
- **Description**: Extraction failure and scan timeout used to return `Ok` mock results (`is_mock: true`) while the pipeline stamped votes with `DeepScanner::default().model_version()` (`creg-detect-v1.0.0`), so incomplete scans counted toward quorum.
- **Fix**: Corrupt tarballs return `Err(ExtractionError)` and timeouts return `Err(Timeout)`. Static analysis emits Critical `ML001` and stamps `degraded-timeout` / `degraded-extraction` / `degraded-unavailable` on the vote. `is_consensus_grade_vote` already excludes `degraded*` versions. Valid archives with no matching source files still run tarball-level threat intel (`is_mock: false`).
- **Residual**: A 30s hung worker thread is not killed; the caller fails closed on timeout. Quorum exclusion remains the uniform policy in `vote_accumulator.rs`.

### ISSUE-013: CREG_DEV_SANDBOX bypass — **MITIGATED** (2026-08-22)

- **Severity**: Medium (mitigated)
- **File**: `crates/validator/src/sandbox.rs`
- **Description**: Dev flag skipped real sandbox execution while emitting synthetic metrics.
- **Fix**: Bypass is allowed only when `CREG_DEV_SANDBOX` and `CREG_TESTNET` are set and `CREG_PUBLIC_VALIDATOR` / `CREG_PRODUCTION` are not (`dev_sandbox_bypass_allowed`). Covered by `sandbox::tests::test_dev_sandbox_bypass_requires_testnet_and_blocks_public`. Node config already refused bypass without the testnet profile.

### ISSUE-014: Threshold encryption disabled on testnet spec — **MITIGATED** (2026-08-23)

- **Severity**: Medium (mitigated)
- **File**: `testnet/chain-spec.sepolia.json`, `crates/node/src/config.rs`, `crates/node/src/package_admission.rs`, `crates/node/src/validator_pipeline.rs`
- **Description**: Shielded publish used single-node X25519 (`common::decrypt_shielded_package`); the chain-spec `threshold_encryption` flag was unused, so flipping it would over-claim t-of-n confidentiality.
- **Fix**: Sepolia remains `threshold_encryption: false`. The node now copies the spec flag into `NodeConfig`. When the flag is true, admission and decryption **fail closed** instead of falling back to X25519. Experimental shielded publish still requires `CREG_SHIELDED_PUBLISH_ENABLED` while the spec flag is false.
- **Residual**: t-of-n share gossip and `crates/threshold-encryption` reconstruction are not deployed. Do not flip the Sepolia flag until that ceremony exists. Local `testnet/genesis.json` still lists `threshold_encryption: true` and is not a signed operational spec.

### ISSUE-015: WASM sandbox ignores CapabilitySet and ResourceLimits — **MITIGATED** (2026-08-22)

- **Severity**: Medium (mitigated)
- **File**: `crates/wasm-sandbox/src/lib.rs`
- **Description**: WASI host stubs ignored `CapabilitySet` / `ResourceLimits`; `fd_write` discarded output.
- **Fix**: Store limits drive wasmtime `StoreLimits` and stack size; syscall budget is enforced. `stdio`/`clock`/`random`/`filesystem-*` gate WASI errno (`ENOTCAPABLE` when denied). `fd_write` captures stdout/stderr when `stdio` is granted. Validator WASM path uses `CapabilitySet::validator()` and `ResourceLimits::strict()`.
- **Residual**: WASM remains weaker than nsjail/gVisor; filesystem capabilities still refuse path_open (`ENOSYS`) rather than a real preopen.

### ISSUE-016: Sync lacks historical validator set verification — **MITIGATED** (2026-08-23)

- **Severity**: Medium (mitigated)
- **File**: `crates/node/src/sync.rs`, `crates/node/src/validator_set_history.rs`
- **Description**: Long-range sync could accept a backdated block if signatures were checked against the current tip set instead of the set active at that height.
- **Fix**: Sync and reorg recovery resolve authority with `verification_set_at` (bootstrap- or checkpoint-rooted certified history). Both `verify_block_consensus_certificate` and `verify_block_signatures` reject a header whose `validator_set_hash` does not match that historical set. Regression: `historical_sync_uses_set_at_height_not_current_tip`.
- **Residual**: Live weak-subjectivity checkpoint publication is still **HI11-ACTIVATE** (operational). Without a configured checkpoint, rebuilt nodes trust the deployment bootstrap plus imported certified peer history.

### ISSUE-017: Governance API stub returns 501 — **MITIGATED** (2026-08-23)

- **Severity**: Medium (mitigated)
- **File**: `crates/node/src/governance_api.rs`, `crates/node/src/api.rs`
- **Description**: `/v1/governance/proposals` returned HTTP 501 even though `Governance.sol` is deployed.
- **Fix**: The handler mirrors `proposalCount` / `getProposal` / `threshold` via L1 `eth_call`. Unconfigured RPC or zero `CREG_GOVERNANCE_ADDR` returns HTTP 200 with `source: "unconfigured"` and an empty list. RPC failures return HTTP 503 (`governance_l1_unavailable`), never 501. Proposer addresses are best-effort from recent `ProposalSubmitted` logs.
- **Residual**: This is a read-only list, not authenticated submit/vote (still P2 **GOVERNANCE-API**). Proposer may be empty when logs are outside the 10k-block lookback. Explorer nav remains gated by `VITE_GOVERNANCE_ENABLED`.

### ISSUE-018: Appeal contract ETH transfers without reentrancy guard — **MITIGATED** (2026-08-23)

- **Severity**: Medium (mitigated)
- **File**: `contracts/Appeal.sol`, `contracts/test/Appeal.t.sol`
- **Description**: Publisher and panelist bond payouts used push `.call{value}` during vote resolution, so a malicious recipient could reenter or grief the deciding vote.
- **Fix**: Untrusted recipients are credited via `pendingWithdrawals` and pull with `withdraw()` (`nonReentrant`, CEI). Governance forfeitures still push to the known `receive()` address. Tests: `test_MaliciousPublisherCannotGriefResolutionOrDoubleWithdraw`, `test_ReentrancyCannotGriefVoteResolution`.
- **Residual**: Not redeployed to Sepolia (`contracts.appeal` in `chain-spec.sepolia.json`). Pull-payment is in-repo until the next Appeal deploy.

---

### 4.4 Low Severity

### ISSUE-019: Multisig submit uses legacy REST path — **MITIGATED** (2026-08-23)

- **Severity**: Low (mitigated)
- **File**: `crates/cli/src/multisig.rs`, `crates/cli/src/publish.rs`
- **Description**: Multisig submit historically posted to `/v1/packages` instead of the grouped publisher route.
- **Fix**: Submit uses `publish::publisher_packages_url` (`/v1/publisher/packages`). Regression: `submit_uses_grouped_publisher_packages_route`.

### ISSUE-020: install.rs policy omits publisher in evaluate() — **MITIGATED** (2026-08-23)

- **Severity**: Low (mitigated)
- **File**: `crates/cli/src/install.rs`, `crates/cli/src/policy.rs`, `crates/common/src/verdict.rs`, `crates/resolver/src/chain_client.rs`
- **Description**: Install passed an empty publisher string, so `allowed_publishers` in `policy.toml` never applied.
- **Fix**: REST package responses map `publisher` onto `TrustVerdict`. gRPC success overlays REST to fill it. `creg install` passes that identity into `PolicyFile::evaluate`. A non-empty allow-list with a missing publisher **fails closed**. Tests: `empty_publisher_fails_closed_when_allowlist_configured`, `matching_publisher_prefix_is_allowed`, `non_matching_publisher_is_blocked`.
- **Residual**: gRPC `GetVersionResponse` still has no publisher field; overlay depends on REST. Legacy cache entries without publisher also fail closed when an allow-list is set.

### ISSUE-021: chain_store publisher_rotation_nonce O(n) scan — **MITIGATED** (2026-08-23)

- **Severity**: Low (mitigated)
- **File**: `crates/node/src/chain_store.rs`
- **Description**: Linear reverse scan of every block for rotation nonce / cooldown lookup.
- **Fix**: `publisher_rotation` RocksDB column family, written on `RotatePublisherKey` insert and cleared+replayed in `rebuild_package_index`. Empty CF on upgrade scans once then persists (including a nonce-0 sentinel). API remains `Option<u64>` with `Some(0)` meaning no rotation recorded. Test: `publisher_rotation_index_is_o1_and_survives_rebuild_and_cf_miss`.

### ISSUE-022: DoubleSign slashing evidence placeholders — **MITIGATED** (2026-08-23)

- **Severity**: Low (mitigated)
- **File**: `crates/zk-validator/src/slashing.rs`
- **Description**: Monitor evidence used placeholder coordinates and `validator_privkey: "HIDDEN"` without encoding the gossip signatures.
- **Fix**: Ed25519 signatures are split as 32-byte R → `r_x` and 32-byte S → `s`. `validator_pubkey_x` is the vote pubkey; `validator_pubkey_y` stays `"0"` (compressed Ed25519). Private keys stay redacted (`HIDDEN`). Test: `test_double_sign_monitor`.
- **Residual**: Off-chain evidence export only. This is not L1 `ZKSlashingVerifier` deploy.

### ISSUE-023: advanced.rs treats missing sandbox as safe for verify — **MITIGATED** (2026-08-23)

- **Severity**: Low (mitigated)
- **File**: `crates/cli/src/advanced.rs`
- **Description**: ZK verify path used to treat a missing sandbox engine as `sandbox_safe: true`.
- **Fix**: `sandbox_declared_safe(Err(_))` returns `false` and logs UNSAFE. Test: `sandbox_unavailable_is_unsafe_not_placeholder_true`.

### ISSUE-024: Validator set sync disabled when staking address invalid — **MITIGATED** (2026-08-23)

- **Severity**: Medium (mitigated)
- **File**: `crates/node/src/config.rs`, `crates/node/src/main.rs`
- **Description**: Invalid `CREG_STAKING_ADDR` parsing used to become `Address::ZERO` and disable chain-authoritative validator-set sync, leaving the node on the static spec set.
- **Fix**: Malformed addresses fail startup for every node. `CREG_IS_VALIDATOR=true` also refuses unset/zero staking so a validator cannot boot in static-spec mode. Observers may still omit staking (sync stays disabled). Compose `docker-compose.validator.yml` already requires `TESTNET_STAKING_ADDR`; k8s validator probes document that a missing address never yields a running pod.
- **Residual**: Unset staking on a non-validator still uses the spec set. Deployed Sepolia membership is unchanged.

### ISSUE-025: Shamir gf_div silent zero on invalid denominator — **MITIGATED** (2026-08-23)

- **Severity**: Low (mitigated)
- **File**: `crates/threshold-encryption/src/shamir.rs`
- **Description**: Division by zero in GF(2^8) returned 0, so duplicate share indices could reconstruct garbage.
- **Fix**: `gf_div` returns `Err(InvalidShare)` when `b == 0`. Reconstruction rejects index 0, duplicate indices, and mismatched share lengths, and propagates Lagrange division errors. Tests: `test_gf_arithmetic`, `duplicate_share_indices_are_rejected`, `share_index_zero_is_rejected`.

---

## 5. Improvement Roadmap

### 5.1 Priority 1 — Security Fixes

1. Fix ZK circuit hash binding (ISSUE-001) and redeploy verifying keys on Sepolia.
2. Remove gossip signature fallbacks (ISSUE-002, ISSUE-006); harden validator key loading at startup.
3. Disable or repair `BatchOperations.sol` (ISSUE-003).
4. Unify PBFT gossip validation (ISSUE-007).
5. Patch remaining CrossChain adapter operational deploy (ISSUE-010 residual). Appeal reentrancy is ISSUE-018.

### 5.2 Priority 2 — Feature Completion

1. ~~Complete VRF.sol callback or remove from active chain spec (ISSUE-009).~~ Done — redeploy VRF on Sepolia for live on-chain fix.
2. Wire remaining authenticated governance write APIs (P2 **GOVERNANCE-API**). Read-only proposal list is ISSUE-017.
3. Enable threshold encryption end-to-end only after share-distribution ceremony (ISSUE-014 residual).
4. Integrate `ZKSlashingVerifier` with `SlashingEvidence` workflow.
5. Finish cross-chain client operational addresses (`cross-chain/src/lib.rs`).

### 5.3 Priority 3 — Performance & Scalability

1. ~~Index publisher rotation nonces (ISSUE-021).~~ Done — `publisher_rotation` CF with lazy backfill.
2. Parallelize validator pipeline per-package tasks with backpressure metrics.
3. Batch L1 submissions with calldata compression; monitor bridge gas on Sepolia.
4. Remote RocksDB/compaction tuning for indexer lag (`CREG_INDEXER_POLL_INTERVAL_SECS`).

### 5.4 Priority 4 — Technical Debt

1. Remove dead `run_multiphase` sandbox or integrate into `run()`.
2. Consolidate REST route documentation (`/v1/packages` vs `/v1/publisher/*`).
3. Replace deterministic VRF documentation with accurate security claims.
4. Add `IMPLEMENTATION_BACKLOG.md` tracking ISSUE-* IDs for CI grep gates.

---

## 6. Strengths & Positive Observations

1. **Defense in depth on validation**: Six deterministic stages plus optional LLM advisory, with explicit separation between consensus-grade and degraded votes (`is_consensus_grade_vote`, bundle refs).
2. **Node hardening**: `#![deny(clippy::unwrap_used)]` on main node crate; package admission centralizes stake/signature/YARA gates before pending pool insertion.
3. **L1 misconfiguration guards**: `CREG_EXPECTED_L1_CHAIN_ID` prevents silent wrong-network bridge settlement (`main.rs:155-199`).
4. **Signed chain spec boot**: Sepolia compose serves `chain-spec.sepolia.json` + detached Ed25519 signature via nginx spec-server—tamper-evident network config.
5. **Sandbox engine fallback chain**: nsjail → gVisor → Docker → WASM → fail-closed is a thoughtful production ordering (`sandbox.rs`).
6. **Light client path**: Resolver can verify Merkle proofs and PBFT quorum for installs without full node trust.
7. **Contract hygiene**: Registry ZK public input binding (`_assertPackageProofBinding`), custom errors, governance pause hook, and severity-tier slashing show mature Solidity patterns.
8. **Operational completeness**: Faucet, relayer, indexer, explorer, k8s manifests, and Prometheus scrape configs support real testnet operations—not just a single binary demo.
9. **Supply-chain transparency**: Votes carry `evidence_digest`, scanner profile digests, and ML model version for reproducibility audits.
10. **Documentation culture**: Inline ISSUE-* references and design docs (`VALIDATOR_SET_SYNC_DESIGN.md`) trace known gaps honestly.

---

## 7. Glossary

| Term | Definition |
|------|------------|
| **PBFT** | Practical Byzantine Fault Tolerance; three-phase commit protocol used for block finality among validators. |
| **VRF** | Verifiable Random Function; here implemented as Ed25519-sign-then-hash for proposer scoring, with deterministic fallback. |
| **Canonical ID** | Package identifier string `ecosystem:name@version` used as primary key across chain, API, and contracts. |
| **Pending Pool** | In-memory queue of submitted `PublishRequest` items awaiting validator pipeline processing. |
| **Vote Accumulator** | Per-package state machine collecting Ed25519 validator votes until prepare/commit quorum. |
| **Chain Record** | Finalized `ChainRecord` struct embedded in `Transaction::Publish` on the RocksDB chain. |
| **Shielded Package** | Tarball encrypted with AES-256-GCM; key distributed via `key_bundle` (X25519 or threshold shares). |
| **Analysis Bundle Refs** | Versioned identifiers for policy, ML, and LLM profiles used to reproduce validator decisions. |
| **Evidence Digest** | SHA-256 digest over deterministic findings considered when forming a vote. |
| **Consensus-Grade Vote** | Vote with complete bundle refs, non-degraded scanner version, and non-empty evidence digest. |
| **Groth16** | zk-SNARK proof system used for package validation and rollup batch proofs (Bn254 curve). |
| **Rollup Batch** | L1 `submitRollupBatch` call anchoring Merkle state root of off-chain registry chain. |
| **Registry.sol** | Primary Ethereum contract recording package status (Pending/Verified/Revoked). |
| **Staking** | CREG token stake required for publishers and validators; enforces economic security. |
| **Governance** | M-of-N multisig controlling parameter updates, rollup submission, and emergency pause. |
| **IPFS CID** | Content identifier where tarball bytes are pinned; validators fetch via `CREG_IPFS_URL`. |
| **Light Client Proof** | SPV-style Merkle proof + PBFT signatures returned by `/v1/packages/:canonical/proof`. |
| **Forced Inclusion** | Mechanism tracking txs censored too long; marks them for mandatory block inclusion. |
| **Typosquat** | Package name similarity attack detected via Levenshtein distance against known packages. |
| **YARA-X** | Pattern matching engine used in ML deep scan for malware signatures. |
| **libp2p Gossipsub** | Publish-subscribe overlay for votes, blocks, and submissions between nodes. |

---

*End of report. Total analysis covers 17 Rust workspace crates, 17+ production Solidity contracts, Docker/K8s deployment manifests, and Sepolia testnet chain spec `creg-testnet-1`.*
