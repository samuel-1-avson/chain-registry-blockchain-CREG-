# ADR-017: Hybrid Ed25519 + ML-DSA-44 signatures

- **Status:** Proposed (2026-11-21). Approach (hybrid, not replacement) chosen by the maintainer on 2026-11-21. Increment 1 (the scheme abstraction, no behaviour change) and Increment 2 (2a + 2b + 2c: ML-DSA-44/hybrid primitives, ACVP & malformed-corpus tests, key file v2, `creg keygen --scheme hybrid`, JS verifier, and Rust/JS differential corpus check) are implemented, Increment 3 (key binding in the chain spec, registration API, gossip and admission) on 2026-11-27, and Increments 3b and 3c (onboarding sends the binding; quorum-certified key enrollment for existing validators) on 2026-11-28. Increment 4 is split into 4a (height-gated hybrid PBFT, view-change, re-proposal and validator-set transition signatures, deduplicated gossip, launcher key wiring; implemented 2026-11-28, no chain spec schedules activation), 4b (the activation mechanism for a live chain and a local four-validator run across the height; implemented 2026-11-28, no activation is signed for R7) and 4c (quorum-certified ML-DSA-44 key rotation authorised by the current key, with an automatic switch to the next seed; implemented 2026-11-28). Increment 5 is split into 5a (validator signatures outside PBFT: hybrid equivocation evidence and CR-07 namespace-authority certificates; implemented 2026-11-29), 5b (trust roots: a dual-signed chain spec, transparency log and witnesses, weak-subjectivity checkpoints; implemented 2026-11-29, no hybrid spec key exists yet) and 5c (publisher, namespace-controller, revocation and rotation signatures, the sunset field, explorer and sidecar); see sections 10.1 to 10.10 (10.9 is the transition-race fix). Decisions 1 to 6 are decided (3 and 5 on 2026-11-29, built in 5c and 5b) and decision 7 is open (section 9).
- **Context/problem:** every CREG-native signature is Ed25519: PBFT votes, package votes, view changes, validator-set transitions, the chain spec, weak-subjectivity checkpoints, the transparency log and its witnesses, publisher and namespace-controller signatures, revocations, and threshold-decryption shares. A large enough quantum computer breaks Ed25519 by recovering the private key from the public key, and every validator and publisher public key is public. Today Ed25519 and ML-DSA-44 offer about the same classical security (roughly 128-bit; ML-DSA-44 is NIST category 2). The reason to migrate is quantum resistance, not classical strength.
- **Options:** (a) keep Ed25519; (b) replace Ed25519 with ML-DSA-44; (c) hybrid: every signature carries both, and both must verify.
- **Decision:** (c). Ed25519 protects against a bug in the young ML-DSA implementations; ML-DSA-44 protects against a quantum attacker. Forging a hybrid signature needs both broken. Scheme identifier `hybrid-ed25519-mldsa44-v1`. Rolled out behind a consensus activation height, following the CR-07 activation pattern.
- **Security implications:** see section 7. The construction must be non-separable (section 3), the two keys must be generated independently (section 4), and ML-DSA library upgrades become consensus changes (section 6).
- **Operational implications:** every validator gets a second secret, `CREG_VALIDATOR_PQ_KEY`, kept with the same custody as its Ed25519 key. Consensus messages grow about 40× (section 5).
- **Migration implications:** history before the activation height stays Ed25519-only forever and must stay verifiable. Pre-activation history is protected against a future quantum forger only by hybrid-signed checkpoints taken after activation (section 7).
- **Rejected alternatives:** section 8.
- **Revisit conditions:** NIST or IETF guidance changes the recommended parameter set; an independently audited Rust ML-DSA implementation ships; the validator set approaches the certificate-size limit in section 5; a standardized post-quantum VRF or aggregate signature appears.

## 1. Inventory

Measured on `main` at `9bfd1dc`.

| Area | Ed25519 use |
|---|---|
| Rust | 43 files, about 91 `ed25519_dalek` references: cli, common, consensus, node, resolver, threshold-encryption, validator, zk-validator. |
| JavaScript | About 20 files: explorer, `scripts/validate-cr07-activation.mjs`, `scripts/verify-weak-subjectivity-checkpoint.mjs`, `scripts/validate-consensus-evidence.mjs`, `testnet/` tooling, and the npm-verifier sidecar. |
| Pinned wire formats | `consensus/tests/signed_message_formats.rs` pins `creg-vote-v2` and `creg-pbft-v1`; `node/src/gossip.rs` also defines `creg-vote-v3`. |
| Schema | `ValidatorSet` entries require a 64-character lowercase Ed25519 `pubkey` (`common/src/validator_snapshot.rs:138`). `BlockSignature` holds a hex Ed25519 `pubkey` and `signature`. The chain spec's `signing.signature_algorithm` must be `ed25519`. |
| Contracts | `PrivateRegistry.sol` stores secp256k1 encryption keys (unaffected). `ZKSlashingVerifier.sol` and `zk-validator/src/circuits.rs` take the Ed25519 public key as two 128-bit limbs; the `DoubleSignProof` circuit is retired (ADR-016). |

## 2. Scope

| Signature | Moves to hybrid | When |
|---|---|---|
| PBFT PREPARE and COMMIT (`BlockSignature`), view-change votes, reproposal proofs | Yes | At the activation height `H` |
| Package votes (`vote_accumulator`, gossip) | Yes | At `H` |
| Validator-set transition signatures | Yes | At `H` |
| Weak-subjectivity checkpoints and validator snapshots | Yes | From `H`; the first hybrid checkpoint covers all earlier history |
| Chain spec | Yes | The next signed spec; `signature_algorithm: "hybrid-ed25519-mldsa44-v1"` |
| Transparency-log tree heads and witness signatures | Yes | After consensus is stable on hybrid |
| Threshold-decryption share responses | Yes | When the share path is wired into the node (section 10.8: no node code sends or receives shares today) |
| Publisher, namespace-controller and revocation signatures | Accepted from `H`; required after a grace period | Publishers are external and need time (decision 3) |

Out of scope:

- **VRF** (`consensus/src/vrf.rs`). It uses `sha256(signature)` as its random output, which requires each signer to have only one valid signature per message. ML-DSA signatures are not unique, so they cannot serve this role. The VRF keeps using the Ed25519 half of the hybrid key. Ed25519 has the same weakness: verification does not check that the nonce was derived deterministically, so a proposer can produce many valid proofs and choose its output. Today this is latent, because proposer selection is deterministic from public data (`pbft.rs:290`) and only tests call `select_validators`. Replace it with RFC 9381 ECVRF before a VRF output steers anything; that is a separate change.
- **libp2p peer identity and transport.** libp2p has no ML-DSA peer IDs. Consensus messages are authenticated at the application layer, so a forged transport identity cannot forge a vote. The data on the wire is public, so harvest-now-decrypt-later does not apply.
- **secp256k1 / Ethereum.** Staking, gas and the relayers depend on Ethereum, which is not post-quantum itself.
- **BLS aggregation** (`consensus/src/bls_aggregate.rs`, cross-chain checkpoint relayers). Not post-quantum, and no standardized post-quantum aggregate exists. Tracked separately.

## 3. Construction

**Message.** For a protocol message `M` (unchanged byte strings: `creg-pbft-v1:<phase>:<hash>`, the vote message, and so on):

```
M' = "creg-hybrid-sig-v1" || 0x00 || M
```

- The Ed25519 component is `Ed25519.Sign(sk_ed, M')`, verified with `verify_strict`.
- The ML-DSA component is `ML-DSA-44.Sign(sk_pq, M', ctx = "creg-hybrid-sig-v1")`: pure ML-DSA (FIPS 204 section 5.2), not HashML-DSA.
- A hybrid signature is valid only if **both** components verify over `M'`.

**Non-separability.** The Ed25519 component signs `M'`, never `M`. Stripping the ML-DSA half therefore leaves a signature that does not verify as a pre-activation Ed25519 signature over `M`. That prevents a downgrade where someone replays half of a hybrid signature against a legacy verifier. Tests must prove this (section 10).

**Encoding.** New optional fields, so encodings before activation stay byte-identical:

- `ValidatorSet` entries gain `pq_pubkey`: 1,312 bytes, lowercase hex, `skip_serializing_if = "Option::is_none"`. `pubkey` stays the Ed25519 key, used by the VRF and by history.
- `BlockSignature` and the other signature structs gain `pq_signature`: 2,420 bytes, lowercase hex, skipped when absent.
- Lengths are checked exactly before any decoding or verification.
- Height rule: below `H`, `pq_signature` must be absent and `signature` is Ed25519 over `M`. At or above `H`, both are required and both are over `M'`. Verifiers therefore take a scheme argument derived from the height; nothing guesses the scheme from field presence alone.

**Key identifiers.** A 1,312-byte key must not be copied into every signed message. Messages that embed a validator public key (the package vote message does) switch to `key_id = sha256("creg-key-id-v1" || 0x00 || ed25519_pk || mldsa44_pk)` under a new domain `creg-vote-v4` (v3 is taken). The ZK slashing public input becomes `key_id`, split into the existing two 128-bit limbs.

## 4. Keys

- **Independent seeds.** A hybrid signing key is two independently generated 32-byte seeds: the Ed25519 seed and the ML-DSA-44 seed `ξ` (FIPS 204 `KeyGen_internal`). The ML-DSA seed must never be derived from the Ed25519 seed. A quantum attacker recovers the Ed25519 private key from the public key; if the ML-DSA seed came from it, the attacker would get both and the hybrid would protect nothing.
- **Wallet-derived publisher keys.** `cli/src/auth.rs::derive_ed25519_key_from_signature` derives a key from an EIP-712 wallet signature. A quantum attacker who recovers the wallet's secp256k1 key (public once the address has sent a transaction) can recompute that RFC 6979-deterministic signature. A wallet-derived ML-DSA key would therefore give no post-quantum protection. Wallet-derived publishers stay Ed25519-only and are labelled classical; hybrid publishers generate their ML-DSA seed independently.
- **Key file v2.** `{"version": 2, "scheme": "hybrid-ed25519-mldsa44-v1", "ed25519_seed": "<64 hex>", "mldsa44_seed": "<64 hex>"}`, written by `creg keygen <role> --scheme hybrid`. Only seeds are stored, never the 2,560-byte expanded key. Seeds are zeroized after use. The CLI prints no derived `0x` address for hybrid keys.
- **Node environment.** `CREG_VALIDATOR_KEY` is unchanged (Ed25519 seed). A new `CREG_VALIDATOR_PQ_KEY` holds the ML-DSA seed. At or above `H`, a validator without it refuses to sign rather than signing Ed25519-only.
- **Binding.** A validator proves possession of its ML-DSA key with a binding statement, `creg-pq-binding-v1|<validator_id>|<ed25519_pk>|<mldsa44_pk>|<chain_id>`, signed by **both** keys. The four bootstrap validators get `pq_pubkey` in the next signed chain spec; validators that join later submit the binding with their registration. The validator-set hash commits to `pq_pubkey` when present.

## 5. Size and performance

| | Ed25519 | ML-DSA-44 | Hybrid |
|---|---|---|---|
| Public key | 32 B | 1,312 B | 1,344 B |
| Signature | 64 B | 2,420 B | 2,484 B (4,968 hex characters) |
| Stored secret | 32 B seed | 32 B seed | 64 B |

The binding constraint is the PBFT view-change certificate. It holds up to `q = 2f+1` votes, each carrying a prepared certificate of up to `q` PREPARE signatures, so up to `q × (q+1)` signatures. The P2P handler rejects messages over 1 MiB (`node/src/p2p.rs:799`).

| Validators | `q` | Hybrid signatures in a full certificate | Hex size |
|---|---|---|---|
| 4 (today) | 3 | 12 | about 60 KB |
| 19 | 13 | 182 | about 0.9 MB |
| 22 | 15 | 240 | about 1.19 MB: over the limit |

So hex-encoded hybrid certificates stop fitting at around 20 validators, well below the default `max_validators: 50` in `common/src/chain_spec.rs`. Decision 4 chooses the fix before activation: deduplicate identical PREPARE signatures inside a certificate, use binary encoding for signature bytes, or raise the limit. (Block and view-change gossip has since been raised to 4 MiB; Increment 4a deduplicates, section 10.5.)

Hedged ML-DSA signing gives a different signature each time the same message is signed. Anything that compares signature bytes rather than signed content must be checked. The ADR-016 equivocation detector is already safe: it compares block hashes, not signatures (`consensus/src/slashing_relay.rs:320`). Increment 4a checked gossip deduplication and the caches keyed on signature bytes (section 10.5).

## 6. Implementation and library policy

- **One implementation per language, pinned exactly.** Every node runs the same binary, so a verifier that is too lax does not split the fleet. It does weaken the post-quantum half. A disagreement between the Rust node and the JS tooling, or between two crate versions, does cause one.
- **Library upgrades are consensus changes.** A fix that makes verification stricter (as CVE-2026-24850 did in RustCrypto `ml-dsa`, which had accepted signatures with repeated hint indices) can make a node reject a historical block that an older binary accepted. Before any ML-DSA library upgrade, re-verify every hybrid signature in the chain with the new version, then roll it out through the observer canary like any consensus change.
- **Differential corpus in CI.** NIST ACVP ML-DSA-44 vectors (key generation, signing, verification), plus a malformed-signature set: wrong lengths, repeated or out-of-order hint indices, out-of-range `z`, wrong context string, a component signed over `M` instead of `M'`. Run against the Rust and JS verifiers; any disagreement fails the build.
- **Candidates** (decision 1):
  - RustCrypto `ml-dsa` 0.1.x. Pure Rust; its README says it has never been independently audited; affected by CVE-2026-24850 before 0.1.0-rc.4.
  - `aws-lc-rs`. Already in `Cargo.lock` (1.16.2), backed by the AWS-LC C library; at last check its ML-DSA API was behind an unstable feature. Confirm before choosing.
  - JS tooling needs one implementation (for example `@noble/post-quantum`), held to the same corpus.

## 7. Security analysis

| Concern | Position |
|---|---|
| Classical forgery through an ML-DSA bug | Ed25519 must still verify, so a broken ML-DSA verifier alone does not allow forgery. |
| Quantum forgery after `H` | ML-DSA must still verify. Independent seeds (section 4) keep the quantum attacker from recovering it via the Ed25519 key. |
| Downgrade by stripping one component | Prevented by signing `M'` (section 3) and by the height rule: at or above `H`, Ed25519-only signatures are rejected. |
| Quantum forgery of history before `H` | Pre-activation blocks are Ed25519-only. A quantum attacker could forge an alternative pre-`H` history for a node syncing from genesis (a long-range attack). Mitigation: a hybrid-signed weak-subjectivity checkpoint taken soon after `H`, which syncing nodes must require. |
| Wallet-derived keys | Classical only (section 4). Shown as such in the CLI and the explorer. |
| Verifier divergence | Section 6: one pinned implementation per language, differential corpus, upgrades re-verify history. |
| Denial of service through large messages | Exact length checks before decoding; per-peer rate limits unchanged; certificate size limit (section 5). |
| Secret handling | Seeds only, zeroized after use, same custody as the Ed25519 key. No logging of key material. |

## 8. Rejected alternatives

- **Replace Ed25519 with ML-DSA-44.** Smaller and simpler, but it bets every signature on implementations that are young, unaudited, and had a verification CVE in 2026.
- **ML-DSA-65 or ML-DSA-87.** Larger keys and signatures (ML-DSA-65: 1,952-byte keys, 3,309-byte signatures), which worsen section 5. Category 2 is adequate inside a hybrid. Revisit if guidance changes.
- **SLH-DSA (hash-based).** The most conservative assumption, but signatures of about 8 to 50 KB and slow signing rule it out for consensus. Worth reconsidering for the rarely used chain-spec signing root.
- **FN-DSA (Falcon).** Smaller signatures, but less mature, and its floating-point signing is hard to implement safely.
- **Deriving the ML-DSA seed from the Ed25519 seed.** Gives no quantum protection (section 4).
- **One opaque concatenated signature field.** Changes the encoding of existing structures. Separate optional fields keep encodings before activation byte-identical.

## 9. Decisions needed

| # | Decision | Recommendation |
|---|---|---|
| 1 | ML-DSA library for Rust and JS | **Decided (2026-11-21):** **Rust:** RustCrypto `ml-dsa` pinned to `=0.1.2` (`default-features = false`, features `alloc`, `rand_core`, `zeroize`) with `zeroize = "=1.8.2"` in `common/Cargo.toml`, chosen over `aws-lc-rs` (`1.16.2` in `Cargo.lock`) because `aws-lc-rs` gates ML-DSA behind `feature = "unstable"`, hardcodes empty `ctx = ""` in its EVP path (`No_EVP_PKEY_CTX_consumer`), and exposes hedged-only signing (`PqdsaKeyPair::sign`), blocking NIST ACVP `sigGen` and non-empty-context `sigVer`, while pulling `aws-lc-sys` into `common`. **JS:** `@noble/post-quantum` pinned to `0.7.1` with `@noble/curves` `2.4.0` and `@noble/hashes` `2.4.0` under `scripts/hybrid-verifier/`, chosen over Node 24 built-in `node:crypto` (OpenSSL 3.5.7) so Node 22 CI, Node 24 local tooling, and browser code (`explorer/` in Increment 5) share one exact-pinned JS implementation per section 6, paired with explicit cofactorless `verifyEd25519Strict` checking `[S]B - [k]A == R` and rejecting small-order `A` and `R` (matching `ed25519-dalek::verify_strict`, because `@noble/curves`'s `ed25519.verify(..., { zip215: false })` uses the cofactored equation and accepts small-order `R`). |
| 2 | Hedged or deterministic ML-DSA signing | **Decided (2026-11-21):** **Hedged (randomized)** signing by default (FIPS 204 default) in `SigningKey::sign`, retaining an internal deterministic path (`sign_deterministic`) for NIST ACVP `sigGen` and golden-vector tests, with the section 5 deduplication checks before activation. |
| 3 | Publisher grace period after `H` | **Decided (2026-11-29): a signed field, scheduled later.** Increment 5c accepts hybrid publisher, namespace-controller, revocation and rotation signatures from `H` and adds an unset sunset height to the signed `consensus_upgrades`, with a CLI that reports readiness. The height is chosen and signed once publishers have moved; until then Ed25519-only publisher signatures stay valid. Built as described in section 10.11. |
| 4 | Certificate-size strategy | **Decided (2026-11-28): deduplicate.** Each ML-DSA-44 signature is sent once per block or view-change gossip message (section 10.5); hex encoding stays. A 50-validator hybrid certificate of about 6 MB compacts to well under 1 MiB, inside the 4 MiB gossip limit. Binary encoding stays the fallback if that is not enough. |
| 5 | Hybrid chain-spec signing key | **Decided (2026-11-29): a dual-signed rollout.** Increment 5b adds hybrid spec verification and a `.hybrid.sig` next to the Ed25519 `.sig`; binaries pin the hybrid spec key, and the maintainer generates it in a recorded ceremony (`docs/CHAIN_SPEC_HYBRID_KEY_CEREMONY.md`; built as described in section 10.10). During the rollout each spec carries both signatures, so older binaries keep verifying the Ed25519 one. Until then the spec that schedules `H` is signed with the current Ed25519 spec key. |
| 6 | How a live chain adopts `H` | **Decided (2026-11-28): a signed upgrade field.** The activation height goes into a new field of the signed chain spec that is outside the genesis hash (like `pq_binding_signature`), so R7 keeps its chain identity and history. A node still on the old spec refuses hybrid signatures and stalls at `H` instead of forking, because the upgraded and the old nodes cannot both reach `2f+1`. The same mechanism is meant for CR-07. Implemented in Increment 4b. |
| 7 | VRF | Replace it with RFC 9381 ECVRF in a separate change, before any VRF output influences selection. |

## 10. Increments

1. **Scheme abstraction, no behaviour change.** A `common::crypto` module with a `SignatureScheme` type, key and signature types, and scheme-aware sign and verify functions. Move every Ed25519 call site to it. `signed_message_formats.rs` and every other test pass unchanged, and output is byte-identical.
2. **ML-DSA-44 and hybrid behind the abstraction, unused by consensus.** Library choice (decision 1), ACVP and malformed-signature corpus, non-separability tests, key file v2, `creg keygen --scheme hybrid`, JS verifier and the CI differential check.
3. **Key binding.** `pq_pubkey` in the validator set and the chain spec, the binding statement, validator-set hash commitment, and the registration API.
4. **Activation.** `hybrid_signature_activation_height` in `consensus_params` (skipped when unset), height-dependent verification, `creg-vote-v4`, certificate-size fix (decision 4). Then a local four-validator simulation (this needs the four-validator fixture noted as missing in AUD-03), an observer canary that verifies hybrid traffic, and the r7 fleet.
5. **Off-consensus signers.** Chain spec, weak-subjectivity checkpoints, transparency log and witnesses, threshold shares, publisher signatures with the grace period, explorer and sidecar. Split into 5a (equivocation evidence, CR-07 certificates), 5b (trust roots) and 5c (publishers and clients).
6. **Sunset.** Reject Ed25519-only publisher signatures for new publications after the grace period. Historical verification keeps the Ed25519 path permanently.

### 10.1 Increment 1 result (2026-11-21)

- `common/src/crypto.rs` provides `SignatureScheme` (only `Ed25519` today, deliberately not `#[non_exhaustive]`), `PublicKey`, `Signature`, `SigningKey`, `VerifyMode` and `CryptoError`. Each function calls exactly the `ed25519-dalek` routine its call sites used before; `CryptoError` displays the library's own message, so error text is unchanged.
- Every production signing and verification site now goes through it: common (chain spec, ownership, transparency log, validator snapshots), consensus (PBFT, vote accumulator, VRF), node (API, authority adapter, block producer, startup, namespace consensus, P2P, package admission, PBFT safety journal, revocation gossip, sync, validator pipeline), CLI (auth, keygen, multisig, publish, recovery, witness, and both signing examples), resolver, threshold-encryption, validator and zk-validator. Test modules and integration tests still use `ed25519-dalek` directly, as an independent reference.
- **Verification mode is preserved per site.** Strict (`verify_strict`): PBFT phase and certificate signatures, the package-vote accumulator, P2P vote gossip, sync block-signature checks, the PBFT safety journal, validator-set transitions, the light client and the VRF. Permissive (`verify`): chain spec, namespace authority and controller signatures, transparency-log heads and witnesses, the HTTP vote endpoint, block announcements, revocations, publisher signatures, key rotation, validator identity proofs, the authority adapter, threshold shares, AAA proofs and ZK slashing evidence. Tightening a permissive site is a separate, consensus-relevant change. Note one inconsistency to review: votes are checked strictly over gossip but permissively on the HTTP vote endpoint.
- Evidence: the workspace builds and `cargo test --workspace` passes, with no changes to `consensus_golden_vectors` or `signed_message_formats`. Seven new tests cover the RFC 8032 test vector, byte-for-byte agreement with direct `ed25519-dalek` calls in both modes, the strict/permissive split on a small-order key, wrong-length rejection with unchanged messages, and that `Debug` never prints a secret. `cargo clippy --workspace --all-targets -D warnings` and `cargo fmt --check` are clean.

### 10.2 Increment 2 result (2026-11-21)

- **Increment 2a (ML-DSA-44 and hybrid crypto behind `common::crypto`):**
  - `common/Cargo.toml` pins `ml-dsa = "=0.1.2"` (`default-features = false`, features `alloc`, `rand_core`, `zeroize`) and `zeroize = "=1.8.2"`.
  - `common/src/crypto.rs` adds `SignatureScheme::HybridEd25519MlDsa44V1` (`"hybrid-ed25519-mldsa44-v1"`), concatenated canonical sizes (`1,344`-byte public key, `2,484`-byte signature, `64`-byte seed), component constructors/accessors (`PublicKey::hybrid_from_parts`, `Signature::hybrid_from_parts`, `ed25519_bytes`, `mldsa44_bytes`, `hybrid_parts`, `SigningKey::hybrid_from_seeds`, and `SigningKey::generate` drawing two independent 32-byte seeds), `PublicKey::key_id()` / `SigningKey::key_id()` (`sha256("creg-key-id-v1" || 0x00 || ed25519_pk || mldsa44_pk)`), and `SigningKey::mldsa44_seed()` returning `Option<zeroize::Zeroizing<[u8; 32]>>`.
  - Hybrid signing and verification operate over `M' = "creg-hybrid-sig-v1" || 0x00 || M` (`HYBRID_DOMAIN_PREFIX`) with pure FIPS 204 ML-DSA-44 (`ctx = "creg-hybrid-sig-v1"`, `HYBRID_MLDSA_CONTEXT`), using hedged `sign_randomized` in `SigningKey::sign` and keeping `pub(crate) fn sign_deterministic` for tests. `PublicKey::verify` always runs `verify_strict` on the Ed25519 half for `HybridEd25519MlDsa44V1` (ignoring `VerifyMode::Permissive`), while existing `Ed25519` call sites keep their `VerifyMode`.
  - `common/src/chain_spec.rs` keeps an Ed25519-only guard in `ChainSpec::verify_signature` rejecting `SignatureScheme::HybridEd25519MlDsa44V1` (`"unsupported spec signature algorithm"`) until Increment 5 (`verify_signature_rejects_hybrid_spec_until_increment_5`).
  - NIST ACVP FIPS 204 ML-DSA-44 fixtures (`mldsa44_keygen_acvp.json`, `mldsa44_siggen_acvp.json`, `mldsa44_sigver_acvp.json`) live under `crates/common/tests/vectors/` extracted from `usnistgov/ACVP-Server` commit `975de31eb83d87039ec88934fdc47d8c312b892d` (with upstream SHA-256 digests in `crates/common/tests/vectors/README.md`) and are exercised by `crates/common/tests/mldsa44_acvp.rs` (`acvp_mldsa44_keygen`, `acvp_mldsa44_siggen_deterministic_and_hedged_pure_with_context`, `acvp_mldsa44_sigver_valid_and_invalid`).
  - Unit tests in `common/src/crypto.rs` cover the malformed corpus (`hybrid_malformed_corpus_rejected`, including wrong lengths, CVE-2026-24850 repeated hint indices, out-of-order hints, non-zero padding, non-monotonic/over-`ω` cuts, out-of-range `z`, and wrong/empty ML-DSA context), non-separability (`hybrid_non_separability`), strict-only hybrid verification (`hybrid_always_enforces_strict_ed25519_verification`), seed independence (`hybrid_seed_independence`), hedged-vs-deterministic behavior (`hybrid_hedged_differs_and_deterministic_is_stable`), round-trips and `key_id()` (`hybrid_scheme_identifiers_lengths_roundtrips_and_key_id`), and secret redaction in `Debug` (`hybrid_debug_output_never_contains_secrets_and_shows_scheme_and_key_id`).
- **Increment 2b (v2 key file, `creg keygen --scheme hybrid`, operator docs):**
  - `common/src/keyfile.rs` (`common::keyfile` in `common/src/lib.rs`) implements `KEYFILE_V2_VERSION = 2`, `KeyFileError`, and `KeyFileV2` for compact single-line v2 JSON (`{"version":2,"scheme":"hybrid-ed25519-mldsa44-v1","ed25519_seed":"<64 hex>","mldsa44_seed":"<64 hex>"}`) with strict parsing (`#[serde(deny_unknown_fields)]` on `KeyFileV2Raw` whose `Drop` zeroizes raw seed strings, exact `version == 2` and `scheme == "hybrid-ed25519-mldsa44-v1"`, strict 64-character lowercase ASCII hex validation for both seeds rejecting `0x`, uppercase, whitespace, wrong length, and non-hex, `Zeroizing` storage/output, and redacted `Debug` printing `version`, `scheme`, and `key_id` only).
  - `cli/src/keygen.rs` and `cli/src/main.rs` add `--scheme` (`ed25519` default, `hybrid`, `hybrid-ed25519-mldsa44-v1`) to `creg keygen <role>`. Hybrid keygen (`run_hybrid`) writes v2 files to `~/.creg/<role>.hybrid.key` (distinct from `~/.creg/<role>.key`) using the same `CREG-ENC-V1` AES-256-GCM encryption and `refuse_in_repo_key_path` git-worktree guard, prints the Ed25519 public key, ML-DSA-44 public key SHA-256 fingerprint (1,312 bytes), and `Key ID`, prints no derived `0x` ETH address, and rejects `--mnemonic`, `--restore`, and `--rotate`. Default Ed25519 keygen and all existing signers/readers (`creg publish`, `creg witness`, `creg-node`, `consensus`, etc.) remain unchanged.
  - `docs/WALLET_KEY_DERIVATION.md` is updated with `## Hybrid post-quantum keys (ADR-017)` and a link to this ADR.
- **Increment 2c (JS ML-DSA-44 verifier and Rust/JS differential corpus check):**
  - `scripts/hybrid-verifier/package.json` and `scripts/hybrid-verifier/package-lock.json` pin `@noble/post-quantum` `0.7.1`, `@noble/curves` `2.4.0`, and `@noble/hashes` `2.4.0` (`@noble/ciphers` `2.4.0`). `scripts/hybrid-verifier/verifier.mjs` implements zero-Node-API pure JS verification for `hybrid-ed25519-mldsa44-v1` (`verifyHybridSignatureParts`, `verifyHybridSignatureConcat`, `verifyHybridSignatureHex`, `computeHybridKeyId`, `verifyEd25519Strict`, `verifyMlDsa44Pure`), checking exact lengths before parsing, computing `M' = "creg-hybrid-sig-v1" || 0x00 || M` with context `"creg-hybrid-sig-v1"`, and enforcing cofactorless strict Ed25519 verification matching `ed25519-dalek::verify_strict`.
  - `crates/common/tests/hybrid_differential_corpus.rs` deterministically generates and verifies `crates/common/tests/vectors/hybrid_differential_corpus.json` (34 cases: 5 valid deterministic/hedged cases and 29 invalid cases spanning wrong lengths, CVE-2026-24850 repeated hints, out-of-order/non-zero-padded/non-monotonic/over-`ω` hints, out-of-range `z`, wrong/empty contexts, tampered halves/messages, swapped components, non-separability over raw `M` vs `M'`, key substitution, small-order Ed25519 keys, cofactored small-order `R` forgery, non-canonical `S >= L`, and non-curve Ed25519 points), failing on fixture drift or any verdict/`key_id` mismatch.
  - `scripts/verify-hybrid-corpus.mjs` and `scripts/verify-hybrid-corpus.test.mjs` verify agreement across all 34 differential corpus cases, all 15 NIST ACVP ML-DSA-44 `sigVer` vectors (plus `keyGen` and `sigGen` in JS tests), strict hex/scheme/length guards, small-order Ed25519 rejection, and single-case flip detection.
  - `.github/workflows/hybrid-signature-corpus.yml` defines the Node 22 JS gate alongside `rust-ci.yml`. Because GitHub Actions is currently billing-deferred, run the local checks from `chain-registry/`: `cargo test --locked -p common --test hybrid_differential_corpus`, `npm ci --prefix scripts/hybrid-verifier --ignore-scripts`, `node --test scripts/verify-hybrid-corpus.test.mjs`, and `node scripts/verify-hybrid-corpus.mjs`.
- **Verification:** verification runs cover `crypto::`, `keyfile::`, `mldsa44_acvp`, `hybrid_differential_corpus`, `chain_spec::`, `keygen::`, `consensus_golden_vectors`, `signed_message_formats`, `supply_chain`, full workspace tests (`cargo test --workspace`), `cargo clippy --workspace --all-targets` (`-D warnings`), `cargo fmt --check`, and the JS verifier test suite (`node --test scripts/verify-hybrid-corpus.test.mjs` and `node scripts/verify-hybrid-corpus.mjs`). `cargo deny` had 0 advisories on `ml-dsa` and its new transitive dependencies while failing on pre-existing unrelated workspace advisories.

### 10.3 Increment 3 result (2026-11-27)

Key binding is wired into the chain spec, the registration API and gossip, and admission. Nothing here changes behaviour on a network where no validator has a `pq_pubkey`: every new field is optional and omitted when unset, so classical registrations, spec entries and validator sets keep their bytes and hashes.

- **Binding statement (`common/src/vote_v4.rs`).** The existing `PqKeyBindingV1` (`creg-pq-binding-v1|<validator_id>|<ed25519_pk>|<mldsa44_pk>|<chain_id>`, hybrid-signed, so both keys must sign) gains a compact form for wire and spec use: `pq_binding_signature` is the 2,484-byte hybrid signature as 4,968 lowercase hex chars (`HYBRID_SIGNATURE_HEX_LEN`). `PqKeyBindingV1::from_compact` / `compact_signature` convert, and `verify_pq_key_binding(validator_id, ed25519_pubkey, pq_pubkey, chain_id, signature)` verifies. Only canonical lowercase hex without `0x` is accepted for the key and signature. `validator_id` is the validator's `id` (its node ID).
- **Chain spec (`common/src/chain_spec.rs`).** `ValidatorSpecEntry` gains `pq_binding_signature`. `validate_consensus_identity` (and the client variant) now requires a valid binding for every entry with a `pq_pubkey`, against the spec's own `chain_id`, and rejects a binding without a key. The binding signature is signed spec data but is not part of the genesis or validator-set hash: those commit to `pq_pubkey`, and a hedged re-signing must not change chain identity.
- **Validator-set hash (`common/src/validator_snapshot.rs`).** `canonical_validator_set_hash` already committed to `pq_pubkey`. `validate_validator_identities` now also rejects two validators sharing one ML-DSA-44 key.
- **Registration API and gossip (`node/src/api.rs`, `validator_registry_gossip.rs`, `p2p.rs`, `common::GossipMessage::ValidatorRegistration`).** `POST /v1/validators/register`, `RegistrationProof` and the `creg/v1/validators` gossip message accept optional `pq_pubkey` + `pq_binding_signature`, both or neither (`400` otherwise). Every receiver verifies the binding against the registration's node ID, Ed25519 key and its own chain ID (`401` on failure), rejects an ML-DSA-44 key already registered to another wallet (`409`), and stores the verified key in `ValidatorRegistrationStatus::pq_pubkey`. Older peers ignore the extra fields.
- **Downgrade protection.** A classical proof (for example an older one replayed over gossip) never clears the binding stored for the same (wallet, node ID, Ed25519 key) identity, in memory or in `validator-registrations.json`; a new binding replaces it, and a changed identity drops it.
- **Admission (`node/src/consensus_admission.rs`, `validator_set_sync.rs`).** The next validator set built for an applicant carries its verified `pq_pubkey`, and `validate_single_addition_transition` requires the certified applicant to carry exactly the key this signer verified, so no validator certifies a key it has not seen proven. The legacy L1-reconciled set carries it the same way.
- **Operator tooling.** `cargo run -p chain-registry-cli --example sign_validator_identity -- ... --validator-pq-key-hex <ML-DSA-44 seed>` also prints `pq_pubkey` and `pq_binding_signature` for the registration request.
- **Rollout property.** Each admission signer builds the next set from its own copy of the applicant's registration, so admitting an applicant that registered a binding needs `2f+1` signers on this build that have received it. Classical applicants are unaffected.

Known gaps, for the next steps:

- **Increment 3b (producers).** `creg` validator onboarding, the validator-desktop app and `testnet/register-validator*.js` do not yet send the binding; only the example above does.
- **Increment 3c (enrolling existing validators).** Admission adds a binding only for a new applicant. Validators already in the set, including the r7 fleet, need a certified transition that sets `pq_pubkey` on an existing member. On a Phase C chain the bootstrap set is part of the genesis hash (through `authority_hash`), so adding `pq_pubkey` to the bootstrap entries of the live spec would change the chain's identity; this ties in with decision 6.
- `config.rs` already checks at startup that `CREG_VALIDATOR_PQ_KEY` derives the registered `pq_pubkey` once activation is scheduled.

Both gaps are closed by Increments 3b and 3c (section 10.4).

### 10.4 Increments 3b and 3c result (2026-11-28)

Existing validators can now get an ML-DSA-44 key, and the onboarding tools send the binding. Hybrid signatures are still not activated, so nothing about voting changes.

- **3c, key enrollment for members already in the set (`node/src/consensus_admission/pq_enrollment.rs`).**
  - A member re-registers with its `creg-pq-binding-v1` proof. A member is eligible when it is active, has no `pq_pubkey` yet, and has a registration whose verified key is for exactly its certified (node ID, Ed25519 key, EVM address). A key claimed by two members, or already held by another member, is skipped.
  - Every active validator builds the same next set (the certified set with each eligible member's key filled in, several members at once) and checks it only adds verified keys and changes nothing else (`validate_pq_enrollment`). It then signs the ordinary validator-set transition approval and installs the transition once `2f+1` approvals for that exact set arrive.
  - **Convergence.** A validator signs only after the pending set has been unchanged for a quiet period (`CREG_PQ_ENROLLMENT_QUIET_SECS`, default 60), so signers that received the registrations at different times still agree. If they diverge anyway, the per-height equivocation guard holds until the next block; it never certifies two sets.
  - **One transition per height.** `record_authenticated` accepts a single certified transition per effective height, and blocks are produced only when there is work. Admission of a new validator takes precedence: enrollment runs after the admission tick and waits while an applicant that is Active on L1 has no transition yet.
  - **Compatibility.** The approval reuses the existing `TransitionApproval` gossip (keyed by the lowest enrolled member's EVM address), and receivers validate the certified result like any other transition. The live v4 image already has `Validator.pq_pubkey` and commits to it in `canonical_validator_set_hash` (checked at `e144221`), so current nodes accept it; only the signers need this build, which means **at least `2f+1` validators (5 of 7 on R7) must run it to certify an enrollment**.
  - Key rotation (replacing an enrolled key) is out of scope. `GET /v1/public/validators/{id}` now includes the certified `pq_pubkey` in `certified_membership`.
- **3b, producers send the binding.**
  - `creg validator onboard` (and `--manage-existing`, which the validator-desktop app uses) creates an independent ML-DSA-44 seed next to the Ed25519 key (`validator.key` → `validator.pq.key`, same repository-path guard), shows its public key's SHA-256 fingerprint, and sends `pq_pubkey` and `pq_binding_signature` with the registration. A validator that is registered but has no recorded key can sign again to add it; older nodes ignore the fields.
  - `testnet/register-validator.js` and `register-validator-identity.js` accept `--pq-binding-file`, the JSON that `sign_validator_identity --validator-pq-key-hex` prints, and check its format and Ed25519 key before sending.
- **Rollout for R7.** 1. Deploy this build to at least five validators. 2. Each operator runs `creg validator onboard --manage-existing --node-id <id> --local-node-url <url>` and signs the registration. 3. After the quiet period the validators certify one enrollment transition at the next height. A later enrollment needs the tip to have advanced.
- **Left for Increment 4.** Nodes read the seed only from `CREG_VALIDATOR_PQ_KEY` (or Vault); the launcher scripts do not yet pass `validator.pq.key` to the container. Wire that, plus key rotation, together with activation and decisions 3–6.

### 10.5 Increment 4a result (2026-11-28)

Maintainer decisions for Increment 4 (2026-11-28): a signed upgrade field outside the genesis hash for the live chain (decision 6, built in 4b); deduplicated signatures for certificate size (decision 4); the publisher grace period deferred to Increment 5 (decision 3); Increment 4 split into 4a, 4b and 4c.

4a makes every consensus signature follow the height rule of section 3. No chain spec in the repository schedules `hybrid_signature_activation_height`, so behaviour is unchanged until 4b ships and an activation is signed.

- **One height rule (`common/src/validator_signature.rs`).** `hybrid_signatures_required(activation, height)` and `verify_validator_signature` decide the scheme from the height a signature governs, never from which fields are present. Below `H` the ML-DSA-44 component must be absent and Ed25519 signs `M`; from `H` both are required over `M'`, the ML-DSA-44 hex is length-checked before decoding, and the signer must have a certified `pq_pubkey`. Ed25519 verification stays strict everywhere.
- **Where the scheme is carried.**
  - PBFT PREPARE and COMMIT (`BlockSignature`, `GossipMessage::PbftPrepare` and `PbftCommit`) and validator-set transition approvals (`ValidatorSetTransitionSignature`) gain an optional `pq_signature`, omitted when absent.
  - `ViewChangeVote.signature` and `ReproposalProof.leader_signature` (and `PbftRepropose.leader_signature`) keep one field. From `H` it holds the full 2,484-byte hybrid signature as 4,968 hex characters (`split_hybrid_signature_hex`). Adding a field to `ViewChangeVote` would have required editing the frozen golden-vector test, which builds the struct field by field. Pre-activation bytes and hashes are unchanged in both forms.
- **PBFT engine (`consensus/src/pbft.rs`).** `PbftConfig.hybrid_activation_height`, set only from the signed spec (never the environment), and `PbftRules` thread the height through `verify_prepared_certificate`, `verify_view_change_vote`, `verify_view_change_certificate`, `verify_reproposal_proof`, round PREPARE/COMMIT checks and `repropose_prepared`. `ValidatorInfo` carries the certified `pq_pubkey`. `verify_pbft_phase_signature` (classical, pinned by `signed_message_formats`) is unchanged; the new `verify_pbft_block_signature` is height-aware.
- **Node.**
  - `ValidatorSigningKeys::sign_at`, `sign_combined_at` and `pbft_signature_at` pick the key for the governed height. From `H` a validator without its ML-DSA-44 seed refuses to sign rather than signing Ed25519-only.
  - The block producer, the P2P follower path, view-change voting, re-proposal, admission approvals (`consensus_admission`) and key enrollment (`pq_enrollment`) sign through them. A transition approval's height is its `effective_from_height`.
  - P2P pre-checks, sync's `verify_block_consensus_certificate`, transition-history validation, `record_authenticated` and the resolver's `AuthorityTimeline` verify under the signed activation height.
  - Readers that re-check this node's own persisted history (`authenticated_at_checked`, the checkpoint readers) use `validate_against_recorded`, which reads the scheme from a uniformly hybrid or uniformly classical witness, and refuse a classical transition after a hybrid one. Everything that writes history uses the explicit rule.
- **Hedged signatures and caches.** The PBFT safety journal stores the ML-DSA-44 half (`PersistedDecision.pq_signature`, recovered with the COMMIT) and checks only the deterministic Ed25519 half when it compares decisions or view-change payloads, so re-signing the same decision is not a conflict. The engine's equivocation check already compares signing messages. Gossip deduplication hashes message bytes, so a re-signed vote is simply a new message that overwrites the same validator's entry. The view-change driver reuses a vote the engine already holds instead of re-signing it.
- **Decision 4: each signature once per message (`node/src/pq_compact.rs`).** On the block and view-change topics, a message that carries a `pq_signature` is published as `{"creg_pq_compact_v1":{"pool":[...],"message":...}}`: every distinct 4,840- or 4,968-character signature string moves into the pool once and each occurrence becomes `"#pq:<n>"`. Receivers restore the exact message before parsing. The 4 MiB limit applies to the compact form, restoration is capped at 32 MiB, and an envelope with an out-of-range, non-canonical or unused reference, a repeated or non-signature pool entry, or unknown fields is rejected. Classical messages are sent unchanged and are not parsed on publish. The test builds a 50-validator hybrid re-proposal of about 6 MB that compacts to under 1 MiB and restores exactly.
- **Launchers.** The node reads `CREG_VALIDATOR_PQ_KEY_FILE` like `CREG_VALIDATOR_KEY_FILE` (refused with Vault). `testnet/start-external-validator.ps1` and `.sh` mount `validator.pq.key` next to the onboarding key, or create or reuse `validator.pq.key` in the validator's data directory and pass `CREG_VALIDATOR_PQ_KEY`. `testnet/phase-c/prepare-r7-node-envs.ps1` adds `CREG_VALIDATOR_PQ_KEY` when a `creg-fresh-testnet-validator-N-mldsa44` secret exists and otherwise leaves the node Ed25519-only. `docker-compose.validator-v2.yml` and the supervisor already passed it.
- **Not covered by 4a.**
  - ADR-016 equivocation evidence is still Ed25519-only (`EVIDENCE_VERSION` 1), so detection skips hybrid votes. Extending the evidence format belongs with Increment 5 (done in 5a, section 10.8).
  - Package votes (`creg-vote-v4`) and committee certificates were made hybrid under ADR-019. VRF proofs keep the Ed25519 half (section 2).
  - Startup still compares the ML-DSA-44 seed with the bootstrap spec's `pq_pubkey`. For a member enrolled by 3c that key is in certified history, not the spec, so 4b must check against certified history before any activation is signed.
- **4b and 4c.** 4b: the signed activation field outside the genesis hash, startup checks against certified history, refusing activation while fewer than `2f+1` validators are enrolled, and a local four-validator run across `H`. 4c: ML-DSA-44 key rotation.

### 10.6 Increment 4b result (2026-11-28)

A running chain can now schedule `H` (decision 6), and four local validators cross it. No spec in the repository schedules an activation, and none is signed for R7.

- **The signed field (`common/src/chain_spec.rs`).**
  - `ChainSpec.consensus_upgrades.hybrid_signature_activation_height` is omitted when unset, so existing specs keep their bytes and signatures. `ConsensusUpgrades` rejects unknown fields.
  - The spec signature covers it, since it signs the whole spec. `compute_genesis_hash` does not, so scheduling `H` keeps the chain's identity and history.
  - A binary that predates the field drops it when parsing. The signature then no longer verifies, and that binary refuses the spec instead of running without the upgrade.
  - The height comes from exactly one place: `consensus_params` (part of genesis) or `consensus_upgrades`, never both. An upgrade cannot activate at height 0.
  - Every rule reads `effective_consensus_params()` or `hybrid_activation()`. `consensus_params` stays the record that the genesis hash commits to. The readers are node startup, the resolver's light client, the indexer, `creg evidence` and `creg-consensusd`.
- **Adoption record (`node/src/hybrid_activation.rs`, data directory `hybrid-activation.json`).**
  - At startup, after the chain store opens and before PBFT starts, a signed-spec node records the schedule it runs under: chain ID, genesis hash, `H`, source, and the tip at adoption.
  - It refuses an upgrade with `H ≤ tip`: those blocks were accepted under classical rules. The exception is canonical history that already switches to hybrid certificates exactly at `H`; that rebuilds a lost record.
  - A genesis-scheduled `H` is recorded at any tip.
  - A later spec may move or withdraw `H` only while `tip + 1` is below both the old and the new height. The rules for a height depend only on whether it is at least `H`, so nothing this node accepted or voted on changes meaning. Otherwise the node refuses to start.
  - A record for another chain, or a malformed record, is refused.
  - Moving `H` still needs every node restarted with the new spec before either height.
- **Key check against certified history.** Startup no longer requires the bootstrap entry to carry the validator's `pq_pubkey`, because a validator enrolled by 3c has its key only in certified history. It still fails when a bootstrap key is present and differs.
  - Once the chain store is open, a validator compares its seed with the key certified for it in the set at `tip + 1` (`verification_set_at`). A different key, or a certified key with no seed, stops startup.
  - A validator with no certified key gets a warning: it cannot vote from `H` until its enrolment is certified.
- **Refusing activation below `2f+1` enrolment.**
  - `GET /v1/public/consensus/hybrid-activation` returns `HybridActivationReadinessV1` (`common::validator_signature`). It reports the schedule and its source, the tip, the active validators in the certified set at `tip + 1`, how many have an ML-DSA-44 key, the `2n/3 + 1` requirement (the small-cluster quorum is never used), `ready`, and the ids not enrolled.
  - `creg chain-spec schedule-hybrid-activation <spec> --height H [--node-url URL] [--min-lead 720] --out <file>` writes the unsigned upgraded spec. It refuses when the node's chain ID or genesis differs from the spec, when an activation is already scheduled in the spec or on the node, when `H ≤ tip + min-lead`, or when the chain is not `ready`. The operator then signs the output with the chain-spec key (`sign_chain_spec`) and rolls it out to every node before the tip reaches `H`. `creg chain-spec validate` prints the schedule.
  - The node itself only warns while `tip < H` and fewer than `2f+1` are enrolled. A hard startup gate would stop a node that is still syncing, whose view of enrolment lags the chain. The CLI gate is the refusal. Enrolment can still change between scheduling and `H`, so operators re-check the endpoint before `H`.
- **Four-validator run (`node/tests/hybrid_activation_rehearsal.rs`).**
  - Four in-process validators with Ed25519 and ML-DSA-44 keys run PBFT over a loopback libp2p mesh, with `H = 3` from an upgrade source.
  - Every node adopts the schedule and reports 4 of 4 enrolled (3 required).
  - Blocks 1 and 2 carry classical certificates with no ML-DSA-44 component and no `status_root`.
  - Blocks 3 to 5 carry a `status_root`, and every COMMIT signature verifies as hybrid over `M'`; its Ed25519 half alone does not verify as a classical signature.
  - All four nodes agree on every block.
  - Against the stored history, the adoption record then refuses a spec that moves `H` to 15 or withdraws it, and a deleted record is rebuilt from the hybrid blocks but not for `H = 4`.
- **Not covered by 4b.**
  - ML-DSA-44 key rotation (4c).
  - The observer canary and the R7 rollout. R7 needs this build on every node and `2f+1` enrolled validators before anyone signs a spec with `consensus_upgrades`.
  - Using the same field for CR-07's activation height (decision 6) is left for when CR-07 activates.

### 10.7 Increment 4c result (2026-11-28)

A certified validator can replace its ML-DSA-44 key on a running chain, before or after `H`. Maintainer decisions for 4c (2026-11-28):

- the current key must authorise every rotation;
- the node holds both seeds and switches by itself;
- the onboarding CLI, the signing example and the JS registration scripts all produce rotations.

- **Rotation statement (`common/src/vote_v4.rs`).**
  - The statement is `creg-pq-rotation-v1|<validator_id>|<ed25519_pk>|<previous_mldsa44_pk>|<new_mldsa44_pk>|<chain_id>`. It is hybrid-signed by the Ed25519 key and the **current** ML-DSA-44 key (`sign_pq_key_rotation`, `verify_pq_key_rotation`). The new key proves possession separately with its own `creg-pq-binding-v1` binding.
  - An attacker who recovers the Ed25519 key (for example a quantum attacker working from the public key) therefore cannot replace the ML-DSA-44 key and forge that validator's hybrid votes.
  - The cost: a lost or leaked ML-DSA-44 key cannot be rotated this way. That validator is removed and re-admitted instead.
  - Only canonical lowercase hex is accepted, and the new key must differ from the old one.
- **Registration and gossip.**
  - `POST /v1/validators/register`, `RegistrationProof`, the `creg/v1/validators` gossip message and the journal gain optional `pq_previous_pubkey` and `pq_rotation_signature` fields. They must come together and need the new key's binding; otherwise the request gets a 400, and a rotation that fails verification gets a 401.
  - The verified previous key is stored as `ValidatorRegistrationStatus::pq_rotation_from`.
  - The identity proofs do not cover the ML-DSA-44 fields, so an observer could replay the old key's public binding, or strip the rotation from the gossiped proof. Either replay keeps a pending rotation, in memory and in `validator-registrations.json`. Only a binding for a third key, which needs that key, replaces it.
- **Key update transition (`node/src/consensus_admission/pq_enrollment.rs`).** The 3c enrolment generalises to a key update. Each change is a `PqKeyChange`:
  - a member without a key with a verified binding is enrolled;
  - a member whose registration carries a verified rotation from exactly its certified key is rotated.
  - The same quorum, quiet period and one-transition-per-height rules apply, and enrolments and rotations can share a transition.
  - `validate_pq_key_update` accepts only verified changes and never removes a key. A new key already held by any member, or claimed twice, is skipped.
  - Receivers accept the result as an ordinary certified transition, so older nodes follow it.
- **Key handover.**
  - The node reads a next seed from `CREG_VALIDATOR_PQ_KEY_NEXT`, `CREG_VALIDATOR_PQ_KEY_NEXT_FILE`, or Vault (`secret/data/creg/validator-pq-next`, new secrets role `ValidatorMlDsa44Next`). It is added to the zone-isolation lists and the supervisor allowlist.
  - `NodeConfig::select_validator_pq_seed` makes whichever seed derives the key certified for the validator the one it signs with. The two seeds swap, so the old one stays available until the operator removes it.
  - It runs at startup against the set at `tip + 1`, and whenever certified history is refreshed. A certified rotation therefore takes effect without a restart: transition approvals for the rotation itself are signed with the old key, which the previous set verifies, and blocks from the effective height with the new one.
  - Startup no longer compares the seed with the bootstrap spec's key, which goes stale after a rotation. The certified-history check from 4b now fails only if neither seed derives the certified key.
- **Operator tools.**
  - `creg validator onboard --manage-existing --rotate-pq-key` checks that `validator.pq.key` derives the certified key. It then creates `validator.pq.next.key` and registers the new key with the rotation.
  - `sign_validator_identity --previous-validator-pq-key-hex <current seed>` prints the rotation fields, and `testnet/register-validator.js` and `register-validator-identity.js` pass them through after checking their format.
  - `start-external-validator.ps1` and `.sh` mount or pass `validator.pq.next.key`, `docker-compose.validator-v2.yml` passes `CREG_VALIDATOR_PQ_KEY_NEXT`, and `prepare-r7-node-envs.ps1` reads an optional `creg-fresh-testnet-validator-N-mldsa44-next` secret.
- **Rotation procedure.**
  1. Create the next seed with `--rotate-pq-key`.
  2. Restart the node with both seeds.
  3. Register.
  4. Wait for the key update. The node logs the switch.
  5. Make the new seed `validator.pq.key` and remove the old one.
- **Four-validator run (`node/tests/pq_key_rotation_rehearsal.rs`).** Four in-process validators run hybrid PBFT from height 2, with the admission loop running and validator 1 holding both seeds.
  - Blocks 1 and 2 are produced first.
  - Validator 1 posts the rotation over HTTP. Every node certifies its new key from the same height `E`, and nothing else in the set changes. `E` is read from certified history, because the harness can add a block while the approvals are collected.
  - Validator 1 switches seeds without a restart. Two more blocks follow, and all nodes agree on every block.
  - Every certificate verifies against the certified set at its height.
  - Validator 1's COMMIT verifies with the old key from height 2 up to `E - 1`, and only with the new key from `E`.
- **Fix found by the rehearsal: transition gossip after activation.** A hybrid transition approval carries the 4,840-character ML-DSA-44 signature, about 5.6 KB of JSON. The `creg/v1/admission-transitions` topic limit was 4 KiB, so every approval was dropped after `H`: no admission or key update could have been certified over gossip once hybrid signatures were active. The limit is now 16 KiB (`MAX_TRANSITION_GOSSIP_BYTES`), with a test that a hybrid approval exceeds the old limit and fits the new one. Nodes on older builds still drop these approvals, which is one more reason R7 needs this build on every node before activation.
- **Known limits.**
  - Rotating back to a key this validator used before re-enables the earlier rotation statement from that key. The CLI always generates a fresh seed.
  - The rotation does not expire: it applies whenever the certified key equals the statement's previous key.

### 10.8 Increment 5a result (2026-11-29)

Maintainer decisions for Increment 5 (2026-11-29): three PRs (5a, 5b, 5c); a dual-signed rollout for the chain-spec key (decision 5, built in 5b); a signed sunset field scheduled later for publishers (decision 3, built in 5c).

5a moves the validator signatures made outside PBFT rounds onto the height rule. Nothing changes on a chain without `H`: classical evidence and certificates keep their bytes, ids and digests.

- **Equivocation evidence version 2 (`consensus/src/slashing_relay.rs`).**
  - `SignedVote` gains optional `pq_pubkey_hex` and `pq_signature_hex`, and `EquivocationEvidence` the accused's `pq_pubkey_hex`, all omitted when absent. Version 1 is classical; version 2 (`HYBRID_EVIDENCE_VERSION`) holds two hybrid votes over `M'` and the accused ML-DSA-44 key. `verify()` requires both votes to use the version's scheme and to name the same keys, so a version 1 file cannot be mixed with one hybrid vote.
  - `verify_at(H)` adds the height rule: version 1 below `H`, version 2 from it. A classical vote at a hybrid height is one no honest validator signs, so only a forger of the Ed25519 key could produce that evidence, and it is refused.
  - The evidence id and slash reason keep their form (`equivocation:v2:<phase>:<id>`). The id hashes the Ed25519 key, so it is the same on every observer. Detection compares block hashes, so hedged re-signing is never a conflict.
  - `EquivocationDetector` takes the activation height (`set_hybrid_activation_height`), checks each vote under the scheme for its header's height, and imports only evidence that passes `verify_at`.
- **Detection in the node.** `observe_vote_for_equivocation` no longer skips hybrid votes. It takes the signer's ML-DSA-44 key from the runtime validator set the vote was admitted against. `EquivocationMonitor::from_env` takes the signed activation height, and files reloaded at start are re-checked under it.
- **Verifying evidence (`creg evidence verify-equivocation <file|id>`).** Evidence proves that the keys it names signed two conflicting blocks; it cannot prove those are the accused's keys. The command checks that too: it loads the signed spec, authenticates the validator-set history (`--history <file>` or the node's `/v1/public/validator-set-transitions`) with `AuthorityTimeline`, and requires the accused to be active at the evidence height with exactly the certified Ed25519 key and, for version 2, the certified ML-DSA-44 key. Without that check, a quantum attacker who recovers a validator's Ed25519 key could frame it with an ML-DSA-44 key of their own. The node needs no such check for its own monitor, because it takes the key from its certified set.
- **CR-07 namespace-authority certificates (`common/src/ownership.rs`).**
  - `NamespaceAuthoritySignature` gains an optional `pq_signature`. The statement's `anchor_height` decides the scheme: certificates anchored at or above `H` need both halves, checked against the ML-DSA-44 key that the anchor's authenticated set holds for each signer (the set hash commits to `pq_pubkey`). Below `H`, an ML-DSA-44 half is refused.
  - `validate_quorum_against_hash` (and `validate_quorum_against`) now take the activation height, so every caller states the rule; the node's block validation passes the signed spec's height.
  - The certificate digest appends `:<pq_signature>` to a hybrid signer line and leaves classical lines unchanged, so existing digests, and the lifecycle signatures over them, are unchanged. Because ML-DSA-44 signing is hedged, two certificates assembled from separate attestation rounds for one statement have different digests; a controller's lifecycle signature names the exact certificate it uses.
  - The attestation endpoint signs with `ValidatorSigningKeys::sign_at` at the anchor height instead of decoding the Ed25519 seed itself. From `H` it refuses (503) when its ML-DSA-44 key is not the one the anchor set certifies, for example when a rotation took effect after the anchor; the client retries with a fresher anchor.
- **Threshold-decryption shares are not converted.** `DecryptionShareGossip` (`node/src/gossip.rs`) is declared but nothing builds, sends or receives it, and the node refuses shielded publishes and decryption when `feature_flags.threshold_encryption` is on (`package_admission.rs`, `validator_pipeline.rs`). R7 runs with the flag off. Hybrid shares belong with the change that wires share collection, so they are signed under the height rule from their first use.
- **Found while testing 5a: a transition race on `main`.** `pq_key_rotation_rehearsal` (4c) fails intermittently: 4 of 4 runs on the 5a branch and 1 of 6 on `main` (33cacc9), with no 5a code on the path. A key update is certified for `tip + 1` and installed once `validate_transition_at_tip` sees tip `E - 1`, but the PBFT round for `E` may already be running under the old set. Nodes that install first reject the proposal ("commits to the wrong validator set") and the rotated validator's old-key votes, so the round waits for a view change. In one run block `E` finalized anyway with an old-key COMMIT that does not verify against the certified set at `E`. Admission transitions use the same rule. This must be fixed before R7 certifies a key update or an admission while blocks are being produced. Fixed by the transition fence (section 10.9).
- **Tests.** Consensus: hybrid double votes become version 2 evidence under the height rule; a vote in the wrong scheme for its height is refused; classical evidence keeps its version 1 bytes. Node: the monitor detects hybrid double votes, saves them, and reloads them only under the same rule. CLI: classical and hybrid evidence verify against certified keys; evidence signed with a forger's ML-DSA-44 key, a stranger's Ed25519 key or an unknown id is refused; classical evidence at a hybrid height is refused. Common: a hybrid certificate verifies from `H` and survives a JSON round trip with the same digest; it is refused below `H`, a classical certificate is refused from `H`, a stripped Ed25519 half and a forged ML-DSA-44 half fail, and the digest changes with the ML-DSA-44 half.

### 10.9 Transition fence (2026-11-29)

This fixes the transition race found while testing 5a (section 10.8), for admissions and ML-DSA-44 key updates alike. A transition certified for `E = tip + 1` must not take effect at a height whose PBFT round already runs under the current set. Conversely, no block at `E` may be committed under the current set once the transition is certified. Local timing cannot decide this, because each node installs the certificate at its own moment. So the decision is tied to the approvals.

- **Rules (`consensus::pbft::PbftEngine`, `node::consensus_admission::fence_before_transition_approval`).**
  - A validator approves a transition for `E` only while it has no open round at `E` under another set and holds no value prepared there, in memory or in its durable PBFT journal. In other words, it has not voted at `E` in the current view.
  - Before signing, it fences `E` for the approved set, under the node state lock so no round can start in between. From then on it neither proposes, accepts a proposal, nor COMMITs at `E` under another set. It waits for the certificate.
  - The fence is held by the persisted per-height signing record and restored at startup before P2P and block production start.
- **Why this is safe.** Certifying the transition takes `2f+1` approvals, so at most `2f` validators can still vote at `E` under the current set, one short of a quorum. In the other direction, a value prepared under the current set means `2f+1` validators voted before approving, which leaves at most `2f` possible approvers. A later view does not reopen the height: a value committed in some view is carried in every later certified view, and the approval rule refuses a certified view that carries a prepared value.
- **Installing the certificate.** `refresh_runtime_validator_set_from_certified_history`, which every install path calls (admission tick, key-update tick, gossip, the transition API, sync), ends any open round at `E` under another set. Such a round started on a node that had not approved yet, and it can no longer finish. That node follows the certified set from the next view. The engine and the journal still refuse a second vote in the view it already voted in.
- **Approvals signed outside the node (2027-01-01).** `creg validator transition sign` takes no fence, so a certificate made with it can name a height whose block is already being committed. The R9.1 binary rehearsal hit this: one node installed the transition after signing COMMIT for block `E`, and the others recorded it after committing `E`, which left that block without the set that verifies it. Every install path (API, gossip, sync) now refuses a transition when the block at `E` is committed here under another set, or when this validator signed COMMIT for such a block; it can accept no other block at `E` anyway. They also refuse it while this validator holds a block for `E` that a quorum PREPARED under another set, because others may already have committed it. That refusal ends when a peer serves block `E` with a commit quorum of the new set (sync), and it does not apply to a validator that approved the transition. With approvals made by the nodes, at most `f` validators can hold such a block, so the others can still go on. Recording the transition and ending the open rounds happen under one state lock. If the node then cannot switch to the new set, it fences the height, so it does not vote there under the old one, and reports a failure instead of passing the transition on. A node that restarts after it recorded the transition and before it stored block `E` drops the PREPARED value and the view-change votes that it had recorded for `E` under the replaced set, as the running node does. A validator that has voted PREPARE but has not seen a quorum of these votes can still follow the certificate while the others commit the block, so the operator must still certify on a quiet chain (`docs/operations/VALIDATOR_SET_TRANSITION_RUNBOOK.md`).
- **Liveness.** When a proposer that has not approved yet opens `E` under the current set, the approvers ignore the proposal (gossip `Ignore`, no penalty to the peer). The validators that voted for it approve once a certified view change ends that view, and the transition then certifies. The cost is a view change (about 30 s each; at worst one per view until a validator that approved leads), not a stall and not a conflicting block. If too few validators approve to certify the transition, the rest can still commit `E` under the current set; the approvers then sync that block and release their fences.
- **Tests.**
  - Consensus:
    - a fenced height starts no round under another set and does start one under the approved set;
    - a validator with an open round under the current set fences only after a certified view change ends that view;
    - a prepared value under the current set blocks the fence even after its round ends;
    - installing a transition ends rounds under the superseded set but allows no second vote in the same view.
  - Node:
    - the key-update tick does not approve while the round for `E` runs under the current set, and approves after the view change;
    - an approving validator starts no round at `E` until the update is certified, and then starts one under the certified set;
    - a validator that did not approve ends its old-set round when the certificate installs;
    - the fence survives a restart;
    - a fenced proposer does not propose under the current set.

### 10.10 Increment 5b result (2026-11-29)

5b moves the trust roots that verifiers pin: the chain spec, the transparency log and its witnesses, and weak-subjectivity checkpoints. Nothing changes until a key is generated and pinned: no hybrid key exists, and the spec, the log and existing checkpoints keep their bytes.

- **Chain spec: dual-signed rollout (decision 5).**
  - The spec keeps its Ed25519 `.sig`, and `signing.signature_algorithm` stays `ed25519`. A second signature over the same message (`creg-chain-spec-v1|<JCS spec>`) by a hybrid key is published next to it as `.hybrid.sig` (`ChainSpec::verify_hybrid_signature`, `sign_hybrid`, `hybrid_spec_signature_location`).
  - The spec names neither the hybrid key nor its signature, so its signed bytes are unchanged. A binary built before the hybrid key existed keeps verifying `.sig` alone instead of refusing the spec.
  - Binaries pin the hybrid key at build time as `CREG_SPEC_HYBRID_SIGNING_PUBKEY` (1,344 bytes; `build.rs` checks it, and empty means not pinned). A node or resolver built with the pin requires both signatures and refuses to start or verify without a valid `.hybrid.sig`. The node caches it separately (`chain-spec.cached.json.hybrid.sig`), and `CREG_SPEC_HYBRID_SIGNATURE_URL` and `CREG_CHAIN_SPEC_HYBRID_SIG_PATH` override where it is read.
  - The hybrid key must be generated independently of the Ed25519 spec key. Verification refuses a hybrid key whose Ed25519 half is the spec's Ed25519 key.
  - `creg keygen spec-signer --scheme hybrid` creates the key in the recorded ceremony (`docs/CHAIN_SPEC_HYBRID_KEY_CEREMONY.md`). `creg chain-spec sign-hybrid` writes `.hybrid.sig` (never overwriting) and prints the key to pin. `creg chain-spec validate` checks `.hybrid.sig` when present, and `--require-hybrid-signature` requires it.
- **Transparency log and witnesses: scheme by key type.** `verify_signed_tree_head` and witness verification choose the scheme from the configured key's length: 32 bytes is Ed25519, 1,344 bytes is hybrid. The verifier pins the key, so a signer cannot choose a weaker scheme, and Ed25519 and hybrid witnesses can be mixed in one policy. The log node's `CREG_TRANSPARENCY_LOG_KEY` and `creg witness run` accept a v2 hybrid key file (`common::keyfile::signing_key_from_secret_text`) as well as the 32-byte seed.
- **Weak-subjectivity checkpoints.**
  - A node refuses to start when its configured `CREG_WEAK_SUBJECTIVITY_CHECKPOINT` does not use the scheme of its height under the signed activation height: an Ed25519-only checkpoint at or above `H`, a hybrid one below it, a mixed witness, or a malformed ML-DSA-44 half (`AuthenticatedValidatorSetSnapshot::validate_checkpoint_scheme`).
  - The node cannot always re-verify the checkpoint's signatures, because it may no longer hold the prior set. The JS publication gate does.
- **JS checkpoint verifier (`scripts/verify-weak-subjectivity-checkpoint.mjs`).**
  - The gate accepts `pq_pubkey` in validator sets and `pq_signature` in witnesses, in Rust field order. `--hybrid-activation-height H` applies the height rule: at or above `H`, every witness must be hybrid and verify against the prior set's ML-DSA-44 keys through the pinned verifier in `scripts/hybrid-verifier`; below it, or without the option, witnesses must be Ed25519-only.
  - Evidence for a scheduled chain records the height it was checked against (`hybrid_activation_height`, plus a checklist entry), and `verify-evidence --hybrid-activation-height` refuses a mismatch. Evidence for a chain without `H` keeps its previous payload exactly.
  - Fixed in passing: the gate's validator-set hash did not normalize liveness labels (`self` and `online` to `active`) or lowercase EVM addresses as `common::canonical_validator_set_hash` does, so a real node checkpoint with such labels failed the gate.
- **Not covered by 5b.** Publisher, namespace-controller, revocation and key-rotation signatures, the publisher sunset field, the explorer and the npm sidecar are Increment 5c. The weak-subjectivity evidence signer (the independent verifier identity) stays Ed25519.
- **Tests.**
  - Common:
    - the hybrid spec signature covers the same message as the Ed25519 one;
    - another key, a changed spec, a stripped or spliced half, or an Ed25519-only signature fail;
    - the two signatures are not interchangeable;
    - a hybrid key reusing the Ed25519 spec key is refused;
    - log and witness keys select their scheme;
    - a hybrid-pinned log or witness refuses Ed25519-only and stripped signatures;
    - log and witness secrets parse as an Ed25519 seed or a v2 key file;
    - a checkpoint witness's scheme follows its height.
  - CLI: `validate` checks `.hybrid.sig` against the pinned key and requires it with `--require-hybrid-signature`.
  - Node: the hybrid signature has its own cache.
  - JS:
    - the height rule;
    - Rust-parity of the validator-set hash;
    - a classical checkpoint refused at or above `H`;
    - a hybrid checkpoint verified and recorded from `H`;
    - a hybrid checkpoint below `H` refused;
    - forged, stripped, keyless and mixed witnesses refused.

### 10.11 Increment 5c result (2026-11-29)

5c lets publishers, namespace controllers and revokers sign hybrid from `H` (decision 3). Nothing changes until `H`: a hybrid signature below it is refused, and every Ed25519-only message, transaction and state record keeps its bytes.

- **Height policy (`common::publisher_signature`).**

  | Height | Accepted |
  |---|---|
  | below `H` | Ed25519 only |
  | from `H` | Ed25519 or hybrid |
  | from the sunset `S` | hybrid only |

  Each block is checked under the policy of its own height, so historical blocks keep verifying with Ed25519.
  - `S` is `consensus_upgrades.publisher_ed25519_sunset_height`: signed, outside the genesis hash, and unset.
  - The spec refuses a sunset without `H`, at or below `H`, or before CR-07 activation. From the sunset only CR-07 transactions can be published, because the legacy kinds have no hybrid form.
  - Classical verification decodes keys and signatures exactly as before (plain hex, `verify_strict`), so no historical block verifies differently.
- **Key binding.**
  - A hybrid signer names its ML-DSA-44 key. The signed message then ends with one `creg-pq-key-id-v1:<key id>` line per named key (key id as in section 3).
  - The Ed25519 half therefore covers the pairing: nobody can attach their own ML-DSA-44 key to someone else's Ed25519 signature and get it bound.
  - Once chain state binds an Ed25519 key to an ML-DSA-44 key, that key must sign hybrid with it.
- **Where it applies.**
  - **CR-07 publish (`PublishAuthorizedV1`).**
    - `publisher_pq_pubkeys` and `pq_signatures` sit next to the keyset, aligned with it: `""` marks an Ed25519-only signer, and both arrays are empty when nobody is hybrid. A signer that names a key and signs must sign hybrid.
    - One ML-DSA-44 key cannot serve two signers: after a quantum break it would count once.
    - Every signer and the EVM signature cover the same bound message.
    - The same fields are in `PublishRequest`, the gRPC `SubmitRequest` (fields 34 and 35) and admission. Admission checks the policy of the next block.
  - **Lifecycle v2.**
    - Current-controller and successor ML-DSA-44 keys and halves, both bound into the message (current first). Recovery names no current key.
    - The recovery intent binds the successor's key too, and the authority certificate's statement carries it (`next_controller_pq_pubkey`).
  - **First claims.** A claim must bind exactly the key that its certificate names, or none.
  - **RevokeV2.** `revoker_pq_pubkey` and `pq_signature` (signature version 1). They are policy-checked in the revoke API and before a proof enters the gossip outbox.
    - A validator signs its revocation of a rejected package hybrid once it holds a hybrid key, so these keep working past the sunset.
  - **Legacy kinds** (`Publish`, lifecycle v1, `RotatePublisherKey`, `Revoke`) stay Ed25519 only. They are already refused after CR-07 activation, where key rotation is a lifecycle transfer.
- **Chain state.**
  - `NamespaceControllerState.root_pq_pubkey` and `NamespaceDelegationState.delegate_pq_pubkey` are optional and omitted when unset.
  - **How a key gets bound.** A key is set:
    - by a claim or recovery that names it;
    - by a transfer or delegation whose successor names it;
    - or by the controller's or delegate's first accepted hybrid signature.

    A transfer to an Ed25519-only successor clears it.
  - **Revocations.** A revocation is checked against the key bound to its revoker, as controller or delegate of the package's namespace, whichever authority it revokes under.
  - **Not tracked.** Multisig co-signers and validator revokers have no binding.
- **Readiness.**
  - `GET /v1/public/consensus/publisher-sunset` (`creg-publisher-sunset-readiness-v1`) reports:
    - the next block's policy;
    - how many namespace controllers and live delegates have a bound key;
    - the Ed25519-only namespaces (at most 100).
  - `creg chain-spec publisher-sunset-readiness [--json] [--require-ready]` prints it.
  - Choosing and signing `S` is a later spec change. A controller without a bound key can still bind one after `S` with its first hybrid signature.
- **Clients.**
  - `creg publish` and `creg publish --offline` accept a v2 hybrid key file (`creg keygen --scheme hybrid`) for any signer under publisher authorization v4, identify it by its Ed25519 half and sign hybrid.
  - The explorer labels publish, lifecycle and revocation transactions `hybrid`, `mixed` or `Ed25519` (`signerSchemeLabel`).
  - The npm sidecar accepts an optional `challenge.next_controller_pq_pubkey` and appends its key-id line to the intent it verifies. The proof of possession is the successor's first hybrid signature on chain, so the sidecar needs no ML-DSA-44 code.
  - Changing the sidecar changes its `verifier_sha256`, so deploying it needs a new signed authority policy pin.
- **Tests.**
  - Common:
    - the policy table and its boundaries;
    - the key id matches `PublicKey::key_id()`;
    - a bound message keeps the classical message as its prefix;
    - a stripped half, a swapped ML-DSA-44 key, a bound key signing Ed25519 only, or a hybrid signature below `H` fails;
    - lifecycle hybrid halves are shape-checked, one ML-DSA-44 key cannot serve both controllers, and a swapped successor key fails;
    - the sunset field's spec rules;
    - the readiness report's counts.
  - Node:
    - RevokeV2 follows the policy on both sides of `H` and `S`, and a revoker that chain state binds to a key must sign hybrid with that key, even when it revokes as the owner.
    - `PublishAuthorizedV1` follows the policy on both sides of `H` and `S`. The first hybrid publish of a controller, a delegate or a pre-CR-07 first claimant binds its key, both in the block's effects and for later transactions in the same block; an Ed25519-only publish binds nothing. A bound signer's Ed25519-only or other-key publish fails, a controller's binding does not bind its delegate, and an existing binding is not rewritten (added 2026-11-30).
  - CLI:
    - a hybrid key file signs hybrid and verifies, while an Ed25519 keyset keeps its old message and fields;
    - a hybrid key outside v4 is refused;
    - the readiness summary.
  - JS:
    - sidecar intents with and without the successor key, and a swapped, dropped or malformed key;
    - explorer labels for every transaction kind.

Test requirements across increments: ACVP vectors; the malformed corpus; stripped-component and swapped-component rejection; an Ed25519 component over `M'` must fail as a legacy signature over `M`; height-boundary tests on both sides of `H`; certificate-size tests at the largest supported validator count; and replay of the full pre-`H` chain on the new binary.
