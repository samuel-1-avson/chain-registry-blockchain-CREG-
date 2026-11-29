# Hybrid chain-spec key ceremony (ADR-017 Increment 5b)

**Audience:** the chain-spec maintainer, plus at least one witness who records the ceremony.
**Status:** procedure only. No hybrid chain-spec key exists yet, and none may be created by automation, CI, or an assistant.

The chain spec keeps its Ed25519 signature (`chain-spec.json.sig`). This ceremony adds a second, independent signature over the same spec bytes with a hybrid Ed25519 + ML-DSA-44 key, published as `chain-spec.json.hybrid.sig`. Binaries built with the hybrid public key pinned (`CREG_SPEC_HYBRID_SIGNING_PUBKEY`) require both signatures. Binaries built before the pin keep verifying `.sig` alone, because the spec itself does not change. See ADR-017 section 10.10.

## What the ceremony produces

| Output | Secret? | Where it goes |
|---|---|---|
| `spec-signer.hybrid.key` (v2 key file, encrypted) | **Yes** | The maintainer's offline machine and its sealed backup. Never in git, CI, chat or a ticket. |
| The hybrid public key (1,344 bytes, 2,688 hex characters) | No | Release build configuration (`CREG_SPEC_HYBRID_SIGNING_PUBKEY`) and the ceremony record. |
| `chain-spec.json.hybrid.sig` | No | Published next to `chain-spec.json.sig`. |
| Ceremony record (date, machine, CLI version and checksum, key id, public key, attendees) | No | `docs/testnet-heal-evidence/<date>-spec-hybrid-key-ceremony/README.md` |

## Before the ceremony

1. Pick an offline machine that does not hold the Ed25519 spec key, a validator key, or any log or witness key. The two spec keys must not share a host, so that compromising one machine does not yield both signatures.
2. Build or download the `creg` CLI from a reviewed release. Record its version and SHA-256 checksum.
3. Get the exact `chain-spec.json` to sign. It must already carry its final bytes, including its Ed25519 `.sig`, and must pass `creg chain-spec validate --require-signature`.

## Ceremony

1. **Generate the key** on the offline machine, outside any git checkout. The CLI refuses paths inside a worktree.

   ```bash
   creg keygen spec-signer --scheme hybrid
   ```

   Enter a strong passphrase; the key file is encrypted with `CREG-ENC-V1` (AES-256-GCM). The two seeds are drawn independently from the OS RNG. Record the printed key id and the hybrid public key.

2. **Sign the spec.**

   ```bash
   creg chain-spec sign-hybrid chain-spec.json --key-path ~/.creg/spec-signer.hybrid.key
   ```

   The command refuses a key that is not hybrid, and a hybrid key whose Ed25519 half equals the spec's Ed25519 key. It writes `chain-spec.json.hybrid.sig` (it never overwrites a file), verifies the signature, and prints the public key to pin.

3. **Verify independently** on a second machine with the published files only:

   ```bash
   creg chain-spec validate chain-spec.json --require-signature \
     --require-hybrid-signature --hybrid-pubkey <hybrid public key>
   ```

4. **Back up the key file** to sealed offline storage. Then remove any copy that is not the primary or the backup. Write down where both are kept.

## Rollout

1. Publish `chain-spec.json.hybrid.sig` next to `chain-spec.json.sig`. The node, the resolver and the CLI derive its URL by replacing the trailing `.sig` of the Ed25519 signature's location with `.hybrid.sig`. `CREG_SPEC_HYBRID_SIGNATURE_URL` (node) or `CREG_CHAIN_SPEC_HYBRID_SIG_PATH` (node and resolver) can point elsewhere.
2. Build `creg-node` and the resolver with both pins:

   ```bash
   CREG_SPEC_SIGNING_PUBKEY=<ed25519 spec key> \
   CREG_SPEC_HYBRID_SIGNING_PUBKEY=<hybrid spec key> \
   cargo build --release -p chain-registry-node -p resolver
   ```

   `build.rs` rejects a hybrid pin that is not exactly 1,344 bytes of hex. An empty value means "not pinned".
3. Roll the new binaries out through the observer canary first. A node built with the hybrid pin refuses to start if `.hybrid.sig` is missing or invalid, so publish the signature before the first restart.
4. Every later spec is signed twice, with the Ed25519 key (`sign_chain_spec`) and the hybrid key (`creg chain-spec sign-hybrid`), before it is published.

## Never

- Generate, copy or hold the hybrid spec key on a CI runner, a shared server, or an assistant's machine.
- Reuse the Ed25519 spec key's seed as the hybrid key's Ed25519 half. The CLI refuses it, and it would remove the point of having two signatures.
- Commit `*.key` files, passphrases or seed hex.
- Publish binaries with the hybrid pin before `.hybrid.sig` is reachable.
