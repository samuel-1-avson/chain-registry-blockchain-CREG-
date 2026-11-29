# Weak-subjectivity checkpoint release inputs

`canonical-anchor.example.json` is a deliberately non-deployable template.
Its `REPLACE_...` values are rejected by the release gate.

An independent operator prepares three inputs:

1. the exact signed `AuthenticatedValidatorSetSnapshot` returned by the node;
2. the complete validator set active immediately before that transition, in
   the common wire shape `{"validators":[...]}` (without chain-spec metadata);
   and
3. a canonical-anchor observation based on that operator's own chain view.

The anchor's `block_height` must equal `effective_from_height - 1`.
`block_hash` and `validator_set_hash` must match the checkpoint's prior-block
and prior-set commitments. `canonical_head_height` is the independently
observed head used to enforce the explicitly selected maximum checkpoint age.
`source.evidence_sha256` binds the operator's retained raw observation (RPC
response, block export, or equivalent evidence); it is not a placeholder for
that evidence.

Run `node scripts/verify-weak-subjectivity-checkpoint.mjs --help` for the
fail-closed publication and verification commands. The output evidence embeds
the exact compact checkpoint JSON intended for
`CREG_WEAK_SUBJECTIVITY_CHECKPOINT`.

The evidence-signing key is an independent verifier identity. It must not be a
validator, node, chain-spec, or deployment key. Trust in that verifier key is
established out of band; an evidence record's embedded key is never
self-authorizing.

## Hybrid checkpoints (ADR-017)

On a chain whose signed spec schedules hybrid activation at height `H`, pass
`--hybrid-activation-height H` to both `publish` and `verify-evidence`. A
checkpoint at or above `H` must carry hybrid witness signatures (`signature`
plus `pq_signature`), verified against the ML-DSA-44 keys (`pq_pubkey`) in the
prior validator set; one below `H` must be Ed25519-only. The evidence records
the height it was checked against, and `verify-evidence` refuses a mismatch.
Hybrid verification needs the pinned JS library:
`npm ci --prefix scripts/hybrid-verifier --ignore-scripts`.

Nodes apply the same rule on their own at startup: a configured
`CREG_WEAK_SUBJECTIVITY_CHECKPOINT` whose witness scheme does not match its
height under the signed activation height stops the node.
