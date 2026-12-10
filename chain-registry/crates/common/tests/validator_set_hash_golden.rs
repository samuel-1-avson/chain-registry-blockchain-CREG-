//! Golden regression test: a chain spec must project to the exact validator-set
//! commitment the network's own headers carry.
//!
//! R9 block 2 (`6f448fefaede…`, proposed by `r9-val-4`) advertises
//! `validator_set_hash = bd3eb190…`. If this test ever fails, either the
//! canonical projection in `chain_spec.rs` changed shape, or the fixture is no
//! longer the spec that network is running — both are release-blocking.
//!
//! This exists because a CLI carrying a *stale default spec URL* verified R9
//! blocks against R7's validator set and reported an opaque
//! "Validator set hash mismatch". The projection itself was always correct;
//! nothing pinned that fact.

use common::{canonical_validator_set_hash, ChainSpec};

const R9_SPEC: &str = include_str!("vectors/r9-chain-spec-20261210.json");
/// `validator_set_hash` from R9 block 2 — read off the live chain, not derived.
const R9_BLOCK2_VALIDATOR_SET_HASH: &str =
    "bd3eb19071afa6a61dfbb95b674c7a53a80ab18b997c242915eb3f2bc699660b";

fn r9_spec() -> ChainSpec {
    serde_json::from_str(R9_SPEC).expect("R9 fixture parses as a chain spec")
}

#[test]
fn r9_spec_projects_to_the_on_chain_validator_set_hash() {
    let set = r9_spec().to_runtime_validator_set();
    assert_eq!(
        canonical_validator_set_hash(&set),
        R9_BLOCK2_VALIDATOR_SET_HASH,
        "spec-derived validator set must reproduce the header commitment"
    );
}

#[test]
fn fixture_is_actually_the_r9_network() {
    // Guards the golden test above from being silently reused for another
    // network's spec, which would make the pin meaningless.
    let spec = r9_spec();
    assert_eq!(spec.chain_id, "creg-r9-testnet-2026-12-07");
    let ids: Vec<&str> = spec
        .validator_set
        .validators
        .iter()
        .map(|v| v.id.as_str())
        .collect();
    assert_eq!(ids, ["r9-val-1", "r9-val-2", "r9-val-3", "r9-val-4"]);
}

#[test]
fn post_quantum_bindings_are_part_of_the_commitment() {
    let mut set = r9_spec().to_runtime_validator_set();
    let baseline = canonical_validator_set_hash(&set);
    assert_eq!(baseline, R9_BLOCK2_VALIDATOR_SET_HASH);

    for validator in &mut set.validators {
        assert!(
            validator.pq_pubkey.is_some(),
            "fixture must carry ML-DSA-44 keys"
        );
        validator.pq_pubkey = None;
    }
    assert_ne!(
        canonical_validator_set_hash(&set),
        baseline,
        "dropping ML-DSA-44 bindings must change the commitment — otherwise the \
         post-quantum identity is not actually covered by consensus"
    );
}

#[test]
fn different_identities_cannot_collide_with_r9() {
    // The failure operators actually hit: another network's four validators
    // hashing to the same value would make a wrong-spec verification pass.
    let mut set = r9_spec().to_runtime_validator_set();
    for validator in &mut set.validators {
        validator.id = validator.id.replace("r9-val", "validator");
    }
    assert_ne!(
        canonical_validator_set_hash(&set),
        R9_BLOCK2_VALIDATOR_SET_HASH
    );
}
