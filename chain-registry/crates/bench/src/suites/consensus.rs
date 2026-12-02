//! PBFT protocol costs.
//!
//! Two schemes are measured over the same round: Ed25519 (pre-ADR-017) and the
//! hybrid Ed25519 + ML-DSA-44 scheme that ADR-017 activates. That difference is
//! the number a committee needs *before* setting an activation height.
//!
//! One host plays every validator, so a round is the sum of all work the
//! protocol requires, not a network wall-clock. That is deliberate: it makes the
//! cost comparable across machines.

use crate::{Ctx, Profile};
use chrono::Utc;
use common::block::BlockSignature;
use common::crypto::SigningKey;
use common::{Block, BlockHeader, Transaction};
use consensus::pbft::{
    pbft_signature_message, verify_pbft_block_signature, verify_pbft_phase_signature, PbftConfig,
    PbftEngine,
};
use consensus::validator_set::{ValidatorInfo, ValidatorSet};
use consensus::vrf::{rank_proposers, VrfValidator};
use serde_json::json;
use std::hint::black_box;

/// Which signature scheme a validator uses for its PREPARE/COMMIT votes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SigningMode {
    /// Pre-ADR-017: Ed25519 only.
    Classical,
    /// ADR-017 from the activation height: Ed25519 + ML-DSA-44.
    Hybrid,
}

pub(crate) struct Cluster {
    pub(crate) set: ValidatorSet,
    pub(crate) keys: Vec<(String, SigningKey)>,
    pub(crate) vrf: Vec<VrfValidator>,
    /// The same identities the set holds, for verification benchmarks.
    pub(crate) infos: Vec<ValidatorInfo>,
}

pub(crate) fn cluster(size: usize) -> Cluster {
    build_cluster(size, SigningMode::Classical)
}

pub(crate) fn hybrid_cluster(size: usize) -> Cluster {
    build_cluster(size, SigningMode::Hybrid)
}

fn build_cluster(size: usize, mode: SigningMode) -> Cluster {
    let mut set = ValidatorSet::new();
    let mut keys = Vec::with_capacity(size);
    let mut vrf = Vec::with_capacity(size);
    let mut infos = Vec::with_capacity(size);

    for index in 0..size {
        let id = format!("validator-{}", index + 1);
        let key = match mode {
            SigningMode::Classical => SigningKey::from_ed25519_seed(&[index as u8 + 1; 32]),
            SigningMode::Hybrid => {
                SigningKey::hybrid_from_seeds(&[index as u8 + 1; 32], &[index as u8 + 101; 32])
            }
        };
        let public = key.public_key();
        let pubkey = hex::encode(public.ed25519_bytes());
        let pq_pubkey = match mode {
            SigningMode::Classical => None,
            SigningMode::Hybrid => public.hybrid_parts().map(|(_, pq)| hex::encode(pq)),
        };

        let info = ValidatorInfo {
            id: id.clone(),
            pubkey: pubkey.clone(),
            eth_address: Some(format!("0x{:040x}", index + 1)),
            stake: 100,
            reputation: 90,
            is_active: true,
            pq_pubkey,
        };
        set.add(info.clone());
        vrf.push(VrfValidator {
            id: id.clone(),
            pubkey,
            vrf_output: None,
            vrf_proof: None,
        });
        keys.push((id, key));
        infos.push(info);
    }

    Cluster {
        set,
        keys,
        vrf,
        infos,
    }
}

fn signature_for(
    key: &SigningKey,
    validator_id: &str,
    phase: &str,
    hash: &str,
    mode: SigningMode,
) -> BlockSignature {
    let message = pbft_signature_message(phase, hash);
    let signature = key.sign(message.as_bytes());
    let public = key.public_key();

    match mode {
        SigningMode::Classical => BlockSignature {
            validator_id: validator_id.to_string(),
            pubkey: hex::encode(public.ed25519_bytes()),
            signature: hex::encode(signature.ed25519_bytes()),
            pq_signature: None,
        },
        SigningMode::Hybrid => {
            let (ed25519, mldsa44) = signature
                .hybrid_parts()
                .expect("hybrid key produces a hybrid signature");
            BlockSignature {
                validator_id: validator_id.to_string(),
                pubkey: hex::encode(public.ed25519_bytes()),
                signature: hex::encode(ed25519),
                pq_signature: Some(hex::encode(mldsa44)),
            }
        }
    }
}

fn proposal(height: u64, prev_hash: &str, proposer: &str, set: &ValidatorSet) -> Block {
    let transactions = vec![Transaction::Revoke {
        package_canonical: format!("npm:bench-{}@1.0.0", height),
        reason: "pbft benchmark".to_string(),
        revoked_by: proposer.to_string(),
        evidence_hash: "cd".repeat(32),
    }];
    proposal_block(height, prev_hash, transactions, set, proposer)
}

/// Build a proposal for the selected proposer, with the caller's transactions.
///
/// Shared with the pipeline suite so both measure the same construction path.
pub(crate) fn proposal_block(
    height: u64,
    prev_hash: &str,
    transactions: Vec<Transaction>,
    set: &ValidatorSet,
    proposer: &str,
) -> Block {
    let root = common::merkle_root(&transactions);
    Block {
        header: BlockHeader {
            height,
            prev_hash: prev_hash.to_string(),
            merkle_root: root,
            proposer_id: proposer.to_string(),
            timestamp: Utc::now(),
            validator_set_hash: set.set_hash(),
            vrf_output: None,
            vrf_proof: None,
            view_number: 0,
            view_change_certificate: vec![],
            status_root: None,
        },
        transactions,
        pbft_signatures: vec![],
    }
}

/// The proposer the protocol selects for `prev_hash` at view 0.
pub(crate) fn selected_proposer(cluster: &Cluster, prev_hash: &str) -> String {
    rank_proposers(&cluster.vrf, prev_hash)
        .first()
        .expect("non-empty validator set")
        .clone()
}

/// Drive one full PBFT round over an already-built block.
pub(crate) fn run_block_round(
    engine: &mut PbftEngine,
    cluster: &Cluster,
    block: Block,
    mode: SigningMode,
) -> String {
    let hash = engine
        .start_round(block, cluster.set.clone())
        .expect("start round");

    for (validator_id, key) in &cluster.keys {
        let signature = signature_for(key, validator_id, "prepare", &hash, mode);
        engine
            .prepare(&hash, validator_id, signature)
            .expect("prepare accepted");
    }
    // The round finalises as soon as COMMIT quorum is reached; feeding further
    // commits into a Finalised round is a protocol error, so stop there.
    for (validator_id, key) in &cluster.keys {
        let signature = signature_for(key, validator_id, "commit", &hash, mode);
        if engine
            .commit(&hash, validator_id, signature)
            .expect("commit accepted")
        {
            break;
        }
    }

    hash
}

fn run_round(
    engine: &mut PbftEngine,
    cluster: &Cluster,
    height: u64,
    prev_hash: &str,
    mode: SigningMode,
) -> String {
    let proposer = selected_proposer(cluster, prev_hash);
    let block = proposal(height, prev_hash, &proposer, &cluster.set);
    run_block_round(engine, cluster, block, mode)
}

pub fn run(ctx: &mut Ctx) {
    let profile = ctx.profile;

    // Committee sizes follow the protocol test matrix (4/7/10 locally; the
    // larger sets only in the full profile so a commit-sized run stays quick).
    let sizes: &[usize] = match profile {
        Profile::Quick => &[4, 7, 10],
        Profile::Full => &[4, 7, 10, 50, 100],
    };
    for size in sizes {
        round(ctx, profile, *size);
        ctx.note(format!(
            "[creg-bench]   pbft round measured for {size} validators"
        ));
    }

    // Hybrid signing costs ~40x Ed25519, so fewer sizes and iterations: the
    // point is the ratio, not a second full matrix. The large committees are
    // what actually decides the activation height, so they are included.
    let hybrid_sizes: &[usize] = match profile {
        Profile::Quick => &[4],
        Profile::Full => &[4, 7, 50, 100],
    };
    for size in hybrid_sizes {
        hybrid_round(ctx, profile, *size);
        ctx.note(format!(
            "[creg-bench]   pbft hybrid round measured for {size} validators"
        ));
    }

    signature_verification(ctx, profile);
    hybrid_signature_verification(ctx, profile);
    validator_set_hash(ctx, profile);
}

fn round(ctx: &mut Ctx, profile: Profile, size: usize) {
    let cluster = cluster(size);
    let mut engine = PbftEngine::new();
    let mut height = 1u64;
    let mut prev = "00".repeat(32);

    ctx.time(
        "consensus",
        &format!("pbft_round_n{}", size),
        profile.iters(20, 100),
        profile.samples(10, 25),
        || {
            let hash = run_round(&mut engine, &cluster, height, &prev, SigningMode::Classical);
            height += 1;
            prev = hash;
        },
    );
    ctx.annotate(json!({
        "validators": size,
        "quorum": (2 * size / 3) + 1,
        "signatures_per_round": 2 * size,
        "scheme": "ed25519",
        "note": "all validators run in-process"
    }));
}

fn hybrid_round(ctx: &mut Ctx, profile: Profile, size: usize) {
    let cluster = hybrid_cluster(size);
    // Activation at height 0 makes every vote in the benchmark hybrid, which is
    // the steady state an activation height brings in.
    let config = PbftConfig {
        hybrid_activation_height: Some(0),
        ..Default::default()
    };
    let mut engine = PbftEngine::with_config(config);
    let mut height = 1u64;
    let mut prev = "00".repeat(32);

    // Cost scales linearly with committee size, so shrink the sample plan for
    // the large sets instead of letting a 100-validator round run for minutes.
    let (iters, samples) = if size >= 50 {
        (1, 3)
    } else {
        (profile.iters(3, 10), profile.samples(8, 20))
    };

    ctx.time(
        "consensus",
        &format!("pbft_round_n{}_hybrid", size),
        iters,
        samples,
        || {
            let hash = run_round(&mut engine, &cluster, height, &prev, SigningMode::Hybrid);
            height += 1;
            prev = hash;
        },
    );
    ctx.annotate(json!({
        "validators": size,
        "quorum": (2 * size / 3) + 1,
        "signatures_per_round": 2 * size,
        "scheme": "hybrid-ed25519-mldsa44-v1",
        "activation_height": 0,
        "note": "all validators run in-process"
    }));
}

fn signature_verification(ctx: &mut Ctx, profile: Profile) {
    let cluster = cluster(4);
    let (validator_id, key) = cluster.keys.first().expect("cluster has validators");
    let hash = "ab".repeat(32);
    let message = pbft_signature_message("prepare", &hash);
    let pubkey = hex::encode(key.public_key().ed25519_bytes());
    let signature = hex::encode(key.sign(message.as_bytes()).ed25519_bytes());

    ctx.time(
        "consensus",
        "pbft_verify_phase_signature",
        profile.iters(1_000, 5_000),
        profile.samples(15, 40),
        || {
            verify_pbft_phase_signature("prepare", &hash, &pubkey, &signature)
                .expect("signature must verify");
        },
    );
    ctx.annotate(json!({"phase": "prepare", "scheme": "ed25519", "validators": 4}));

    // Flip the first hex digit rather than overwriting it with "00": an
    // original signature starting with 00 would otherwise be unchanged by the
    // "forgery" and the check would test nothing.
    let mut forged = signature.clone();
    let replacement = if forged.starts_with('0') { '1' } else { '0' };
    forged.replace_range(0..1, &replacement.to_string());
    ctx.check(
        "consensus",
        "pbft_rejects_forged_signature",
        verify_pbft_phase_signature("prepare", &hash, &pubkey, &forged).is_err(),
        format!("forged signature for {} must be rejected", validator_id),
    );
}

fn hybrid_signature_verification(ctx: &mut Ctx, profile: Profile) {
    let cluster = hybrid_cluster(4);
    let validator = cluster
        .infos
        .first()
        .expect("cluster has validators")
        .clone();
    let (validator_id, key) = cluster.keys.first().expect("cluster has validators");
    let hash = "ab".repeat(32);
    let signature = signature_for(key, validator_id, "prepare", &hash, SigningMode::Hybrid);

    ctx.time(
        "consensus",
        "pbft_verify_phase_signature_hybrid",
        profile.iters(200, 1_000),
        profile.samples(10, 30),
        || {
            let outcome = verify_pbft_block_signature(
                "prepare",
                &hash,
                black_box(&validator),
                black_box(&signature),
                true,
            );
            // `verify` returns `()`, so black_box the outcome, not a unit value.
            black_box(outcome.is_ok());
        },
    );
    ctx.annotate(json!({
        "phase": "prepare",
        "scheme": "hybrid-ed25519-mldsa44-v1",
        "validators": 4
    }));

    // A modified ML-DSA-44 component must be rejected.
    let mut forged = signature.clone();
    let mut pq = forged
        .pq_signature
        .clone()
        .expect("hybrid signature has a PQ component");
    let replacement = if pq.starts_with('0') { '1' } else { '0' };
    pq.replace_range(0..1, &replacement.to_string());
    forged.pq_signature = Some(pq);
    ctx.check(
        "consensus",
        "pbft_rejects_forged_hybrid_signature",
        verify_pbft_block_signature("prepare", &hash, &validator, &forged, true).is_err(),
        "a modified ML-DSA-44 component must be rejected",
    );

    // Downgrade path: hybrid required, PQ component stripped. Accepting this
    // would silently drop post-quantum security at activation.
    let mut downgraded = signature.clone();
    downgraded.pq_signature = None;
    ctx.check(
        "consensus",
        "pbft_rejects_pq_downgrade",
        verify_pbft_block_signature("prepare", &hash, &validator, &downgraded, true).is_err(),
        "hybrid verification must not accept a stripped ML-DSA-44 component",
    );
}

fn validator_set_hash(ctx: &mut Ctx, profile: Profile) {
    let cluster = cluster(100);
    ctx.time(
        "consensus",
        "validator_set_hash_100",
        profile.iters(2_000, 10_000),
        profile.samples(15, 40),
        || {
            black_box(cluster.set.set_hash());
        },
    );
    ctx.annotate(json!({"validators": 100}));
}
