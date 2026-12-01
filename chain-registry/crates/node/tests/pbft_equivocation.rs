//! WP-7.2 (c): an equivocating validator produces verifiable evidence.

mod harness;

use common::{Block, BlockHeader, BlockSignature};
use ed25519_dalek::Signer as _;
use harness::*;

/// (c) One validator signs two conflicting headers at the same height; the
/// live node's monitor emits evidence that verifies and persists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn equivocation_evidence_is_verifiable() {
    let keys: Vec<ValidatorKeys> = (0..NODES as u8).map(validator_keys).collect();
    let bootstrap = bootstrap_for(&keys);
    let node = spawn_validator(&keys[0], &bootstrap).await;
    let health = reqwest::get(format!("{}/v1/public/health", node.http_url))
        .await
        .expect("GET public health");
    assert!(health.status().is_success(), "the node serves its API");

    let evil = keys[1].clone();
    let height = 5u64;
    let conflicting_header = |tag: &str| {
        let mut header: BlockHeader = Block::genesis().header;
        header.height = height;
        header.prev_hash = "22".repeat(32);
        header.view_number = 0;
        header.merkle_root = common::sha256_hex(tag.as_bytes());
        header
    };
    let header_a = conflicting_header("equivocation-a");
    let header_b = conflicting_header("equivocation-b");
    assert_ne!(
        consensus::slashing_relay::header_hash(&header_a),
        consensus::slashing_relay::header_hash(&header_b)
    );

    let signed_vote = |header: &BlockHeader| {
        let hash = consensus::slashing_relay::header_hash(header);
        let message = consensus::pbft::pbft_signature_message("commit", &hash);
        let signature = BlockSignature {
            validator_id: evil.id.clone(),
            pubkey: hex::encode(evil.ed.verifying_key().as_bytes()),
            signature: hex::encode(evil.ed.sign(message.as_bytes()).to_bytes()),
            pq_signature: None,
        };
        (hash, signature)
    };
    let (hash_a, vote_a) = signed_vote(&header_a);
    let (hash_b, vote_b) = signed_vote(&header_b);

    let evidence = {
        let mut state = node.state.write().await;
        let monitor = &mut state.equivocation;
        monitor.observe_header(&header_a, height);
        monitor.observe_header(&header_b, height);
        assert!(monitor
            .observe_vote(
                consensus::slashing_relay::VotePhase::Commit,
                &hash_a,
                &vote_a,
                None
            )
            .is_empty());
        let found = monitor.observe_vote(
            consensus::slashing_relay::VotePhase::Commit,
            &hash_b,
            &vote_b,
            None,
        );
        assert_eq!(found.len(), 1, "the second conflicting vote is evidence");
        found.into_iter().next().expect("one piece of evidence")
    };

    assert_eq!(evidence.validator_id, evil.id);
    assert_eq!(evidence.height, height);
    evidence.verify().expect("evidence verifies");
    let saved = node
        .data_dir
        .join(node::equivocation_monitor::EVIDENCE_DIR)
        .join(format!("{}.json", evidence.evidence_id));
    assert!(
        saved.is_file(),
        "evidence is written under the data directory"
    );

    let count = {
        let state = node.state.read().await;
        state.equivocation.evidence_count()
    };
    assert_eq!(count, 1);
}
