//! WP-7.2 (a): the height-1 proposer is isolated; the rest certify a view change.

mod harness;

use common::Block;
use harness::*;
use std::time::Duration;

/// (a) The height-1 proposer is isolated from genesis; the other three must
/// certify a view change and finalize the height in the certified view.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn certified_view_change_when_the_primary_is_isolated() {
    // Buffered work left by another scenario in this process would arm the
    // stall driver before this test stages its own; start from zero.
    node::finalized_tx::sync_pending_buffer_depth(0);
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,consensus::pbft=info")
        .try_init();

    let keys: Vec<ValidatorKeys> = (0..NODES as u8).map(validator_keys).collect();
    let bootstrap = bootstrap_for(&keys);
    let genesis_hash = Block::genesis().hash();

    // Nobody can propose height 1 unless it is rank 0 for the genesis parent,
    // so isolating that validator guarantees the stall the test needs.
    let ranking = proposer_ranking(&keys, &genesis_hash);
    let primary = ranking[0].clone();
    let mut nodes: Vec<NodeHarness> = Vec::new();
    for validator in &keys {
        nodes.push(spawn_validator(validator, &bootstrap).await);
    }
    let primary_index = {
        let mut found = None;
        for (index, node) in nodes.iter().enumerate() {
            if node.state.read().await.config.node_id == primary {
                found = Some(index);
                break;
            }
        }
        found.expect("the computed primary is one of the validators")
    };

    // The primary is never dialed: it is a live process with no network.
    let live_indices: Vec<usize> = (0..nodes.len()).filter(|i| *i != primary_index).collect();
    for (position, left) in live_indices.iter().enumerate() {
        for right in live_indices.iter().skip(position + 1) {
            dial_all(&nodes[*left], &[&nodes[*right]]).await;
        }
    }
    let live: Vec<&NodeHarness> = live_indices.iter().map(|i| &nodes[*i]).collect();
    wait_for_peers(&live, NODES - 2, Duration::from_secs(30)).await;

    let signers: Vec<&ValidatorKeys> = keys.iter().collect();
    let view = certify_view_change(&live, 1, &genesis_hash).await;
    assert_eq!(view, 1, "the three votes certify view 1");

    wait_for_height_feeding(&live, 1, &signers, Duration::from_secs(60)).await;

    let block1 = block_at(&live, 1).await;
    assert_eq!(block1.header.height, 1);
    assert_eq!(block1.header.prev_hash, genesis_hash);
    assert_eq!(
        block1.header.view_number, view,
        "the block is proposed in the certified view"
    );
    assert!(
        block1.header.view_change_certificate.len() >= QUORUM,
        "the header carries a 2f+1 view-change certificate, saw {} votes",
        block1.header.view_change_certificate.len()
    );
    assert_eq!(
        block1.header.proposer_id, ranking[1],
        "the certified view rotates to the next deterministic proposer"
    );

    // Finality resumes. The next height has a fresh seed, so the isolated
    // validator is rank 0 again only for some seeds: force a certified view
    // exactly then. Forcing one when the isolated validator is rank 1+ would
    // hand the proposal to the offline node.
    let ranking2 = proposer_ranking(&keys, &block1.hash());
    if ranking2[0] == primary {
        let next_view = certify_view_change(&live, 2, &block1.hash()).await;
        assert_eq!(next_view, 1);
    }
    wait_for_height_feeding(&live, 2, &signers, Duration::from_secs(60)).await;

    // The isolated validator never finalized anything.
    let isolated_tip = nodes[primary_index]
        .state
        .read()
        .await
        .chain
        .tip_height()
        .unwrap_or(0);
    assert_eq!(
        isolated_tip, 0,
        "the isolated primary cannot finalize without its peers"
    );
}
