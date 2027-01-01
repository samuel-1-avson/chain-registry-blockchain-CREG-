//! WP-7.2 (b): a 2/2 split never finalizes; after healing, one history.

mod harness;

use harness::*;
use std::time::Duration;

/// (b) Two disjoint pairs never finalize; after healing, one history.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_two_two_split_never_finalizes_and_heals_into_one_history() {
    // Buffered work left by another scenario in this process would arm the
    // stall driver before this test stages its own; start from zero.
    node::finalized_tx::sync_pending_buffer_depth(0);
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,consensus::pbft=info")
        .try_init();

    let keys: Vec<ValidatorKeys> = (0..NODES as u8).map(validator_keys).collect();
    let bootstrap = bootstrap_for(&keys);
    let mut nodes: Vec<NodeHarness> = Vec::new();
    for validator in &keys {
        nodes.push(spawn_validator(validator, &bootstrap).await);
    }

    // Two islands: {0, 1} and {2, 3}.
    dial_all(&nodes[0], &[&nodes[1]]).await;
    dial_all(&nodes[2], &[&nodes[3]]).await;
    wait_for_peers(&[&nodes[0], &nodes[1]], 1, Duration::from_secs(20)).await;
    wait_for_peers(&[&nodes[2], &nodes[3]], 1, Duration::from_secs(20)).await;

    let signers: Vec<&ValidatorKeys> = keys.iter().collect();
    let tx = signed_publish_tx("partition-split", &signers);
    for node in &nodes {
        node.tx_sender.send(tx.clone()).await.unwrap();
    }

    // No side reaches the 2f+1 = 3 quorum, so no height finalizes.
    tokio::time::sleep(Duration::from_secs(8)).await;
    for node in &nodes {
        assert_eq!(
            node.state.read().await.chain.tip_height().unwrap_or(0),
            0,
            "a 2/2 split must not finalize"
        );
    }

    // Heal: join the two islands into a full mesh. Each link is dialed from
    // one side only. Nodes dial from their listening port, so two crossing
    // dials share one port pair; when both fail, Windows keeps that pair busy
    // (error 10048) for longer than this test waits.
    for left in [0usize, 1] {
        dial_all(&nodes[left], &[&nodes[2], &nodes[3]]).await;
    }
    let refs: Vec<&NodeHarness> = nodes.iter().collect();
    wait_for_peers(&refs, NODES - 1, Duration::from_secs(30)).await;

    // Each island may hold a view-0 PREPARE lock for a conflicting value, so
    // the first healed round cannot form a quorum on its own. A certified view
    // change is the protocol's way out; the test drives the same vote exchange
    // deterministically instead of racing the timeout driver.
    let genesis_hash = nodes[0]
        .state
        .read()
        .await
        .chain
        .get_block_by_height(0)
        .unwrap()
        .expect("genesis present")
        .hash();
    let view = certify_view_change(&refs, 1, &genesis_hash).await;
    assert_eq!(view, 1, "the four votes certify view 1");

    // Finality resumes and every node ends on one history.
    wait_for_height_feeding(&refs, 1, &signers, Duration::from_secs(60)).await;
    let block1 = block_at(&refs, 1).await;
    assert!(
        block1.header.view_change_certificate.len() >= QUORUM,
        "the first healed block carries a 2f+1 view-change certificate"
    );
    drive_to(&refs, 2, 2, &signers).await;

    for height in 1..=2 {
        let reference = block_at(&refs, height).await;
        assert_eq!(reference.header.height, height);
        for node in &nodes {
            let node_block = node
                .state
                .read()
                .await
                .chain
                .get_block_by_height(height)
                .unwrap()
                .expect("healed node has the block");
            assert_eq!(
                node_block.hash(),
                reference.hash(),
                "one history at height {height}"
            );
        }
    }
}
