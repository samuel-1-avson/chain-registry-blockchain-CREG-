//! Block import through the real `ChainStore`.
//!
//! The chain suite measures decode in isolation; this suite prices the two
//! stages around it — consensus validation and the storage write — against a
//! live RocksDB store, so "how long does importing a block take" has an answer
//! made of measured parts rather than a sum of guesses.
//!
//! Blocks carry legacy `Publish` records with the default (pre-activation)
//! namespace config, which is the cheapest validation path. Anything more
//! expensive (authorized publishes, hybrid signatures) is measured per
//! primitive elsewhere, and the annotation says so.

use crate::Ctx;
use chrono::Utc;
use common::{sha256_hex, Block, BlockHeader, ChainRecord, PackageId, Transaction};
use node::chain_store::ChainStore;
use node::namespace_consensus::{validate_block, NamespaceConsensusConfig};
use serde_json::json;
use std::cell::{Cell, RefCell};
use std::hint::black_box;

const TRANSACTIONS: usize = 1_000;

fn record(index: usize, publisher: &str) -> ChainRecord {
    ChainRecord {
        id: PackageId::new("npm", format!("bench-import-{}", index), "1.0.0"),
        content_hash: sha256_hex(format!("bench-import-{}-content", index).as_bytes()),
        ipfs_cid: format!("bafybenchimport{:08}", index),
        publisher_pubkey: publisher.to_string(),
        published_at: Utc::now(),
        ..Default::default()
    }
}

fn block_with(height: u64, prev_hash: &str, publisher: &str, transactions: usize) -> Block {
    let body: Vec<Transaction> = (0..transactions)
        .map(|index| Transaction::Publish(record(index, publisher)))
        .collect();
    Block {
        header: BlockHeader {
            height,
            prev_hash: prev_hash.to_string(),
            merkle_root: common::merkle_root(&body),
            proposer_id: "bench-validator".to_string(),
            timestamp: Utc::now(),
            validator_set_hash: "00".repeat(32),
            vrf_output: None,
            vrf_proof: None,
            view_number: 0,
            view_change_certificate: vec![],
            status_root: None,
        },
        transactions: body,
        pbft_signatures: vec![],
    }
}

fn block(height: u64, prev_hash: &str, publisher: &str) -> Block {
    block_with(height, prev_hash, publisher, TRANSACTIONS)
}

/// Walk the chain forward one height per iteration and record the insert cost.
///
/// `insert_block` refuses a second canonical block at the same height, so each
/// iteration appends a new height instead of re-inserting a fixed block;
/// otherwise the metric would measure an idempotence check, not a write.
#[allow(clippy::too_many_arguments)]
fn store_metric(
    ctx: &mut Ctx,
    chain: &ChainStore,
    name: &str,
    transactions: usize,
    iters: u64,
    samples: usize,
    height: &Cell<u64>,
    prev_hash: &RefCell<String>,
    base_time: chrono::DateTime<Utc>,
) {
    let mut template = block_with(1, &"00".repeat(32), "0xbenchpublisher", transactions);
    ctx.time("import", name, iters, samples, || {
        let next = height.get() + 1;
        height.set(next);
        template.header.height = next;
        template.header.prev_hash = prev_hash.borrow().clone();
        // Storage enforces "timestamp strictly later than the canonical parent",
        // and successive inserts happen in microseconds, so advance one second
        // per height rather than calling Utc::now() and hoping the clock ticked.
        template.header.timestamp = base_time + chrono::Duration::seconds(next as i64);
        chain
            .insert_block(black_box(&template))
            .expect("insert block");
        *prev_hash.borrow_mut() = template.hash();
    });
    ctx.annotate(json!({
        "transactions": transactions,
        "note": "insert_block re-validates the block, does per-transaction index work, then writes with sync=true (fsync)"
    }));
}

pub fn run(ctx: &mut Ctx) {
    let profile = ctx.profile;
    let dir = std::env::temp_dir().join(format!("creg-bench-import-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("bench temp dir");
    let chain = ChainStore::open(&dir).expect("open chain store");
    let config = NamespaceConsensusConfig::default();

    // A fresh store already carries a canonical genesis block, and every insert
    // must descend from it: linking to the zero hash is rejected with "block 1
    // does not descend from canonical parent 0".
    let genesis = chain
        .get_block_by_height(0)
        .expect("genesis lookup")
        .expect("chain store has a canonical genesis block");
    let genesis_hash = genesis.hash();

    let template = block(1, &genesis_hash, "0xbenchpublisher");
    ctx.time(
        "import",
        "block_validate_1000_tx",
        profile.iters(3, 10),
        profile.samples(5, 10),
        || {
            black_box(
                validate_block(&chain, black_box(&template), &config).expect("block validates"),
            );
        },
    );
    ctx.annotate(json!({
        "transactions": TRANSACTIONS,
        "note": "legacy Publish records under the default (pre-activation) config: body and transition checks only"
    }));

    let height = Cell::new(0u64);
    let prev_hash = RefCell::new(genesis_hash);
    let base_time = Utc::now();
    store_metric(
        ctx,
        &chain,
        "block_store_1000_tx",
        TRANSACTIONS,
        profile.iters(4, 12),
        profile.samples(4, 6),
        &height,
        &prev_hash,
        base_time,
    );
    // Fixed-cost probe: the same path with 10x fewer transactions. If this costs
    // about as much as the 1,000-tx insert, the durability barrier dominates and
    // per-transaction indexing does not.
    store_metric(
        ctx,
        &chain,
        "block_store_100_tx",
        100,
        profile.iters(10, 30),
        profile.samples(8, 15),
        &height,
        &prev_hash,
        base_time,
    );

    let tip = height.get();
    let stored = chain
        .get_block_by_height(tip)
        .expect("height lookup")
        .is_some();
    ctx.check(
        "import",
        "stored_block_reads_back",
        stored,
        format!("block at height {tip} must be retrievable after insert"),
    );

    drop(chain);
    let _ = std::fs::remove_dir_all(&dir);
}
