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

use crate::{Ctx, Profile};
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

fn block(height: u64, prev_hash: &str, publisher: &str) -> Block {
    let transactions: Vec<Transaction> = (0..TRANSACTIONS)
        .map(|index| Transaction::Publish(record(index, publisher)))
        .collect();
    Block {
        header: BlockHeader {
            height,
            prev_hash: prev_hash.to_string(),
            merkle_root: common::merkle_root(&transactions),
            proposer_id: "bench-validator".to_string(),
            timestamp: Utc::now(),
            validator_set_hash: "00".repeat(32),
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

pub fn run(ctx: &mut Ctx) {
    let profile = ctx.profile;
    let dir = std::env::temp_dir().join(format!("creg-bench-import-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("bench temp dir");
    let chain = ChainStore::open(&dir).expect("open chain store");
    let config = NamespaceConsensusConfig::default();

    let mut template = block(1, &"00".repeat(32), "0xbenchpublisher");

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

    // `insert_block` refuses a second canonical block at the same height, so the
    // loop walks the chain forward one height per iteration instead of
    // re-inserting a fixed block — otherwise the metric would measure an
    // idempotence check, not a write.
    let height = Cell::new(0u64);
    let prev_hash = RefCell::new("00".repeat(32));
    ctx.time(
        "import",
        "block_store_1000_tx",
        profile.iters(4, 12),
        profile.samples(4, 6),
        || {
            let next = height.get() + 1;
            height.set(next);
            template.header.height = next;
            template.header.prev_hash = prev_hash.borrow().clone();
            chain
                .insert_block(black_box(&template))
                .expect("insert block");
            *prev_hash.borrow_mut() = template.hash();
        },
    );
    ctx.annotate(json!({
        "transactions": TRANSACTIONS,
        "note": "RocksDB write plus the two serde_json serialisations insert_block performs"
    }));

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
