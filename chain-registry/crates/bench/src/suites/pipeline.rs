//! End-to-end block pipeline: assemble a 1,000-transaction block, compute its
//! Merkle root and hash, and drive it through a full 4-validator PBFT round.
//!
//! This is the shape of any "N TPS" claim: everything between a batch of
//! transactions arriving and the block being finalised, minus networking,
//! mempool admission and disk. Recording it with samples and variance is the
//! difference between a measurement and a headline.

use crate::suites::{chain, consensus};
use crate::Ctx;
use ::consensus::pbft::PbftEngine;
use common::Transaction;
use serde_json::json;

const TRANSACTIONS: usize = 1_000;
const VALIDATORS: usize = 4;

pub fn run(ctx: &mut Ctx) {
    let profile = ctx.profile;
    let cluster = consensus::cluster(VALIDATORS);
    let mut engine = PbftEngine::new();
    let transactions: Vec<Transaction> = (0..TRANSACTIONS).map(chain::sample_transaction).collect();
    let mut height = 1u64;
    let mut prev = "00".repeat(32);

    let stats = ctx.time(
        "pipeline",
        "block_pipeline_1000_tx",
        profile.iters(5, 20),
        profile.samples(10, 25),
        || {
            let proposer = consensus::selected_proposer(&cluster, &prev);
            let block = consensus::proposal_block(
                height,
                &prev,
                transactions.clone(),
                &cluster.set,
                &proposer,
            );
            let hash = consensus::run_block_round(
                &mut engine,
                &cluster,
                block,
                consensus::SigningMode::Classical,
            );
            height += 1;
            prev = hash;
        },
    );
    ctx.annotate(json!({
        "transactions": TRANSACTIONS,
        "validators": VALIDATORS,
        "scope": "block assembly + merkle root + block hash + full pbft round, in-process",
        "excluded": ["networking", "disk persistence", "mempool admission"]
    }));

    // Throughput derived from the measured per-block time: how many of these
    // blocks would fit in a second if produced back-to-back.
    let per_second = TRANSACTIONS as f64 / (stats.mean / 1e9);
    ctx.scalar(
        "pipeline",
        "block_pipeline_tps",
        "tx/s",
        per_second,
        json!({
            "transactions_per_block": TRANSACTIONS,
            "validators": VALIDATORS,
            "derived_from": "block_pipeline_1000_tx",
            "note": "throughput, not latency: 1000 / mean block time"
        }),
    );
}
