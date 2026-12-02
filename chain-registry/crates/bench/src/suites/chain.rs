//! Chain-shaped work: transaction hashing/encoding, block hashing and
//! encoding, Merkle construction and inclusion proofs.
//!
//! These are the costs paid per block and per transaction, so they are the
//! numbers that decide block time under load.

use crate::{Ctx, Profile};
use chrono::Utc;
use common::crypto::SigningKey;
use common::publisher_signature::{
    verify_publisher_signature, PublisherSignature, PublisherSignaturePolicy,
};
use common::test_support::merkle_proof::{
    build_merkle_tree, generate_inclusion_proof, verify_merkle_path,
};
use common::{transaction_hash, Block, BlockHeader, Transaction};
use serde_json::json;
use std::hint::black_box;

pub(crate) fn sample_transaction(index: usize) -> Transaction {
    Transaction::Revoke {
        package_canonical: format!("npm:bench-package-{}@1.0.{}", index, index % 10),
        reason: "benchmark".to_string(),
        revoked_by: "bench-validator".to_string(),
        evidence_hash: "ab".repeat(32),
    }
}

fn sample_block(transactions: Vec<Transaction>) -> Block {
    let root = common::merkle_root(&transactions);
    Block {
        header: BlockHeader {
            height: 1,
            prev_hash: "00".repeat(32),
            merkle_root: root,
            proposer_id: "bench-validator".to_string(),
            timestamp: Utc::now(),
            validator_set_hash: "11".repeat(32),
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
    transactions(ctx, profile);
    blocks(ctx, profile);
    import_costs(ctx, profile);
    insert_components(ctx, profile);
    merkle(ctx, profile);
    chain_replay(ctx, profile);
}

/// Price the work `ChainStore::insert_block` does per transaction and per block,
/// so the import number can be decomposed instead of guessed at.
fn insert_components(ctx: &mut Ctx, profile: Profile) {
    let record = common::ChainRecord {
        id: common::PackageId::new("npm", "bench-insert-component", "1.0.0"),
        content_hash: "ab".repeat(32),
        ipfs_cid: "bafybenchinsertcomponent".to_string(),
        publisher_pubkey: "0xbenchpublisher".to_string(),
        published_at: Utc::now(),
        ..Default::default()
    };
    let transaction = Transaction::Publish(record.clone());
    let mut stored = record.clone();
    stored.block_hash = "cd".repeat(32);

    ctx.time(
        "chain",
        "transaction_hash_publish",
        profile.iters(200, 1_000),
        profile.samples(15, 40),
        || {
            black_box(transaction_hash(black_box(&transaction)));
        },
    );
    ctx.annotate(json!({
        "note": "insert_block hashes the whole transaction to key the finalized-work delete"
    }));

    ctx.time(
        "chain",
        "record_encode",
        profile.iters(200, 1_000),
        profile.samples(15, 40),
        || {
            black_box(serde_json::to_vec(black_box(&stored)).expect("encode record"));
        },
    );
    ctx.annotate(json!({
        "note": "insert_block serialises the record again after setting block_hash"
    }));

    ctx.time(
        "chain",
        "record_clone",
        profile.iters(1_000, 5_000),
        profile.samples(15, 40),
        || {
            black_box(black_box(&record).clone());
        },
    );
    ctx.annotate(json!({"note": "clone before rewriting block_hash"}));
}

/// Per-transaction cost paid when a block is imported, next to decoding.
///
/// A publish transaction is verified once on import; if verification costs two
/// orders of magnitude more than decoding it, optimising the codec is the wrong
/// place to spend engineering time.
fn import_costs(ctx: &mut Ctx, profile: Profile) {
    let key = SigningKey::from_ed25519_seed(&[7u8; 32]);
    let pubkey = hex::encode(key.public_key().ed25519_bytes());
    let message = "creg-package-v1:bench-package@1.0.0";
    let signature_hex = hex::encode(key.sign(message.as_bytes()).ed25519_bytes());
    let signature = PublisherSignature {
        ed25519_pubkey: &pubkey,
        ed25519_signature: &signature_hex,
        pq_pubkey: None,
        pq_signature: None,
    };

    ctx.time(
        "chain",
        "publisher_signature_verify",
        profile.iters(500, 2_000),
        profile.samples(15, 40),
        || {
            black_box(
                verify_publisher_signature(
                    PublisherSignaturePolicy::Ed25519Only,
                    black_box(&signature),
                    black_box(message),
                    None,
                )
                .expect("publisher signature verifies"),
            );
        },
    );
    ctx.annotate(json!({
        "scheme": "ed25519",
        "note": "paid once per publish transaction on import; compare with transaction_decode"
    }));
}

fn transactions(ctx: &mut Ctx, profile: Profile) {
    let tx = sample_transaction(7);
    let encoded = serde_json::to_vec(&tx).expect("transaction serialises");

    ctx.time(
        "chain",
        "transaction_hash",
        profile.iters(20_000, 100_000),
        profile.samples(20, 50),
        || {
            black_box(transaction_hash(black_box(&tx)));
        },
    );
    ctx.annotate(json!({"variant": "Revoke"}));

    ctx.time(
        "chain",
        "transaction_encode",
        profile.iters(20_000, 100_000),
        profile.samples(20, 50),
        || {
            black_box(serde_json::to_vec(black_box(&tx)).expect("encode"));
        },
    );
    ctx.annotate(json!({"encoding": "json", "encoded_bytes": encoded.len()}));

    ctx.time(
        "chain",
        "transaction_decode",
        profile.iters(20_000, 100_000),
        profile.samples(20, 50),
        || {
            black_box(
                serde_json::from_slice::<Transaction>(black_box(encoded.as_slice()))
                    .expect("decode"),
            );
        },
    );
    ctx.annotate(json!({"encoding": "json", "encoded_bytes": encoded.len()}));
}

fn blocks(ctx: &mut Ctx, profile: Profile) {
    let transactions: Vec<Transaction> = (0..1_000).map(sample_transaction).collect();
    let block = sample_block(transactions);
    let encoded = serde_json::to_vec(&block).expect("block serialises");

    ctx.time(
        "chain",
        "block_hash_1000_tx",
        profile.iters(200, 1_000),
        profile.samples(15, 40),
        || {
            black_box(black_box(&block).hash());
        },
    );
    ctx.annotate(json!({"transactions": 1_000}));

    ctx.time(
        "chain",
        "block_encode_1000_tx",
        profile.iters(50, 500),
        profile.samples(10, 25),
        || {
            black_box(serde_json::to_vec(black_box(&block)).expect("encode"));
        },
    );
    ctx.annotate(json!({"transactions": 1_000, "encoded_bytes": encoded.len()}));

    ctx.time(
        "chain",
        "block_decode_1000_tx",
        profile.iters(20, 200),
        profile.samples(10, 25),
        || {
            black_box(
                serde_json::from_slice::<Block>(black_box(encoded.as_slice())).expect("decode"),
            );
        },
    );
    ctx.annotate(json!({
        "transactions": 1_000,
        "encoded_bytes": encoded.len(),
        "transaction_enum_size_bytes": std::mem::size_of::<Transaction>(),
    }));

    ctx.check(
        "chain",
        "block_hash_is_deterministic",
        block.hash() == block.hash(),
        "hashing the same block twice must give the same digest",
    );

    decode_breakdown(ctx, profile, &block, &encoded);
}

/// Attribute block-decode cost.
///
/// Three different expenses hide behind one number: serde_json validating the
/// input as UTF-8, building JSON values, and mapping them into `Block`
/// (enum dispatch + one `String` allocation per field). Only the last one is a
/// code-level problem, so each is measured separately.
fn decode_breakdown(ctx: &mut Ctx, profile: Profile, block: &Block, encoded: &[u8]) {
    let encoded_str = std::str::from_utf8(encoded).expect("encoded block is UTF-8");
    let transactions = serde_json::to_vec(&block.transactions).expect("transactions encode");
    let header = serde_json::to_vec(&block.header).expect("header encode");

    // `insert_block` builds this DOM on every insert to compare identity, even
    // when no block exists at the height yet. Priced here so the cost of doing
    // it eagerly is known rather than assumed.
    ctx.time(
        "chain",
        "block_to_value_1000_tx",
        profile.iters(20, 200),
        profile.samples(10, 25),
        || {
            black_box(serde_json::to_value((&block.header, &block.transactions)).expect("value"));
        },
    );
    ctx.annotate(json!({
        "transactions": 1_000,
        "note": "the identity DOM insert_block builds before it knows whether it is needed"
    }));

    // Same decode, but the UTF-8 check happened once outside the loop.
    ctx.time(
        "chain",
        "block_decode_from_str_1000_tx",
        profile.iters(20, 200),
        profile.samples(10, 25),
        || {
            black_box(serde_json::from_str::<Block>(black_box(encoded_str)).expect("decode"));
        },
    );
    ctx.annotate(json!({
        "transactions": 1_000,
        "note": "same decode as block_decode_1000_tx but without per-call UTF-8 validation"
    }));

    ctx.time(
        "chain",
        "transactions_decode_1000",
        profile.iters(20, 200),
        profile.samples(10, 25),
        || {
            black_box(
                serde_json::from_slice::<Vec<Transaction>>(black_box(transactions.as_slice()))
                    .expect("decode"),
            );
        },
    );
    ctx.annotate(json!({"transactions": 1_000, "encoded_bytes": transactions.len()}));

    // Same JSON, boxed elements. `Vec<Transaction>` reallocates and copies the
    // whole enum on every growth step, so this isolates how much of the array
    // decode is memcpy of large elements rather than parsing.
    ctx.time(
        "chain",
        "transactions_decode_boxed_1000",
        profile.iters(20, 200),
        profile.samples(10, 25),
        || {
            black_box(
                serde_json::from_slice::<Vec<Box<Transaction>>>(black_box(transactions.as_slice()))
                    .expect("decode"),
            );
        },
    );
    ctx.annotate(json!({
        "transactions": 1_000,
        "note": "same JSON with boxed elements: isolates Vec growth over a large enum"
    }));

    ctx.time(
        "chain",
        "header_decode",
        profile.iters(5_000, 25_000),
        profile.samples(15, 40),
        || {
            black_box(
                serde_json::from_slice::<BlockHeader>(black_box(header.as_slice()))
                    .expect("decode"),
            );
        },
    );
    ctx.annotate(json!({"encoded_bytes": header.len()}));

    // Upper bound on parse cost: build a JSON DOM but map nothing into Block.
    ctx.time(
        "chain",
        "json_dom_parse_1000_tx",
        profile.iters(20, 200),
        profile.samples(10, 25),
        || {
            black_box(
                serde_json::from_slice::<serde_json::Value>(black_box(encoded)).expect("parse"),
            );
        },
    );
    ctx.annotate(json!({
        "transactions": 1_000,
        "note": "parses into Value: no enum dispatch, no struct mapping"
    }));
}

fn merkle(ctx: &mut Ctx, profile: Profile) {
    let transactions: Vec<Transaction> = (0..1_000).map(sample_transaction).collect();

    ctx.time(
        "chain",
        "merkle_root_1000_tx",
        // ~0.9 ms per call: keep the iteration count low enough that the suite
        // stays in seconds. 5,000 iterations cost ~64 s here and made the full
        // profile take over ten minutes for this metric alone.
        profile.iters(50, 200),
        profile.samples(15, 40),
        || {
            black_box(common::merkle_root(black_box(&transactions)));
        },
    );
    ctx.annotate(json!({"leaves": 1_000}));

    let leaves: Vec<String> = (0..10_000)
        .map(|index| transaction_hash(&sample_transaction(index)))
        .collect();

    ctx.time(
        "chain",
        "merkle_tree_build_10k",
        profile.iters(3, 15),
        profile.samples(10, 25),
        || {
            black_box(build_merkle_tree(black_box(&leaves)));
        },
    );
    ctx.annotate(json!({"leaves": 10_000}));

    let tree = build_merkle_tree(&leaves);
    let root = tree
        .last()
        .and_then(|level| level.first())
        .cloned()
        .expect("tree has a root");
    let index = 5_000usize;

    ctx.time(
        "chain",
        "merkle_proof_generate_10k",
        profile.iters(3, 15),
        profile.samples(10, 25),
        || {
            black_box(
                generate_inclusion_proof(black_box(&leaves), "bench-package", black_box(index))
                    .expect("proof"),
            );
        },
    );
    ctx.annotate(json!({"leaves": 10_000, "note": "includes tree construction" }));

    let proof = generate_inclusion_proof(&leaves, "bench-package", index).expect("proof");
    ctx.time(
        "chain",
        "merkle_proof_verify_10k",
        profile.iters(5_000, 25_000),
        profile.samples(15, 40),
        || {
            black_box(verify_merkle_path(
                black_box(&leaves[index]),
                index,
                black_box(&proof.audit_path),
                black_box(&root),
            ));
        },
    );
    ctx.annotate(json!({"leaves": 10_000, "audit_path_len": proof.audit_path.len()}));

    ctx.check(
        "chain",
        "merkle_proof_verifies",
        verify_merkle_path(&leaves[index], index, &proof.audit_path, &root),
        "a generated inclusion proof must verify against the computed root",
    );
    ctx.check(
        "chain",
        "merkle_proof_rejects_wrong_leaf",
        !verify_merkle_path(&leaves[index + 1], index, &proof.audit_path, &root),
        "a proof must not verify for a different leaf",
    );
}

/// Header-by-header chain linking, which is the work a replay or a light-client
/// sync pays for each block independently of the transactions.
fn chain_replay(ctx: &mut Ctx, profile: Profile) {
    const BLOCKS: usize = 10_000;
    let template = sample_block(vec![sample_transaction(1)]);

    ctx.time(
        "chain",
        "header_chain_link_10k",
        profile.iters(1, 5),
        profile.samples(5, 10),
        || {
            let mut prev = "00".repeat(32);
            for height in 0..BLOCKS as u64 {
                let mut block = template.clone();
                block.header.height = height;
                block.header.prev_hash = prev.clone();
                prev = block.hash();
            }
            black_box(prev);
        },
    );
    ctx.annotate(json!({"blocks": BLOCKS}));
}
