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
use common::publisher_signature::PublisherSignaturePolicy;
use common::{
    publish_signature_message_v2, sha256_hex, Block, BlockHeader, ChainRecord, PackageId,
    PackageManifest, PublishRequest, PublisherAuthorizationV1, Transaction,
};
use k256::ecdsa::SigningKey as EvmSigningKey;
use node::chain_store::ChainStore;
use node::namespace_consensus::{validate_block, NamespaceConsensusConfig};
use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use secp256k1::{Message as SecpMessage, Secp256k1};
use serde_json::json;
use sha3::{Digest as _, Keccak256};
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
    block_from(height, prev_hash, body)
}

fn block_from(height: u64, prev_hash: &str, body: Vec<Transaction>) -> Block {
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

/// Publisher-side chain identity for authorized publishes. It only has to be
/// consistent between the authorization and the config used to validate it.
const AUTH_CHAIN_ID: &str = "creg-bench-import";
const AUTH_STAKING_CONTRACT: &str = "0x1111111111111111111111111111111111111111";
const AUTH_GENESIS: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn evm_address(key: &EvmSigningKey) -> String {
    let point = key.verifying_key().to_encoded_point(false);
    let digest = Keccak256::digest(&point.as_bytes()[1..]);
    format!("0x{}", hex::encode(&digest[12..]))
}

fn evm_personal_signature(key: &EvmSigningKey, message: &str) -> String {
    let prefix = format!("\x19Ethereum Signed Message:\n{}", message.len());
    let mut payload = Vec::with_capacity(prefix.len() + message.len());
    payload.extend_from_slice(prefix.as_bytes());
    payload.extend_from_slice(message.as_bytes());
    let digest = Keccak256::digest(&payload);
    let (signature, recovery) = key
        .sign_prehash_recoverable(&digest)
        .expect("EVM personal signature");
    let mut bytes = [0u8; 65];
    bytes[..64].copy_from_slice(&signature.to_bytes());
    bytes[64] = recovery.to_byte() + 27;
    hex::encode(bytes)
}

/// A pre-activation `PublishAuthorizedV1` in the shape a real publisher submits:
/// a one-key multisig set carrying Ed25519 and EVM personal signatures.
///
/// Pre-activation skips the authority certificate (no upstream quorum exists
/// yet), but the publisher-signature path — Ed25519 verification, EVM recovery
/// and the record-binding checks — is the same work real traffic pays. That is
/// exactly what the legacy `Publish` variant does *not* do.
fn authorized_publish(
    index: usize,
    ed25519: &common::crypto::SigningKey,
    evm: &EvmSigningKey,
    issued_at: chrono::DateTime<Utc>,
) -> Transaction {
    let id = PackageId::new("npm", format!("bench-auth-{index}"), "1.0.0");
    let content_hash = sha256_hex(format!("bench-auth-{index}-content").as_bytes());
    let ipfs_cid = format!("bafybenchauth{index:08}");
    let pubkey = hex::encode(ed25519.public_key().ed25519_bytes());
    let address = evm_address(evm);
    let ownership_claim = format!("{}:{}", id.ecosystem, id.name);
    let nonce = format!("bench-auth-nonce-{index}");
    let expires_at = (issued_at.timestamp() + 3_600) as u64;
    let manifest = PackageManifest::default();
    let manifest_hash = sha256_hex(&serde_json::to_vec(&manifest).expect("manifest encodes"));
    let source_hash = sha256_hex(b"bench-import-source");

    let message = publish_signature_message_v2(
        AUTH_CHAIN_ID,
        AUTH_STAKING_CONTRACT,
        &id,
        &content_hash,
        &source_hash,
        &manifest_hash,
        &pubkey,
        &address,
        &ownership_claim,
        &nonce,
        issued_at.timestamp(),
        expires_at,
    );
    let ed25519_signature = hex::encode(ed25519.sign(message.as_bytes()).ed25519_bytes());

    let request = PublishRequest {
        id: id.clone(),
        content_hash: content_hash.clone(),
        ipfs_cid: ipfs_cid.clone(),
        publisher_address: address,
        publisher_pubkey: pubkey.clone(),
        signature: ed25519_signature,
        publisher_evm_signature: String::new(),
        manifest: manifest.clone(),
        submitted_at: issued_at,
        publisher_nonce: nonce,
        publisher_expires_at: expires_at,
        source_hash,
        manifest_hash,
        ownership_claim,
        publisher_chain_id: AUTH_CHAIN_ID.to_string(),
        publisher_genesis_hash: AUTH_GENESIS.to_string(),
        publisher_staking_contract: AUTH_STAKING_CONTRACT.to_string(),
        publisher_pubkeys: vec![pubkey.clone()],
        signatures: Vec::new(),
        threshold: 1,
        ..Default::default()
    };

    let mut authorization = PublisherAuthorizationV1::from_publish_request(&request);

    // The node verifies the signatures over the *authorization's* canonical
    // message, not the request-level one, so sign that.
    let authorization_message = authorization.signing_message(&id, &content_hash);
    authorization.signatures = vec![hex::encode(
        ed25519
            .sign(authorization_message.as_bytes())
            .ed25519_bytes(),
    )];
    authorization.publisher_evm_signature = evm_personal_signature(evm, &authorization_message);
    // Binding requires the keyset shape: the primary signature lives in
    // `signatures`, and the single-signer field must be empty.
    authorization.publisher_ed25519_signature = String::new();

    let record = ChainRecord {
        id,
        content_hash,
        ipfs_cid,
        publisher_pubkey: pubkey.clone(),
        published_at: issued_at,
        threshold: 1,
        publisher_pubkeys: vec![pubkey],
        manifest: Some(manifest),
        ..Default::default()
    };

    Transaction::PublishAuthorizedV1 {
        record,
        authorization,
        committee_qc: None,
    }
}

/// The digest an EVM wallet signs for `personal_sign`: the message wrapped in
/// the EIP-191 prefix and keccak256-hashed. Both recoverers must consume the
/// same bytes or the comparison is meaningless.
fn evm_digest(message: &str) -> [u8; 32] {
    let prefix = format!("\x19Ethereum Signed Message:\n{}", message.len());
    let mut payload = Vec::with_capacity(prefix.len() + message.len());
    payload.extend_from_slice(prefix.as_bytes());
    payload.extend_from_slice(message.as_bytes());
    Keccak256::digest(&payload).into()
}

/// The recovery the node performs today: pure-Rust `k256`.
fn k256_recover(message: &str, signature_hex: &str) -> String {
    use k256::ecdsa::{RecoveryId as K256RecoveryId, Signature, VerifyingKey};
    let bytes = hex::decode(signature_hex.trim().trim_start_matches("0x")).expect("hex");
    let recovery = match bytes[64] {
        0 | 1 => bytes[64],
        v => v - 27,
    };
    let recovery_id = K256RecoveryId::from_byte(recovery).expect("recovery id");
    let signature = Signature::try_from(&bytes[..64]).expect("r/s");
    let digest = evm_digest(message);
    let key = VerifyingKey::recover_from_prehash(&digest, &signature, recovery_id)
        .expect("k256 recovery");
    let point = key.to_encoded_point(false);
    let hash = Keccak256::digest(&point.as_bytes()[1..]);
    format!("0x{}", hex::encode(&hash[12..]))
}

/// The same recovery through `libsecp256k1`, the C library Bitcoin Core uses.
fn libsecp256k1_recover(message: &str, signature_hex: &str) -> String {
    let bytes = hex::decode(signature_hex.trim().trim_start_matches("0x")).expect("hex");
    let recovery = match bytes[64] {
        0 | 1 => bytes[64],
        v => v - 27,
    };
    let recovery_id = RecoveryId::from_i32(i32::from(recovery)).expect("recovery id");
    let signature = RecoverableSignature::from_compact(&bytes[..64], recovery_id).expect("r/s");
    let digest = SecpMessage::from_digest(evm_digest(message));
    let secp = Secp256k1::verification_only();
    let pubkey = secp
        .recover_ecdsa(&digest, &signature)
        .expect("libsecp256k1 recovery");
    let hash = Keccak256::digest(&pubkey.serialize_uncompressed()[1..]);
    format!("0x{}", hex::encode(&hash[12..]))
}

/// What the node spends per authorized transaction: keyset verification plus EVM
/// recovery. Binding and state checks are excluded, because those are the parts
/// that cannot be parallelised.
fn verify_authorized_signatures(tx: &Transaction) -> bool {
    let Transaction::PublishAuthorizedV1 {
        record,
        authorization,
        ..
    } = tx
    else {
        return false;
    };
    let message = authorization.signing_message(&record.id, &record.content_hash);
    let (valid, primary_signed) =
        authorization.count_valid_signatures(&message, PublisherSignaturePolicy::Ed25519Only);
    if valid == 0 || !primary_signed {
        return false;
    }
    k256_recover(&message, &authorization.publisher_evm_signature)
        == common::canonical_publisher_address(&authorization.publisher_address)
}

fn count_valid_authorized(txs: &[Transaction]) -> usize {
    txs.iter()
        .filter(|tx| verify_authorized_signatures(tx))
        .count()
}

/// The same work split across `workers` OS threads. Signature verification reads
/// nothing but the transaction, so it parallelises; the controller and nonce
/// bookkeeping around it does not.
fn count_valid_authorized_parallel(txs: &[Transaction], workers: usize) -> usize {
    let chunk = txs.len().div_ceil(workers.max(1)).max(1);
    std::thread::scope(|scope| {
        let handles: Vec<_> = txs
            .chunks(chunk)
            .map(|part| scope.spawn(move || count_valid_authorized(part)))
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("verify worker"))
            .sum()
    })
}

fn block(height: u64, prev_hash: &str, publisher: &str) -> Block {
    block_with(height, prev_hash, publisher, TRANSACTIONS)
}

/// A captured block carries the network identity its publishers signed for.
/// Deriving the config from it is what lets a real authorized block validate
/// instead of failing with "publisher authorization targets another network".
fn config_for_captured_block(block: &Block) -> NamespaceConsensusConfig {
    for tx in &block.transactions {
        if let Transaction::PublishAuthorizedV1 { authorization, .. } = tx {
            return NamespaceConsensusConfig {
                chain_id: authorization.chain_id.clone(),
                genesis_hash: authorization.genesis_hash.clone(),
                staking_contract: authorization.staking_contract.clone(),
                ..Default::default()
            };
        }
    }
    NamespaceConsensusConfig::default()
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
    mut template: Block,
    note: serde_json::Value,
    iters: u64,
    samples: usize,
    height: &Cell<u64>,
    prev_hash: &RefCell<String>,
    base_time: chrono::DateTime<Utc>,
) {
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
    ctx.annotate(note);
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
    let prev_hash = RefCell::new(genesis_hash.clone());
    let base_time = Utc::now();
    store_metric(
        ctx,
        &chain,
        "block_store_1000_tx",
        block_with(1, &"00".repeat(32), "0xbenchpublisher", TRANSACTIONS),
        json!({
            "transactions": TRANSACTIONS,
            "note": "insert_block re-validates the block, does per-transaction index work, then writes with sync=true (fsync)"
        }),
        profile.iters(4, 12),
        profile.samples(4, 6),
        &height,
        &prev_hash,
        base_time,
    );

    // Allocation cost of one 1,000-transaction insert. The block is built before
    // the counters are reset, so only `insert_block` itself is attributed. The
    // counters see Rust allocations; RocksDB's internal C++ allocations are not
    // counted, which is why the RSS probe is recorded alongside them.
    let probe_height = height.get() + 1;
    let mut alloc_probe = block_with(
        probe_height,
        &prev_hash.borrow().clone(),
        "0xbenchpublisher",
        TRANSACTIONS,
    );
    alloc_probe.header.timestamp = base_time + chrono::Duration::seconds(probe_height as i64);
    crate::alloc::reset();
    let insert_started = std::time::Instant::now();
    chain
        .insert_block(black_box(&alloc_probe))
        .expect("insert allocation probe");
    let insert_elapsed = insert_started.elapsed();
    let (allocations, bytes) = crate::alloc::take();
    *prev_hash.borrow_mut() = alloc_probe.hash();
    height.set(probe_height);

    ctx.annotate(json!({
        "transactions": TRANSACTIONS,
        "note": "allocation probe: one insert_block call, counters reset after the block was built"
    }));
    ctx.scalar(
        "import",
        "alloc_bytes_per_tx",
        "B/tx",
        bytes as f64 / TRANSACTIONS as f64,
        json!({ "allocations": allocations, "bytes": bytes, "transactions": TRANSACTIONS }),
    );
    ctx.scalar(
        "import",
        "alloc_count_per_tx",
        "allocs/tx",
        allocations as f64 / TRANSACTIONS as f64,
        json!({ "allocations": allocations, "transactions": TRANSACTIONS }),
    );
    ctx.scalar(
        "import",
        "insert_probe_ms",
        "ms/op",
        insert_elapsed.as_secs_f64() * 1e3,
        json!({ "note": "single wall-time sample of the allocation probe insert, not a distribution" }),
    );
    ctx.scalar(
        "import",
        "rss_peak_mib",
        "MiB",
        crate::alloc::peak_rss_mib(),
        json!({ "note": "process peak working set after the import suite" }),
    );
    // Fixed-cost probe: the same path with 10x fewer transactions. If this costs
    // about as much as the 1,000-tx insert, the durability barrier dominates and
    // per-transaction indexing does not.
    store_metric(
        ctx,
        &chain,
        "block_store_100_tx",
        block_with(1, &"00".repeat(32), "0xbenchpublisher", 100),
        json!({
            "transactions": 100,
            "note": "insert_block re-validates the block, does per-transaction index work, then writes with sync=true (fsync)"
        }),
        profile.iters(10, 30),
        profile.samples(8, 15),
        &height,
        &prev_hash,
        base_time,
    );

    // Authorized publishes: the shape real traffic carries after activation.
    // Pre-activation skips the authority certificate (no upstream quorum yet),
    // but Ed25519 verification, EVM personal-sign recovery and the binding
    // checks all run — the work the legacy `Publish` variant skips entirely.
    let ed25519 = common::crypto::SigningKey::from_ed25519_seed(&[42u8; 32]);
    let evm = EvmSigningKey::from_slice(&[7u8; 32]).expect("EVM signing key");
    let auth_config = NamespaceConsensusConfig {
        chain_id: AUTH_CHAIN_ID.to_string(),
        genesis_hash: AUTH_GENESIS.to_string(),
        staking_contract: AUTH_STAKING_CONTRACT.to_string(),
        ..Default::default()
    };
    let authorized: Vec<Transaction> = (0..TRANSACTIONS)
        .map(|index| authorized_publish(index, &ed25519, &evm, base_time))
        .collect();
    let authorized_block = block_from(1, &"00".repeat(32), authorized);

    ctx.time(
        "import",
        "block_validate_1000_tx_authorized",
        profile.iters(1, 3),
        profile.samples(3, 5),
        || {
            black_box(
                validate_block(&chain, black_box(&authorized_block), &auth_config)
                    .expect("authorized block validates"),
            );
        },
    );
    ctx.annotate(json!({
        "transactions": TRANSACTIONS,
        "note": "PublishAuthorizedV1: Ed25519 verify + EVM personal-sign recovery + record binding; pre-activation skips only the authority certificate"
    }));

    // Error attribution for the parallel pre-pass. Break an early Ed25519
    // signature (index 50) and a later EVM signature (index 500): serial
    // evaluation must report the earlier failure. A pre-pass that misaligned
    // results by transaction index would surface the EVM error instead.
    let mut corrupted = authorized_block.clone();
    if let Transaction::PublishAuthorizedV1 { authorization, .. } = &mut corrupted.transactions[50]
    {
        // The keyset signature is what `verify_publisher_signatures` checks;
        // the single-signature field above it is only a policy witness.
        // 64 zero bytes is syntactically valid, so this reaches verification
        // instead of tripping the policy check.
        authorization.signatures[0] = "00".repeat(64);
    }
    if let Transaction::PublishAuthorizedV1 { authorization, .. } =
        &mut corrupted.transactions[500]
    {
        authorization.publisher_evm_signature = "not-hex".into();
    }
    let attribution_error = validate_block(&chain, &corrupted, &auth_config)
        .expect_err("corrupted signatures must fail validation");
    let attribution_message = format!("{attribution_error:#}");
    let lowered = attribution_message.to_ascii_lowercase();
    ctx.check(
        "import",
        "parallel_error_attribution",
        // The walk must stop at 50 with a signature fault. If the pre-pass
        // handed it the index-500 result instead, the message would be the EVM
        // recovery error.
        lowered.contains("index 50")
            && lowered.contains("signature")
            && !lowered.contains("evm"),
        attribution_message.chars().take(200).collect::<String>(),
    );

    // Which lever pays? Both candidates for the 388 ms above, measured against
    // the same 1,000 transactions.
    let (sample_message, sample_signature, sample_address) = match &authorized_block.transactions[0]
    {
        Transaction::PublishAuthorizedV1 {
            record,
            authorization,
            ..
        } => (
            authorization.signing_message(&record.id, &record.content_hash),
            authorization.publisher_evm_signature.clone(),
            common::canonical_publisher_address(&authorization.publisher_address),
        ),
        _ => unreachable!("authorized block is built from PublishAuthorizedV1"),
    };

    ctx.time(
        "import",
        "evm_recover_k256",
        profile.iters(300, 1_000),
        profile.samples(5, 5),
        || {
            black_box(k256_recover(
                black_box(&sample_message),
                black_box(&sample_signature),
            ));
        },
    );
    ctx.time(
        "import",
        "evm_recover_libsecp256k1",
        profile.iters(300, 1_000),
        profile.samples(5, 5),
        || {
            black_box(libsecp256k1_recover(
                black_box(&sample_message),
                black_box(&sample_signature),
            ));
        },
    );
    ctx.check(
        "import",
        "evm_recoverers_agree",
        k256_recover(&sample_message, &sample_signature) == sample_address
            && libsecp256k1_recover(&sample_message, &sample_signature) == sample_address,
        "both recoverers return the address the block was signed with",
    );

    let serial_valid = count_valid_authorized(&authorized_block.transactions);
    ctx.time(
        "import",
        "authorized_sig_verify_1000_serial",
        profile.iters(1, 2),
        profile.samples(3, 5),
        || {
            black_box(count_valid_authorized(black_box(
                &authorized_block.transactions,
            )));
        },
    );

    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    ctx.time(
        "import",
        "authorized_sig_verify_1000_parallel",
        profile.iters(1, 2),
        profile.samples(3, 5),
        || {
            black_box(count_valid_authorized_parallel(
                black_box(&authorized_block.transactions),
                workers,
            ));
        },
    );
    ctx.annotate(json!({
        "transactions": TRANSACTIONS,
        "workers": workers,
        "note": "Ed25519 keyset verification plus EVM recovery, with and without OS threads; excludes binding and state checks"
    }));
    ctx.check(
        "import",
        "authorized_signatures_all_valid",
        serial_valid == TRANSACTIONS
            && count_valid_authorized_parallel(&authorized_block.transactions, workers)
                == TRANSACTIONS,
        format!("{serial_valid}/{TRANSACTIONS} signatures verify serially and in parallel"),
    );

    if let Some(path) = ctx.dump_block.clone() {
        // Dump the authorized block: it is the shape real traffic carries, and
        // replaying it exercises the derived network config as well as the
        // payload. Its header is rewritten on replay, so the zero parent here
        // does not matter.
        std::fs::write(
            &path,
            serde_json::to_vec_pretty(&authorized_block).expect("serialise block"),
        )
        .expect("write block template");
        ctx.note(format!(
            "[creg-bench] wrote a {}-transaction authorized block template to {}",
            authorized_block.transactions.len(),
            path.display()
        ));
    }

    if let Some(captured) = ctx.replay.clone() {
        let transactions = captured.transactions.len();
        let captured_height = captured.header.height;
        let captured_hash = captured.hash();
        let replay_config = config_for_captured_block(&captured);

        // The transactions are the payload under test; the envelope is not. A
        // captured header points at a parent this fresh store does not have, so
        // it is rewritten onto the local tip and the original identity is kept
        // in the annotation.
        let mut replayed = captured;
        let next = height.get() + 1;
        replayed.header.height = next;
        replayed.header.prev_hash = prev_hash.borrow().clone();
        replayed.header.timestamp = base_time + chrono::Duration::seconds(next as i64);

        match chain.configure_namespace_consensus(replay_config.clone()) {
            Err(err) => {
                ctx.check(
                    "import",
                    "replayed_block_validates",
                    false,
                    format!("namespace config rejected: {err:#}"),
                );
                ctx.note(format!("[creg-bench] captured block skipped: {err:#}"));
            }
            Ok(()) => {
                match validate_block(&chain, &replayed, &replay_config) {
                    Err(err) => {
                        ctx.check(
                            "import",
                            "replayed_block_validates",
                            false,
                            format!("{err:#}"),
                        );
                        ctx.note(format!(
                            "[creg-bench] captured block did not validate: {err:#}"
                        ));
                    }
                    Ok(_) => {
                        ctx.time(
                            "import",
                            "block_validate_replayed",
                            profile.iters(1, 2),
                            profile.samples(3, 5),
                            || {
                                black_box(
                                    validate_block(&chain, black_box(&replayed), &replay_config)
                                        .expect("replayed block validates"),
                                );
                            },
                        );
                        ctx.annotate(json!({
                        "transactions": transactions,
                        "captured_height": captured_height,
                        "captured_hash": captured_hash,
                        "note": "captured transactions validated through the node crate; header rewritten onto the local tip, payload untouched"
                    }));
                        ctx.check(
                        "import",
                        "replayed_block_validates",
                        true,
                        format!("{transactions} captured transactions from height {captured_height}"),
                    );

                        // Authorization nonces are one-time, and Ctx::time always
                        // runs a warmup plus at least three samples, so a captured
                        // authorized block can only be inserted once. Measure that
                        // single insert directly instead of pretending otherwise.
                        let has_authorizations = replayed
                            .transactions
                            .iter()
                            .any(|tx| matches!(tx, Transaction::PublishAuthorizedV1 { .. }));
                        if has_authorizations {
                            let next = height.get() + 1;
                            height.set(next);
                            replayed.header.height = next;
                            replayed.header.prev_hash = prev_hash.borrow().clone();
                            replayed.header.timestamp =
                                base_time + chrono::Duration::seconds(next as i64);
                            let start = std::time::Instant::now();
                            chain
                                .insert_block(black_box(&replayed))
                                .expect("insert captured block");
                            let elapsed_ms = start.elapsed().as_secs_f64() * 1e3;
                            *prev_hash.borrow_mut() = replayed.hash();
                            ctx.scalar(
                                "import",
                                "block_store_replayed",
                                "ms",
                                elapsed_ms,
                                json!({
                                    "transactions": transactions,
                                    "captured_height": captured_height,
                                    "observations": 1,
                                    "note": "single insert: captured authorizations carry one-time nonces, so a repeat would be rejected rather than measure a write"
                                }),
                            );
                        } else {
                            store_metric(
                                ctx,
                                &chain,
                                "block_store_replayed",
                                replayed,
                                json!({
                                    "transactions": transactions,
                                    "captured_height": captured_height,
                                    "note": "captured block re-inserted at successive heights with the header rewritten"
                                }),
                                2,
                                3,
                                &height,
                                &prev_hash,
                                base_time,
                            );
                        }
                    }
                }
            }
        }
    }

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
