//! Publish load: signed `PublishRequest`s against a node's REST admission path.
//!
//! The signature is the real one — Ed25519 over `publish_signature_message_v2`
//! plus an EVM `personal_sign` recovery proof — because the node verifies both
//! before it looks at stake. An unstaked key is therefore rejected at the
//! staking lookup, which is a meaningful signal: the payload and signatures
//! were good enough to reach it.

use anyhow::{Context, Result};
use chrono::Utc;
use common::crypto::SigningKey;
use common::{
    publish_signature_message_v2, sha256_hex, PackageId, PackageManifest, PublishRequest,
};
use k256::ecdsa::SigningKey as EvmSigningKey;
use reqwest::Client;
use serde_json::{json, Value};
use sha3::{Digest as _, Keccak256};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct PublishOptions {
    pub nodes: Vec<String>,
    pub duration_secs: u64,
    pub rate: f64,
    pub concurrency: usize,
    /// 64 hex characters; the same seed always derives the same publisher.
    pub publisher_seed: String,
    /// Optional secp256k1 key (0x + 64 hex) for the EVM half. Use this when the
    /// staked EOA already exists and its key is not derivable from the seed.
    pub evm_key_file: Option<PathBuf>,
    pub chain_id: String,
    pub staking_contract: String,
    pub genesis_hash: String,
    pub out: Option<PathBuf>,
    pub markdown: Option<PathBuf>,
    pub fail_on_check: bool,
}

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

/// The same payload shape a real publisher submits: a one-key keyset carrying
/// Ed25519 and EVM proofs over the v2 signature message.
fn signed_request(
    index: usize,
    ed25519: &SigningKey,
    evm: &EvmSigningKey,
    chain_id: &str,
    staking_contract: &str,
    genesis_hash: &str,
) -> PublishRequest {
    let id = PackageId::new("npm", format!("soak-pkg-{index}"), "1.0.0");
    let content = format!("// soak payload {index}");
    let content_hash = sha256_hex(content.as_bytes());
    let ipfs_cid = format!("bafysoak{index:08}");
    let pubkey = hex::encode(ed25519.public_key().ed25519_bytes());
    let address = evm_address(evm);
    let ownership_claim = format!("{}:{}", id.ecosystem, id.name);
    let nonce = format!("soak-nonce-{index}");
    let now = Utc::now();
    let expires_at = (now.timestamp() + 3_600) as u64;
    let manifest = PackageManifest::default();
    let manifest_hash = sha256_hex(&serde_json::to_vec(&manifest).expect("manifest encodes"));
    let source_hash = sha256_hex(b"soak-source");

    let message = publish_signature_message_v2(
        chain_id,
        staking_contract,
        &id,
        &content_hash,
        &source_hash,
        &manifest_hash,
        &pubkey,
        &address,
        &ownership_claim,
        &nonce,
        now.timestamp(),
        expires_at,
    );
    let signature = hex::encode(ed25519.sign(message.as_bytes()).ed25519_bytes());

    PublishRequest {
        id,
        content_hash,
        ipfs_cid,
        publisher_address: address,
        publisher_pubkey: pubkey.clone(),
        signature: signature.clone(),
        publisher_evm_signature: evm_personal_signature(evm, &message),
        manifest,
        submitted_at: now,
        publisher_nonce: nonce,
        publisher_expires_at: expires_at,
        source_hash,
        manifest_hash,
        ownership_claim,
        publisher_chain_id: chain_id.to_string(),
        publisher_genesis_hash: genesis_hash.to_string(),
        publisher_staking_contract: staking_contract.to_string(),
        publisher_pubkeys: vec![pubkey.clone()],
        signatures: vec![signature],
        threshold: 1,
        publisher_authorization_version: 0,
        ..Default::default()
    }
}

fn summarize(latencies_us: &[f64]) -> Value {
    if latencies_us.is_empty() {
        return json!({ "samples": 0 });
    }
    let mut sorted = latencies_us.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let at = |p: f64| {
        let rank = (p / 100.0) * (sorted.len() - 1) as f64;
        let lo = rank.floor() as usize;
        let hi = rank.ceil() as usize;
        if lo == hi {
            sorted[lo] / 1000.0
        } else {
            (sorted[lo] * (1.0 - (rank - lo as f64)) + sorted[hi] * (rank - lo as f64)) / 1000.0
        }
    };
    json!({
        "samples": sorted.len(),
        "p50_ms": at(50.0),
        "p95_ms": at(95.0),
        "p99_ms": at(99.0),
        "max_ms": sorted[sorted.len() - 1] / 1000.0,
    })
}

pub async fn run(options: PublishOptions) -> Result<()> {
    anyhow::ensure!(
        options.duration_secs >= 1,
        "duration must be at least one second"
    );
    anyhow::ensure!(options.rate > 0.0, "rate must be positive");
    anyhow::ensure!(!options.nodes.is_empty(), "at least one --node is required");
    let seed: [u8; 32] = hex::decode(options.publisher_seed.trim())
        .context("--publisher-seed must be 64 hex characters")?
        .as_slice()
        .try_into()
        .context("--publisher-seed must be 32 bytes")?;
    let ed25519 = SigningKey::from_ed25519_seed(&seed);
    // Derive the EVM key from the same seed so one seed names one publisher,
    // unless the operator supplies the key of an already-staked EOA.
    let evm = match &options.evm_key_file {
        Some(path) => {
            let raw = std::fs::read_to_string(path)
                .with_context(|| format!("read EVM key file {}", path.display()))?;
            let trimmed = raw.trim().trim_start_matches("0x");
            let bytes =
                hex::decode(trimmed).with_context(|| format!("{} is not hex", path.display()))?;
            anyhow::ensure!(
                bytes.len() == 32,
                "EVM key file {} must hold 32 bytes (0x + 64 hex)",
                path.display()
            );
            EvmSigningKey::from_slice(&bytes).context("EVM signing key")?
        }
        None => {
            let evm_seed = hex::decode(sha256_hex(&seed)).expect("sha256 hex");
            EvmSigningKey::from_slice(&evm_seed).expect("EVM signing key")
        }
    };
    let publisher_address = evm_address(&evm);
    let publisher_pubkey = hex::encode(ed25519.public_key().ed25519_bytes());
    println!("publisher address {publisher_address}");
    println!("publisher ed25519 {publisher_pubkey}");

    let client = Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .context("build HTTP client")?;

    let latencies: Arc<Mutex<Vec<f64>>> = Arc::new(Mutex::new(Vec::new()));
    let sent = Arc::new(AtomicU64::new(0));
    let accepted = Arc::new(AtomicU64::new(0));
    let rejected = Arc::new(AtomicU64::new(0));
    let failures = Arc::new(AtomicU64::new(0));
    let first_rejections: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    // Preflight: one signed request tells us whether this publisher can be
    // admitted at all. Without it, an unstaked key spends the whole soak
    // collecting 403s and reports a rejection rate instead of an admission
    // latency - a measurement of the wrong thing.
    {
        let request = signed_request(
            0,
            &ed25519,
            &evm,
            &options.chain_id,
            &options.staking_contract,
            &options.genesis_hash,
        );
        let endpoint = format!(
            "{}/v1/publisher/packages",
            options.nodes[0].trim_end_matches('/')
        );
        let response = client
            .post(&endpoint)
            .json(&request)
            .send()
            .await
            .with_context(|| format!("preflight request to {endpoint} failed"))?;
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        if status.is_success() {
            println!("preflight accepted: the key is admitted (one publish consumed)");
            sent.fetch_add(1, Ordering::Relaxed);
            accepted.fetch_add(1, Ordering::Relaxed);
        } else if status == reqwest::StatusCode::FORBIDDEN
            && body.to_ascii_lowercase().contains("stake")
        {
            anyhow::bail!(
                "preflight rejected: publisher {} has no on-chain stake.\n\
                 Fund and stake that address on the network's staking contract ({}),\n\
                 or pass --evm-key-file with the key of an already-staked EOA.\n\
                 node said: {}",
                publisher_address,
                options.staking_contract,
                body.chars().take(400).collect::<String>()
            );
        } else {
            anyhow::bail!(
                "preflight rejected with HTTP {status}; a soak would measure rejections, not admission.\n\
                 node said: {}",
                body.chars().take(400).collect::<String>()
            );
        }
    }


    let deadline = Instant::now() + Duration::from_secs(options.duration_secs);
    let period = Duration::from_secs_f64(1.0 / (options.rate / options.concurrency.max(1) as f64));
    let mut workers = Vec::new();
    for worker in 0..options.concurrency {
        let client = client.clone();
        let nodes = options.nodes.clone();
        let chain_id = options.chain_id.clone();
        let staking = options.staking_contract.clone();
        let genesis = options.genesis_hash.clone();
        let latencies = Arc::clone(&latencies);
        let sent = Arc::clone(&sent);
        let accepted = Arc::clone(&accepted);
        let rejected = Arc::clone(&rejected);
        let failures = Arc::clone(&failures);
        let first_rejections = Arc::clone(&first_rejections);
        let evm = evm.clone();
        let ed25519 = SigningKey::from_ed25519_seed(&seed);
        workers.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut index = worker;
            loop {
                if Instant::now() >= deadline {
                    break;
                }
                ticker.tick().await;
                let url = &nodes[index % nodes.len()];
                index = index.wrapping_add(1);
                let request = signed_request(
                    sent.load(Ordering::Relaxed) as usize,
                    &ed25519,
                    &evm,
                    &chain_id,
                    &staking,
                    &genesis,
                );
                let endpoint = format!("{}/v1/publisher/packages", url.trim_end_matches('/'));
                let started = Instant::now();
                let result = client.post(&endpoint).json(&request).send().await;
                let elapsed_us = started.elapsed().as_secs_f64() * 1e6;
                sent.fetch_add(1, Ordering::Relaxed);
                match result {
                    Ok(response) => {
                        if response.status().is_success() {
                            accepted.fetch_add(1, Ordering::Relaxed);
                            if let Ok(mut samples) = latencies.lock() {
                                samples.push(elapsed_us);
                            }
                        } else {
                            rejected.fetch_add(1, Ordering::Relaxed);
                            let status = response.status();
                            let body = response.text().await.unwrap_or_default();
                            if let Ok(mut first) = first_rejections.lock() {
                                if first.len() < 3 {
                                    first.push(format!(
                                        "HTTP {status}: {}",
                                        body.chars().take(300).collect::<String>()
                                    ));
                                }
                            }
                        }
                    }
                    Err(err) => {
                        failures.fetch_add(1, Ordering::Relaxed);
                        if let Ok(mut first) = first_rejections.lock() {
                            if first.len() < 3 {
                                first.push(format!("transport: {err}"));
                            }
                        }
                    }
                }
            }
        }));
    }
    for worker in workers {
        let _ = worker.await;
    }

    let sent_total = sent.load(Ordering::Relaxed);
    let accepted_total = accepted.load(Ordering::Relaxed);
    let rejected_total = rejected.load(Ordering::Relaxed);
    let failure_total = failures.load(Ordering::Relaxed);
    let samples = latencies
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();
    let latency = summarize(&samples);
    let rejections = first_rejections
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();

    println!(
        "\npublished {sent_total}: accepted {accepted_total}, rejected {rejected_total}, transport errors {failure_total}"
    );
    if let Some(rate) = latency["p50_ms"].as_f64() {
        println!(
            "admission latency p50 {rate:.1} ms · p95 {:.1} ms · p99 {:.1} ms",
            latency["p95_ms"].as_f64().unwrap_or(0.0),
            latency["p99_ms"].as_f64().unwrap_or(0.0)
        );
    }
    for line in &rejections {
        println!("first rejection · {line}");
    }

    let result = json!({
        "schema": "creg-soak-publish-v1",
        "started_at": Utc::now().to_rfc3339(),
        "duration_secs": options.duration_secs,
        "target_rate": options.rate,
        "concurrency": options.concurrency,
        "publisher_address": publisher_address,
        "publisher_pubkey": publisher_pubkey,
        "nodes": options.nodes,
        "load": {
            "sent": sent_total,
            "accepted": accepted_total,
            "rejected": rejected_total,
            "transport_errors": failure_total,
            "latency": latency,
        },
        "first_rejections": rejections,
    });

    let stamp = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let out_path = options
        .out
        .unwrap_or_else(|| PathBuf::from(format!("soak-publish-{stamp}.json")));
    std::fs::write(&out_path, serde_json::to_vec_pretty(&result)?)
        .with_context(|| format!("write {}", out_path.display()))?;
    println!("result: {}", out_path.display());

    if let Some(path) = options.markdown {
        let md = format!(
            "# creg-soak publish\n\npublisher `{publisher_address}` · {} requests in {}s\n\n| metric | value |\n| --- | ---: |\n| accepted | {accepted_total} |\n| rejected | {rejected_total} |\n| transport errors | {failure_total} |\n| p50 | {:.1} ms |\n| p95 | {:.1} ms |\n| p99 | {:.1} ms |\n",
            sent_total,
            options.duration_secs,
            latency["p50_ms"].as_f64().unwrap_or(0.0),
            latency["p95_ms"].as_f64().unwrap_or(0.0),
            latency["p99_ms"].as_f64().unwrap_or(0.0),
        );
        std::fs::write(&path, md).with_context(|| format!("write {}", path.display()))?;
        println!("markdown: {}", path.display());
    }

    if options.fail_on_check && accepted_total == 0 {
        anyhow::bail!(
            "no publish was accepted ({rejected_total} rejected, {failure_total} transport errors)"
        );
    }
    Ok(())
}
