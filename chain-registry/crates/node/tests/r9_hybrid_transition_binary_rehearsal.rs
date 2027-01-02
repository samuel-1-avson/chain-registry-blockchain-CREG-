//! R9.1 rehearsal with the compiled programs (audit V17 / CR-09).
//!
//! The other rehearsals build `NodeState` inside the test process. This one
//! starts the real `creg-node` as separate processes and drives every step an
//! operator performs through the real `creg` command line. The chain has the
//! R9.1 shape: a signed spec, hybrid Ed25519 + ML-DSA-44 signatures from block
//! 1, and the `phase-c-real-fleet` consensus encoding.
//!
//! What it proves:
//!
//! 1. A node without the pinned scanner profile refuses to start.
//! 2. Four genesis validators finalize a published package, and a candidate
//!    follows the chain as an observer.
//! 3. `creg validator transition build | sign | combine | verify | submit`
//!    admits the candidate. Too few witnesses are refused by the CLI, and an
//!    uncertified snapshot is refused by the node.
//! 4. With one old validator stopped, a block needs the candidate's vote: its
//!    hybrid COMMIT is in the finalized certificate.
//! 5. A second transition, witnessed by the candidate, removes the stopped
//!    validator.
//! 6. The candidate is killed, its history is pruned to the configured
//!    weak-subjectivity checkpoint, and it votes again after the restart.
//! 7. The candidate is rebuilt from an empty data directory and the same
//!    checkpoint, downloads the whole chain, and votes again.
//! 8. A validator that was down for several blocks catches up, and every node
//!    holds the same blocks.
//!
//! It never sets `CREG_ALLOW_DOCKER_SOCKET` or `CREG_DEV_SANDBOX`. Packages
//! are standalone WASM modules, which the node runs in its WASM sandbox on any
//! operating system. The Linux nsjail path is not covered here. The L1 RPC,
//! the chain-spec host and IPFS are stubs inside the test process, so no step
//! uses the network.
//!
//! To run it (`creg-node` pins the spec-signing key at build time, so the test
//! key has to be in the environment of both commands):
//!
//! ```text
//! export CREG_SPEC_SIGNING_PUBKEY=c2f38d34dafe402561da5a0a278e8a3255e0fc9c2e58c0209966a589fd07b631
//! cargo build --locked -p chain-registry-cli --bin creg
//! cargo test --locked -p chain-registry-node --features phase-c-real-fleet \
//!     --test r9_hybrid_transition_binary_rehearsal -- --nocapture
//! ```
//!
//! Without that setup the test prints why it was skipped.
//! `CREG_REQUIRE_R9_BINARY_REHEARSAL=1` (set in CI) turns a skip into a
//! failure. `CREG_R9_REHEARSAL_DIR` keeps the node logs in that directory.

#[path = "support/r9_finalized_benchmark.rs"]
mod finalized_benchmark;

use axum::{
    body::Bytes,
    extract::{Query, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use common::{
    canonical_validator_set_hash, crypto::SigningKey, AuthenticatedValidatorSetSnapshot, Block,
    ChainSpec, Transaction, Validator, ValidatorSet,
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs::File,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const CHAIN_ID: &str = "creg-r9-binary-rehearsal";
/// TEST ONLY. The key that signs this rehearsal's chain spec. Its public half
/// has to be pinned into the tested `creg-node`.
const SPEC_SIGNING_SEED: [u8; 32] = [0xa9; 32];
const PUBLISHER_SEED: [u8; 32] = [0x42; 32];
const PUBLISHER_EVM_KEY: [u8; 32] = [0x43; 32];
const STAKING: &str = "0x1111111111111111111111111111111111111111";
const OSV_EPOCH: &str = "osv-rehearsal";
const L1_CHAIN_ID: u64 = 11_155_111;
const GENESIS_VALIDATORS: usize = 4;
/// Index of the node that joins later.
const CANDIDATE: usize = 4;
/// Index of the genesis validator that is stopped and then removed.
const LEAVER: usize = 3;
/// Index of the validator that is down while the candidate is rebuilt.
const SLEEPER: usize = 2;
const STEP_TIMEOUT: Duration = Duration::from_secs(240);
/// Four of the fleet's 2-second block intervals.
const QUIET_PERIOD: Duration = Duration::from_secs(8);

// ── Keys ─────────────────────────────────────────────────────────────────────

fn node_id(index: usize) -> String {
    format!("r9-val-{}", index + 1)
}

/// TEST ONLY: repeated-byte seeds, one pair per node.
fn seeds(index: usize) -> ([u8; 32], [u8; 32]) {
    let index = u8::try_from(index).expect("small fleet");
    ([0x10 + index; 32], [0x50 + index; 32])
}

fn hybrid_key(index: usize) -> SigningKey {
    let (ed, pq) = seeds(index);
    SigningKey::hybrid_from_seeds(&ed, &pq)
}

fn member(index: usize) -> Validator {
    let key = hybrid_key(index);
    Validator {
        id: node_id(index),
        alias: format!("Rehearsal validator {}", index + 1),
        pubkey: common::validator_signature::validator_ed25519_pubkey_hex(&key),
        eth_address: format!("0x{:040x}", 0xc0de_0001_usize + index),
        stake: 100,
        reputation: 100,
        status: "active".into(),
        performance_score: 500,
        contribution_count: 0,
        pq_pubkey: common::validator_signature::validator_mldsa44_pubkey_hex(&key),
    }
}

/// The spec signed by the test key, plus its detached signature.
fn signed_spec(stub_url: &str) -> (ChainSpec, String) {
    let signer = SigningKey::from_ed25519_seed(&SPEC_SIGNING_SEED);
    let zero = format!("0x{}", "0".repeat(40));
    let now = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let validators: Vec<Value> = (0..GENESIS_VALIDATORS)
        .map(|index| {
            let entry = member(index);
            let binding = common::PqKeyBindingV1::sign_with(
                entry.id.clone(),
                CHAIN_ID.to_string(),
                &hybrid_key(index),
            )
            .expect("bind the ML-DSA-44 key");
            json!({
                "id": entry.id, "alias": entry.alias, "pubkey": entry.pubkey,
                "eth_address": entry.eth_address, "stake": entry.stake,
                "reputation": entry.reputation, "status": entry.status,
                "pq_pubkey": entry.pq_pubkey,
                "pq_binding_signature": binding.compact_signature(),
            })
        })
        .collect();
    let mut spec: ChainSpec = serde_json::from_value(json!({
        "spec_version": 1,
        "chain_id": CHAIN_ID,
        "network": "testnet",
        "phase": "alpha",
        "genesis_time": now,
        "genesis_hash": "",
        "consensus_params": {
            "block_time_seconds": 5,
            "consensus_encoding": "creg-sorted-json-v1",
            "hybrid_signature_activation_height": 1,
            "max_validators": 50,
            "min_publisher_stake_wei": "1000000000000000000",
            "min_validator_stake_wei": "100000000000000000000",
            "quorum_percentage": 67,
            "slash_penalty_critical_bp": 3000,
            "slash_penalty_low_bp": 200,
            "slash_penalty_medium_bp": 1000,
            "unbonding_period_seconds": 1_209_600,
            "vote_timeout_ms": 10_000,
        },
        "feature_flags": {
            "cross_chain": false, "insurance": false, "ml_validation": true,
            "private_registries": true, "threshold_encryption": false,
            "wasm_sandbox": true, "zk_validation": false,
        },
        "l1": {
            "block_explorer": stub_url, "chain_id": L1_CHAIN_ID,
            "min_finality_blocks": 6, "name": "rehearsal-stub",
        },
        "contracts": {
            "staking": STAKING,
            "creg_token": "0x2222222222222222222222222222222222222222",
            "registry": "0x3333333333333333333333333333333333333333",
            "governance": "0x4444444444444444444444444444444444444444",
            "reputation": "0x5555555555555555555555555555555555555555",
            "appeal": zero, "validator_rewards": zero, "vrf": zero, "zk_verifier": zero,
        },
        "bootnodes": [],
        "validator_set": {
            "version": 1, "last_updated": now, "epoch_block_height": 1000,
            "validators": validators,
        },
        "services": {
            "explorer": stub_url, "faucet": stub_url, "ipfs_api": stub_url,
            "ipfs_gateway": stub_url, "metrics": stub_url,
        },
        "signing": {
            "signature_algorithm": "ed25519",
            "signing_key_pubkey_hex": signer.public_key().to_hex(),
            "detached_signature_url": format!("{stub_url}/chain-spec.json.sig"),
        },
    }))
    .expect("rehearsal spec parses");
    spec.genesis_hash = spec.compute_genesis_hash().expect("genesis hash");
    let message = spec.signing_message().expect("signing message");
    let signature = signer.sign(message.as_bytes()).to_hex();
    (spec, signature)
}

// ── Stubs for the spec host, the L1 RPC and IPFS ─────────────────────────────

struct Stub {
    spec: String,
    signature: String,
    started: Instant,
    /// Package archives by CID. An upload must carry exactly these bytes.
    packages: Mutex<HashMap<String, Vec<u8>>>,
}

impl Stub {
    fn head(&self) -> u64 {
        2_000 + self.started.elapsed().as_secs() / 12
    }

    fn block(&self, tag: &Value) -> Value {
        let head = self.head();
        let number = match tag.as_str() {
            Some("earliest") => 0,
            Some(hex) if hex.starts_with("0x") => {
                u64::from_str_radix(&hex[2..], 16).unwrap_or(u64::MAX)
            }
            _ => head,
        };
        if number > head {
            return Value::Null;
        }
        let hash = |n: u64| {
            format!(
                "0x{}",
                common::sha256_hex(format!("stub-block-{n}").as_bytes())
            )
        };
        let zero = format!("0x{}", "0".repeat(64));
        json!({
            "number": format!("0x{number:x}"), "hash": hash(number),
            "parentHash": hash(number.saturating_sub(1)),
            "timestamp": format!("0x{:x}", 1_700_000_000 + number * 12),
            "nonce": "0x0000000000000000", "sha3Uncles": zero,
            "logsBloom": format!("0x{}", "0".repeat(512)), "transactionsRoot": zero,
            "stateRoot": zero, "receiptsRoot": zero,
            "miner": format!("0x{}", "0".repeat(40)), "difficulty": "0x0",
            "totalDifficulty": "0x0", "extraData": "0x", "size": "0x1",
            "gasLimit": "0x1c9c380", "gasUsed": "0x0", "baseFeePerGas": "0x1",
            "mixHash": zero, "transactions": [], "uncles": [],
        })
    }

    fn rpc(&self, call: &Value) -> Value {
        let params = &call["params"];
        let result = match call["method"].as_str().unwrap_or_default() {
            "eth_chainId" => json!(format!("0x{L1_CHAIN_ID:x}")),
            "net_version" => json!(L1_CHAIN_ID.to_string()),
            "eth_blockNumber" => json!(format!("0x{:x}", self.head())),
            "eth_getCode" => json!("0x6001"),
            "eth_getLogs" => json!([]),
            "eth_call" => json!(Self::contract_call(&params[0])),
            "eth_getBlockByNumber" => self.block(&params[0]),
            "eth_getBalance" | "eth_gasPrice" | "eth_getTransactionCount" => json!("0x1"),
            _ => Value::Null,
        };
        json!({ "jsonrpc": "2.0", "id": call["id"], "result": result })
    }

    /// Every address is an active validator and a staked publisher on L1. The
    /// certified transitions decide who may vote, so this grants nothing.
    fn contract_call(call: &Value) -> String {
        let word = |value: u128| format!("{value:064x}");
        let stake = word(1_000_000_000_000_000_000_000);
        let data = call["input"].as_str().or(call["data"].as_str());
        let selector = hex::encode(&alloy::primitives::keccak256("validators(address)")[..4]);
        if data.is_some_and(|data| data.trim_start_matches("0x").starts_with(&selector)) {
            return format!("0x{stake}{}{}", word(2), word(0).repeat(4));
        }
        format!("0x{stake}")
    }
}

fn stub_router(stub: Arc<Stub>) -> Router {
    Router::new()
        .route(
            "/chain-spec.json",
            get(|State(stub): State<Arc<Stub>>| async move { stub.spec.clone() }),
        )
        .route(
            "/chain-spec.json.sig",
            get(|State(stub): State<Arc<Stub>>| async move { stub.signature.clone() }),
        )
        .route(
            "/rpc",
            post(
                |State(stub): State<Arc<Stub>>, Json(body): Json<Value>| async move {
                    Json(match body.as_array() {
                        Some(batch) => batch.iter().map(|call| stub.rpc(call)).collect(),
                        None => stub.rpc(&body),
                    })
                },
            ),
        )
        .route(
            "/api/v0/add",
            post(|State(stub): State<Arc<Stub>>, body: Bytes| async move {
                let packages = stub.packages.lock().expect("stub packages");
                let uploaded = packages.iter().find(|(_, archive)| {
                    body.windows(archive.len())
                        .any(|window| window == archive.as_slice())
                });
                match uploaded {
                    Some((cid, _)) => Ok(Json(json!({ "Name": "package.tgz", "Hash": cid }))),
                    None => Err(StatusCode::BAD_REQUEST),
                }
            }),
        )
        .route(
            "/api/v0/cat",
            post(
                |State(stub): State<Arc<Stub>>, Query(query): Query<HashMap<String, String>>| async move {
                    let packages = stub.packages.lock().expect("stub packages");
                    query
                        .get("arg")
                        .and_then(|cid| packages.get(cid).cloned())
                        .ok_or(StatusCode::NOT_FOUND)
                },
            ),
        )
        .route("/api/v0/pin/add", post(|| async { Json(json!({})) }))
        .route("/api/v0/routing/provide", post(|| async { Json(json!({})) }))
        .with_state(stub)
}

/// A package holding one WASM module whose `main` returns 0, and no scripts.
fn wasm_package(name: &str) -> Vec<u8> {
    const MODULE: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic, version 1
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // type: () -> i32
        0x03, 0x02, 0x01, 0x00, // one function of that type
        0x07, 0x08, 0x01, 0x04, b'm', b'a', b'i', b'n', 0x00, 0x00, // export "main"
        0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x00, 0x0b, // body: i32.const 0
    ];
    let manifest = json!({
        "name": name, "version": "1.0.0", "main": "payload.wasm", "license": "MIT",
        "description": "CREG binary rehearsal package",
    })
    .to_string();
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut archive = tar::Builder::new(encoder);
    for (path, bytes) in [
        ("package/package.json", manifest.as_bytes()),
        ("package/payload.wasm", MODULE),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(&mut header, path, bytes)
            .expect("append package file");
    }
    archive
        .into_inner()
        .and_then(flate2::write::GzEncoder::finish)
        .expect("finish package archive")
}

// ── The fleet of node processes ──────────────────────────────────────────────

struct NodeProcess {
    http_port: u16,
    p2p_port: u16,
    child: Option<Child>,
    starts: usize,
    /// Set once the node has to start from a weak-subjectivity checkpoint.
    checkpoint: Option<String>,
}

struct PreparedPackage {
    id: String,
    content_hash: String,
    file: PathBuf,
}

struct Fleet {
    root: PathBuf,
    _temp: Option<tempfile::TempDir>,
    cli: PathBuf,
    stub_url: String,
    stub: Arc<Stub>,
    spec: ChainSpec,
    scanner_digest: String,
    nodes: Vec<NodeProcess>,
    client: reqwest::Client,
    packages: usize,
}

impl Drop for Fleet {
    fn drop(&mut self) {
        for node in &mut self.nodes {
            stop_child(&mut node.child);
        }
        if std::thread::panicking() {
            for index in 0..self.nodes.len() {
                eprintln!("\n──── last log lines of {} ────", node_id(index));
                eprintln!("{}", tail(&self.log_path(index), 40));
            }
        }
    }
}

fn stop_child(child: &mut Option<Child>) {
    if let Some(mut child) = child.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn tail(path: &Path, lines: usize) -> String {
    let text = std::fs::read(path).unwrap_or_default();
    let text = String::from_utf8_lossy(&text);
    let all: Vec<&str> = text.lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

/// Distinct free loopback ports: all listeners are held until every port is
/// known.
fn free_ports(count: usize) -> Vec<u16> {
    let listeners: Vec<TcpListener> = (0..count)
        .map(|_| TcpListener::bind("127.0.0.1:0").expect("bind a loopback port"))
        .collect();
    listeners
        .iter()
        .map(|listener| listener.local_addr().expect("local address").port())
        .collect()
}

/// Start from an empty environment, so nothing set on the developer's or the
/// CI machine (a Docker-socket override above all) reaches the programs.
fn isolated_command(program: &Path, home: &Path) -> Command {
    let mut command = Command::new(program);
    command.env_clear();
    for name in ["PATH", "SystemRoot", "TEMP", "TMP", "LD_LIBRARY_PATH"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("NO_COLOR", "1")
        .current_dir(home)
        .stdin(Stdio::null());
    command
}

impl Fleet {
    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn data_dir(&self, index: usize) -> PathBuf {
        self.path(&format!("data-{}", node_id(index)))
    }

    fn log_path(&self, index: usize) -> PathBuf {
        let starts = self.nodes.get(index).map_or(0, |node| node.starts);
        self.path(&format!("{}-start-{starts}.log", node_id(index)))
    }

    fn url(&self, index: usize) -> String {
        format!("http://127.0.0.1:{}", self.nodes[index].http_port)
    }

    fn running(&self) -> Vec<usize> {
        (0..self.nodes.len())
            .filter(|index| self.nodes[*index].child.is_some())
            .collect()
    }

    /// Seed files, the scanner bundle and the spec, as an operator holds them.
    fn write_files(&self) {
        let write = |name: &str, text: String| {
            std::fs::write(self.path(name), text).expect("write a rehearsal file");
        };
        let mut readiness_roster = Vec::new();
        for index in 0..self.nodes.len() {
            let (ed, pq) = seeds(index);
            write(&format!("{}.ed", node_id(index)), hex::encode(ed));
            write(&format!("{}.pq", node_id(index)), hex::encode(pq));

            let identity = libp2p::identity::Keypair::generate_ed25519();
            let directory = self.data_dir(index).join("p2p");
            std::fs::create_dir_all(&directory).expect("create the rehearsal P2P directory");
            write_private_fixture(
                &directory.join("identity.key"),
                &identity
                    .to_protobuf_encoding()
                    .expect("encode the rehearsal P2P identity"),
            );
            let token_file = self.path(&format!("{}-readiness.token", node_id(index)));
            write_private_fixture(
                &token_file,
                hex::encode(rand::random::<[u8; 32]>()).as_bytes(),
            );
            readiness_roster.push(json!({
                "node_id": node_id(index),
                "peer_id": identity.public().to_peer_id().to_string(),
                "origin": self.url(index),
                "token_file": token_file,
            }));
        }
        write(
            "transition-readiness.json",
            serde_json::to_string(&readiness_roster)
                .expect("serialize the rehearsal readiness roster"),
        );
        write("publisher.key", hex::encode(PUBLISHER_SEED));
        write("chain-spec.json", self.stub.spec.clone());
        write(
            "candidate.json",
            serde_json::to_string(&member(CANDIDATE)).expect("candidate entry"),
        );
        // A synthetic bundle in the required format. The hashes are hashes of
        // "rehearsal-N", not threat data.
        let entries: HashMap<String, Value> = (0..120)
            .map(|n| {
                (
                    common::sha256_hex(format!("rehearsal-{n}").as_bytes()),
                    json!({ "label": format!("TEST {n}"), "threat_level": 1, "source": "test-fixture" }),
                )
            })
            .collect();
        write(
            "threats.json",
            json!({
                "schema": "creg-threat-db-v1", "source": "https://mb-api.abuse.ch/api/v1/",
                "source_response_sha256": common::sha256_hex(b"rehearsal"),
                "built_at": "TEST FIXTURE", "entries": entries,
            })
            .to_string(),
        );
        write(
            "osv.json",
            json!({
                "schema": "creg-osv-snapshot-v1", "source": "https://api.osv.dev/v1/query",
                "epoch": OSV_EPOCH, "built_at": "TEST FIXTURE",
                "entries": { "npm:creg-rehearsal@0.0.0": [] },
            })
            .to_string(),
        );
    }

    fn node_command(&self, index: usize) -> Command {
        let others = || (0..self.nodes.len()).filter(move |other| *other != index);
        let p2p_seeds: Vec<String> = others()
            .map(|other| format!("/ip4/127.0.0.1/tcp/{}", self.nodes[other].p2p_port))
            .collect();
        let peers: Vec<String> = others().map(|other| self.url(other)).collect();
        let rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
        let mut command = isolated_command(Path::new(env!("CARGO_BIN_EXE_creg-node")), &self.root);
        command
            .env("RUST_LOG", "info")
            .env("CREG_TESTNET", "true")
            .env("CREG_NODE_ID", node_id(index))
            .env("CREG_DATA_DIR", self.data_dir(index))
            .env(
                "CREG_LISTEN",
                format!("127.0.0.1:{}", self.nodes[index].http_port),
            )
            .env(
                "CREG_P2P_LISTEN",
                format!("/ip4/127.0.0.1/tcp/{}", self.nodes[index].p2p_port),
            )
            .env("CREG_P2P_SEEDS", p2p_seeds.join(","))
            .env("CREG_P2P_MAX_PEERS_PER_SUBNET", "16")
            .env("CREG_PEERS", peers.join(","))
            .env(
                "CREG_TRANSITION_READINESS_FILE",
                self.path("transition-readiness.json"),
            )
            .env(
                "CREG_CHAIN_SPEC_URL",
                format!("{}/chain-spec.json", self.stub_url),
            )
            .env("CREG_ETH_RPC", format!("{}/rpc", self.stub_url))
            .env("CREG_IPFS_URL", &self.stub_url)
            .env(
                "CREG_VALIDATOR_KEY_FILE",
                self.path(&format!("{}.ed", node_id(index))),
            )
            .env(
                "CREG_VALIDATOR_PQ_KEY_FILE",
                self.path(&format!("{}.pq", node_id(index))),
            )
            .env("CREG_BLOCK_INTERVAL", "2")
            .env("CREG_YARA_RULES_DIR", rules)
            .env("CREG_THREAT_DB_PATH", self.path("threats.json"))
            .env("CREG_OSV_SNAPSHOT_PATH", self.path("osv.json"))
            .env("CREG_OSV_SNAPSHOT_EPOCH", OSV_EPOCH)
            .env("CREG_OSV_CONSENSUS", "true")
            .env("CREG_OSV_BLOCK_CRITICAL", "true")
            .env("CREG_OSV_LIVE_FALLBACK", "false")
            .env("CREG_SCANNER_PROFILE_DIGEST", &self.scanner_digest);
        // A joining validator never sets CREG_IS_VALIDATOR: its certified
        // admission turns voting on.
        let readiness_token = self.path(&format!("{}-readiness.token", node_id(index)));
        if index == CANDIDATE {
            command.env("CREG_ADMISSION_AUTO_ACTIVATE", "true").env(
                "CREG_TRANSITION_READINESS_TOKEN",
                std::fs::read_to_string(readiness_token).expect("read candidate readiness fixture"),
            );
        } else {
            command
                .env("CREG_IS_VALIDATOR", "true")
                .env("CREG_TRANSITION_READINESS_TOKEN_FILE", readiness_token);
        }
        if let Some(checkpoint) = &self.nodes[index].checkpoint {
            command.env("CREG_WEAK_SUBJECTIVITY_CHECKPOINT", checkpoint);
        }
        command
    }

    /// A node without the pinned digest must refuse to start. Its message
    /// names the digest of the installed bundle, which the fleet then pins.
    fn learn_scanner_digest(&mut self) {
        let output = self
            .node_command(0)
            .output()
            .expect("run creg-node without a pinned scanner profile");
        let text = text_of(&output);
        assert!(
            !output.status.success(),
            "creg-node started without a pinned scanner profile:\n{text}"
        );
        let marker = "scanner profile ";
        let digest = text
            .match_indices(marker)
            .filter_map(|(at, _)| text.get(at + marker.len()..at + marker.len() + 64))
            .find(|word| word.bytes().all(|byte| byte.is_ascii_hexdigit()));
        self.scanner_digest = digest
            .unwrap_or_else(|| panic!("no scanner digest in the refusal:\n{text}"))
            .to_string();
    }

    fn start(&mut self, index: usize) {
        assert!(self.nodes[index].child.is_none(), "node already runs");
        self.nodes[index].starts += 1;
        let log = File::create(self.log_path(index)).expect("create a node log");
        let child = self
            .node_command(index)
            .stdout(log.try_clone().expect("share the node log"))
            .stderr(log)
            .spawn()
            .expect("start creg-node");
        self.nodes[index].child = Some(child);
    }

    /// Kill without a clean shutdown, like a crash or a power cut.
    fn kill(&mut self, index: usize) {
        stop_child(&mut self.nodes[index].child);
    }

    fn assert_alive(&mut self) {
        for index in self.running() {
            let status = self.nodes[index]
                .child
                .as_mut()
                .and_then(|child| child.try_wait().expect("query a node process"));
            assert!(
                status.is_none(),
                "{} stopped by itself with {status:?}",
                node_id(index)
            );
        }
    }

    async fn get(&self, index: usize, path: &str) -> Option<Value> {
        let response = self
            .client
            .get(format!("{}{path}", self.url(index)))
            .send()
            .await
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        response.json().await.ok()
    }

    async fn tip(&self, index: usize) -> Option<u64> {
        self.get(index, "/v1/chain/stats").await?["tip_height"].as_u64()
    }

    async fn votes(&self, index: usize) -> bool {
        self.get(index, "/v1/chain/stats")
            .await
            .is_some_and(|stats| stats["is_validator"] == json!(true))
    }

    async fn block(&self, index: usize, height: u64) -> Option<Block> {
        let value = self.get(index, &format!("/v1/blocks/{height}")).await?;
        serde_json::from_value(value).ok()
    }

    /// Wait until every running node has `height` blocks.
    async fn wait_for_tip(&mut self, height: u64) {
        let started = Instant::now();
        loop {
            self.assert_alive();
            let mut tips = Vec::new();
            for index in self.running() {
                tips.push((node_id(index), self.tip(index).await));
            }
            if tips.iter().all(|(_, tip)| *tip >= Some(height)) {
                println!(
                    "  all running nodes reached block {height} after {:.1} s",
                    started.elapsed().as_secs_f32()
                );
                return;
            }
            assert!(
                started.elapsed() < STEP_TIMEOUT,
                "block {height} did not reach every running node: {tips:?}"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// Wait until every running node is connected to all the others.
    ///
    /// A node announces a new package to its peers once and never repeats it.
    /// A validator that connects later does not learn about the package, so
    /// with no validator to spare the package is dropped after the vote limit.
    /// An operator has to wait for this after a restart too.
    async fn wait_until_connected(&mut self) {
        let started = Instant::now();
        loop {
            self.assert_alive();
            let running = self.running();
            let mut peers = Vec::new();
            for index in &running {
                let stats = self.get(*index, "/v1/chain/stats").await;
                peers.push((
                    node_id(*index),
                    stats.and_then(|stats| stats["peer_count"].as_u64()),
                ));
            }
            if peers
                .iter()
                .all(|(_, count)| count.is_some_and(|count| count as usize + 1 >= running.len()))
            {
                return;
            }
            assert!(
                started.elapsed() < STEP_TIMEOUT,
                "the running nodes did not connect to each other: {peers:?}"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// Whether a node votes on a block above `tip`. Such a block can still be
    /// committed under the current set.
    async fn has_open_round(&self, index: usize, tip: u64) -> bool {
        let rounds = self.get(index, "/v1/consensus/pbft").await;
        let Some(rounds) = rounds.as_ref().and_then(|value| value["rounds"].as_array()) else {
            return true;
        };
        rounds.iter().any(|round| {
            round["block_height"]
                .as_u64()
                .is_none_or(|height| height > tip)
                && !matches!(round["phase"].as_str(), Some("finalised" | "failed"))
        })
    }

    /// Wait until every running node has the same tip, and keeps it without an
    /// open PBFT round for [`QUIET_PERIOD`]: the runbook collects witnesses only
    /// on a quiet chain, because approvals signed outside the nodes do not stop
    /// a block.
    async fn wait_until_quiet(&mut self) {
        let started = Instant::now();
        let (mut quiet_since, mut agreed) = (Instant::now(), None);
        loop {
            self.assert_alive();
            let mut tips = Vec::new();
            for index in self.running() {
                tips.push(self.tip(index).await);
            }
            let mut tip = tips[0].filter(|_| tips.iter().all(|tip| *tip == tips[0]));
            if let Some(height) = tip {
                for index in self.running() {
                    if self.has_open_round(index, height).await {
                        tip = None;
                    }
                }
            }
            if tip.is_none() || tip != agreed {
                (quiet_since, agreed) = (Instant::now(), tip);
            } else if quiet_since.elapsed() >= QUIET_PERIOD {
                return;
            }
            assert!(
                started.elapsed() < STEP_TIMEOUT,
                "the running nodes did not settle on one tip without an open round: {tips:?}"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    async fn wait_until_voting(&mut self, index: usize) {
        let started = Instant::now();
        while !self.votes(index).await {
            self.assert_alive();
            assert!(
                started.elapsed() < STEP_TIMEOUT,
                "{} did not become a validator",
                node_id(index)
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        println!("  {} votes", node_id(index));
    }

    /// Wait until every running node holds the same certified transitions.
    async fn wait_for_transitions(&mut self, heights: &[u64]) {
        let started = Instant::now();
        loop {
            self.assert_alive();
            let mut seen = Vec::new();
            for index in self.running() {
                let history = self.transitions(index).await;
                let effective: Vec<u64> = history
                    .iter()
                    .map(|entry| entry.effective_from_height)
                    .collect();
                seen.push((node_id(index), effective));
            }
            if seen.iter().all(|(_, effective)| effective == heights) {
                return;
            }
            assert!(
                started.elapsed() < STEP_TIMEOUT,
                "transitions {heights:?} did not reach every running node: {seen:?}"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    async fn transitions(&self, index: usize) -> Vec<AuthenticatedValidatorSetSnapshot> {
        self.get(index, "/v1/public/validator-set-transitions")
            .await
            .and_then(|value| serde_json::from_value(value).ok())
            .unwrap_or_default()
    }

    fn creg_command(&self, args: &[&str]) -> Command {
        let evm_key = hex::encode(PUBLISHER_EVM_KEY);
        let mut command = isolated_command(&self.cli, &self.root);
        command
            .env("CREG_CHAIN_ID", CHAIN_ID)
            .env("CREG_GENESIS_HASH", &self.spec.genesis_hash)
            .env("CREG_STAKING_ADDR", STAKING)
            .env("CREG_PUBLISHER_EVM_KEY", evm_key)
            .args(args);
        command
    }

    /// Run the compiled `creg` and return its output.
    async fn creg(&self, args: &[&str]) -> Output {
        let mut command = self.creg_command(args);
        tokio::task::spawn_blocking(move || command.output())
            .await
            .expect("join the creg process")
            .expect("run creg")
    }

    async fn creg_ok(&self, args: &[&str]) -> String {
        let output = self.creg(args).await;
        let text = text_of(&output);
        assert!(output.status.success(), "creg {args:?} failed:\n{text}");
        text
    }

    fn prepare_package(&mut self) -> PreparedPackage {
        self.packages += 1;
        let name = format!("creg-rehearsal-{}-wasm", self.packages);
        let archive = wasm_package(&name);
        let content_hash = common::sha256_hex(&archive);
        let cid = format!("bafkrehearsal{}", &content_hash[..40]);
        let file = self.path(&format!("{name}.tgz"));
        std::fs::write(&file, &archive).expect("write the package");
        self.stub
            .packages
            .lock()
            .expect("stub packages")
            .insert(cid, archive);
        PreparedPackage {
            id: format!("npm:{name}@1.0.0"),
            content_hash,
            file,
        }
    }

    fn publish_command(&self, via: usize, file: &Path) -> Command {
        let evm = alloy::signers::local::PrivateKeySigner::from_slice(&PUBLISHER_EVM_KEY)
            .expect("publisher EVM key")
            .address();
        self.creg_command(&[
            "publish",
            path_str(file),
            "--key-file",
            path_str(&self.path("publisher.key")),
            "--publisher-address",
            &evm.to_string(),
            "--ipfs-url",
            &self.stub_url,
            "--node-url",
            &self.url(via),
        ])
    }

    /// Publish one new package with `creg publish`, wait until every running
    /// node has finalized it, and check the block. Returns the block height.
    async fn publish_and_finalize(&mut self, via: usize, authority: &ValidatorSet) -> u64 {
        self.wait_until_connected().await;
        let package = self.prepare_package();
        let mut height = self.tip(via).await.expect("tip before publishing") + 1;
        let output = tokio::process::Command::from(self.publish_command(via, &package.file))
            .kill_on_drop(true)
            .output()
            .await
            .expect("run creg publish");
        assert!(
            output.status.success(),
            "publish failed: {}",
            text_of(&output)
        );
        println!("  published {}", package.id);
        loop {
            self.wait_for_tip(height).await;
            let block = self.check_block(height, authority).await;
            let published: Vec<String> = block
                .transactions
                .iter()
                .filter_map(Transaction::published_record)
                .map(|record| record.id.canonical())
                .collect();
            if !published.is_empty() {
                assert_eq!(published, [package.id]);
                return height;
            }
            // After a view change the new leader may not hold the package
            // yet. Its block is then empty and the package is in a later one.
            height += 1;
        }
    }

    /// Every running node must hold the same block, made under `authority`,
    /// with a quorum of valid hybrid COMMIT signatures from that set.
    async fn check_block(&self, height: u64, authority: &ValidatorSet) -> Block {
        let mut blocks = Vec::new();
        for index in self.running() {
            let block = self.block(index, height).await;
            blocks.push(block.unwrap_or_else(|| panic!("{} lacks block {height}", node_id(index))));
        }
        let block = blocks.swap_remove(0);
        for other in &blocks {
            assert_eq!(
                other.hash(),
                block.hash(),
                "nodes disagree on block {height}"
            );
        }
        assert_eq!(
            block.header.validator_set_hash,
            canonical_validator_set_hash(authority),
            "block {height} was not made under the certified validator set"
        );
        assert!(
            !block.transactions.is_empty() || block.header.view_number > 0,
            "block {height} is empty although no view change called for it"
        );
        let message = consensus::pbft::pbft_signature_message("commit", &block.hash());
        let mut signers = signers(&block);
        for commit in &block.pbft_signatures {
            let validator = authority
                .validators
                .iter()
                .find(|validator| validator.id == commit.validator_id)
                .unwrap_or_else(|| panic!("{} is outside the set", commit.validator_id));
            common::validator_signature::verify_validator_signature(
                &validator.pubkey,
                validator.pq_pubkey.as_deref(),
                message.as_bytes(),
                &commit.signature,
                commit.pq_signature.as_deref(),
                true,
            )
            .unwrap_or_else(|error| panic!("{}: {error:#}", commit.validator_id));
        }
        signers.dedup();
        let quorum = 2 * authority.validators.len() / 3 + 1;
        assert!(
            signers.len() >= quorum,
            "block {height} has {signers:?}, needs {quorum} signers"
        );
        println!("  block {height}: hybrid COMMITs from {signers:?}");
        block
    }

    /// Certify and submit one roster change with the five operator commands.
    async fn certify_transition(
        &mut self,
        name: &str,
        change: &[&str],
        witnesses: &[usize],
        quorum: usize,
    ) -> AuthenticatedValidatorSetSnapshot {
        self.wait_until_quiet().await;
        let stats = self.get(0, "/v1/chain/stats").await.expect("chain stats");
        let tip_hash = stats["tip_hash"].as_str().expect("tip hash");
        let effective = stats["tip_height"].as_u64().expect("tip height") + 1;
        let spec = self.path("chain-spec.json");
        let unsigned = self.path(&format!("{name}-unsigned.json"));
        let certificate = self.path(&format!("{name}-certified.json"));
        let node_url = self.url(0);
        let prior = ["--spec", path_str(&spec), "--node-url", &node_url];

        let effective_text = effective.to_string();
        let mut build = vec!["validator", "transition", "build"];
        build.extend(prior);
        build.extend(change);
        build.extend(["--effective-height", &effective_text]);
        build.extend(["--previous-block-hash", tip_hash]);
        build.extend(["--out", path_str(&unsigned)]);
        self.creg_ok(&build).await;

        // The node must refuse a snapshot that carries no witness at all.
        let refused = self
            .client
            .post(format!("{node_url}/v1/validator/set-transitions"))
            .header("content-type", "application/json")
            .body(std::fs::read(&unsigned).expect("read the unsigned snapshot"))
            .send()
            .await
            .expect("submit the unsigned snapshot");
        assert_eq!(refused.status().as_u16(), 401, "unsigned snapshot accepted");

        let mut files = Vec::new();
        for witness in witnesses {
            let id = node_id(*witness);
            let out = self.path(&format!("{name}-{id}-witness.json"));
            self.creg_ok(&[
                "validator",
                "transition",
                "sign",
                "--snapshot",
                path_str(&unsigned),
                "--validator-id",
                &id,
                "--ed",
                path_str(&self.path(&format!("{id}.ed"))),
                "--pq",
                path_str(&self.path(&format!("{id}.pq"))),
                "--expected-pubkey",
                &member(*witness).pubkey,
                "--out",
                path_str(&out),
            ])
            .await;
            files.push(out);
        }

        let combine = |files: &[PathBuf], out: &Path| {
            let mut args: Vec<String> = ["validator", "transition", "combine"]
                .iter()
                .chain(&prior)
                .map(ToString::to_string)
                .collect();
            args.extend(["--snapshot".into(), path_str(&unsigned).into()]);
            for file in files {
                args.extend(["--witness".into(), path_str(file).into()]);
            }
            args.extend(["--out".into(), path_str(out).into()]);
            args
        };
        let too_few = combine(&files[..quorum - 1], &self.path("must-not-exist.json"));
        let output = self.creg(&as_strs(&too_few)).await;
        assert!(
            !output.status.success() && !self.path("must-not-exist.json").exists(),
            "{} of {quorum} witnesses were accepted:\n{}",
            quorum - 1,
            text_of(&output)
        );
        self.creg_ok(&as_strs(&combine(&files, &certificate))).await;

        let mut verify = vec!["validator", "transition", "verify"];
        verify.extend(["--certificate", path_str(&certificate)]);
        verify.extend(prior);
        self.creg_ok(&verify).await;
        if name == "admit" {
            let before = self.transitions(0).await.len();
            let try_submit = |client: reqwest::Client, url: String, bytes: Vec<u8>| async move {
                client
                    .post(format!("{url}/v1/validator/set-transitions"))
                    .header("content-type", "application/json")
                    .body(bytes)
                    .send()
                    .await
                    .expect("submit readiness fixture")
            };
            let bytes = std::fs::read(&certificate).expect("read readiness candidate");
            let response = try_submit(self.client.clone(), node_url.clone(), bytes.clone()).await;
            assert_eq!(
                response.status(),
                reqwest::StatusCode::SERVICE_UNAVAILABLE,
                "a delayed candidate must hold the quorum increase"
            );
            assert_eq!(self.transitions(0).await.len(), before);
            self.start(CANDIDATE);
            self.wait_for_tip(effective - 1).await;
            self.wait_until_connected().await;

            self.kill(LEAVER);
            let response = try_submit(self.client.clone(), node_url.clone(), bytes).await;
            assert_eq!(
                response.status(),
                reqwest::StatusCode::SERVICE_UNAVAILABLE,
                "an unavailable incumbent must hold the quorum increase"
            );
            assert_eq!(self.transitions(0).await.len(), before);
            self.start(LEAVER);
            self.wait_for_tip(effective - 1).await;
            self.wait_until_voting(LEAVER).await;
            self.wait_until_connected().await;
            println!("  readiness refused the delayed candidate and unavailable incumbent");
        }
        self.creg_ok(&[
            "validator",
            "transition",
            "submit",
            "--certificate",
            path_str(&certificate),
            "--validator-url",
            &node_url,
        ])
        .await;
        println!("  transition {name} is certified from block {effective}");
        let text = std::fs::read(&certificate).expect("read the certificate");
        serde_json::from_slice(&text).expect("parse the certificate")
    }

    /// Keep only the configured checkpoint in a stopped node's history, as a
    /// node has it after its older history was pruned.
    fn prune_history_to(&self, index: usize, checkpoint: &AuthenticatedValidatorSetSnapshot) {
        let path = self.data_dir(index).join("validator-set-history.json");
        let text = std::fs::read(&path).expect("read the validator-set history");
        let mut history: Vec<Value> = serde_json::from_slice(&text).expect("parse the history");
        let before = history.len();
        history.retain(|entry| {
            entry["effective_from_height"].as_u64() >= Some(checkpoint.effective_from_height)
        });
        assert!(
            history.len() == 1 && before > 1,
            "nothing to prune: {before} entries, {} kept",
            history.len()
        );
        let text = serde_json::to_vec_pretty(&history).expect("write the pruned history");
        std::fs::write(&path, text).expect("write the pruned history");
    }
}

fn write_private_fixture(path: &Path, data: &[u8]) {
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .expect("create a private rehearsal fixture");
    std::io::Write::write_all(&mut file, data).expect("write a private rehearsal fixture");
}

fn text_of(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("UTF-8 path")
}

fn as_strs(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

fn signers(block: &Block) -> Vec<String> {
    let mut signers: Vec<String> = block
        .pbft_signatures
        .iter()
        .map(|commit| commit.validator_id.clone())
        .collect();
    signers.sort();
    signers
}

/// The `creg` program to test, or why the rehearsal cannot run here.
fn prerequisites() -> Result<PathBuf, String> {
    let expected = SigningKey::from_ed25519_seed(&SPEC_SIGNING_SEED)
        .public_key()
        .to_hex();
    if option_env!("CREG_SPEC_SIGNING_PUBKEY") != Some(expected.as_str()) {
        return Err(format!(
            "creg-node was not built with CREG_SPEC_SIGNING_PUBKEY={expected}"
        ));
    }
    if Path::new("/var/run/docker.sock").exists() {
        return Err(
            "/var/run/docker.sock exists and validators refuse to start next to it; \
             stop Docker and remove the socket (this test never sets the override)"
                .into(),
        );
    }
    let cli = Path::new(env!("CARGO_BIN_EXE_creg-node"))
        .with_file_name(format!("creg{}", std::env::consts::EXE_SUFFIX));
    if !cli.is_file() {
        return Err(format!(
            "{} is missing; run `cargo build --locked -p chain-registry-cli --bin creg` first",
            cli.display()
        ));
    }
    Ok(cli)
}

async fn new_fleet(cli: PathBuf) -> Fleet {
    let temp = tempfile::tempdir().expect("rehearsal directory");
    let (root, temp) = match std::env::var_os("CREG_R9_REHEARSAL_DIR") {
        Some(dir) => (PathBuf::from(dir), None),
        None => (temp.path().to_path_buf(), Some(temp)),
    };
    std::fs::create_dir_all(&root).expect("rehearsal directory");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the stub");
    let stub_url = format!("http://{}", listener.local_addr().expect("stub address"));
    let (spec, signature) = signed_spec(&stub_url);
    let stub = Arc::new(Stub {
        spec: serde_json::to_string_pretty(&spec).expect("spec JSON"),
        signature,
        started: Instant::now(),
        packages: Mutex::default(),
    });
    let router = stub_router(Arc::clone(&stub));
    tokio::spawn(async move { axum::serve(listener, router).await });

    let ports = free_ports(2 * (GENESIS_VALIDATORS + 1));
    let nodes = ports
        .chunks(2)
        .map(|pair| NodeProcess {
            http_port: pair[0],
            p2p_port: pair[1],
            child: None,
            starts: 0,
            checkpoint: None,
        })
        .collect();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("HTTP client");
    let mut fleet = Fleet {
        root,
        _temp: temp,
        cli,
        stub_url,
        stub,
        spec,
        scanner_digest: String::new(),
        nodes,
        client,
        packages: 0,
    };
    fleet.write_files();
    fleet.learn_scanner_digest();
    fleet
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compiled_binaries_admit_restart_and_rebuild_a_hybrid_validator() {
    let benchmark = finalized_benchmark::Config::read().expect("benchmark configuration");
    let cli = match prerequisites() {
        Ok(cli) => cli,
        Err(reason) => {
            let required = benchmark.is_some()
                || std::env::var("CREG_REQUIRE_R9_BINARY_REHEARSAL").as_deref() == Ok("1");
            assert!(!required, "R9.1 binary rehearsal cannot run: {reason}");
            eprintln!("SKIPPED R9.1 binary rehearsal: {reason}");
            return;
        }
    };
    println!("[1] a node without the pinned scanner profile refuses to start");
    let mut fleet = new_fleet(cli).await;

    println!("[2] four genesis validators finalize while the candidate is delayed");
    for index in 0..GENESIS_VALIDATORS {
        fleet.start(index);
    }
    fleet.wait_for_tip(0).await;
    for index in 0..GENESIS_VALIDATORS {
        fleet.wait_until_voting(index).await;
    }
    let genesis_set = fleet.spec.to_runtime_validator_set();
    fleet.publish_and_finalize(0, &genesis_set).await;
    assert!(
        !fleet.votes(CANDIDATE).await,
        "the candidate votes before its admission"
    );

    println!("[3] the operator commands admit the candidate");
    let candidate_file = fleet.path("candidate.json");
    let admission = fleet
        .certify_transition(
            "admit",
            &["--add-validator", path_str(&candidate_file)],
            &[0, 1, 2],
            3,
        )
        .await;
    assert_eq!(admission.validators.validators.len(), 5);
    fleet
        .wait_for_transitions(&[admission.effective_from_height])
        .await;
    fleet.wait_until_voting(CANDIDATE).await;

    if let Some(config) = benchmark {
        finalized_benchmark::run(&mut fleet, &admission.validators, config)
            .await
            .expect("five-validator finalized throughput benchmark");
    }

    println!("[4] with one old validator stopped, a block needs the candidate's vote");
    fleet.kill(LEAVER);
    let height = fleet.publish_and_finalize(0, &admission.validators).await;
    assert!(height >= admission.effective_from_height);
    let commits = signers(&fleet.block(0, height).await.expect("the new block"));
    assert!(commits.contains(&node_id(CANDIDATE)), "{commits:?}");

    println!("[5] the candidate helps to remove the stopped validator");
    let removal = fleet
        .certify_transition(
            "remove",
            &["--remove-validator", &node_id(LEAVER)],
            &[0, 1, 2, CANDIDATE],
            4,
        )
        .await;
    assert_eq!(removal.validators.validators.len(), 4);
    let certified = [
        admission.effective_from_height,
        removal.effective_from_height,
    ];
    fleet.wait_for_transitions(&certified).await;
    fleet.publish_and_finalize(1, &removal.validators).await;

    println!("[6] the candidate restarts with its history pruned to the checkpoint");
    fleet.kill(CANDIDATE);
    fleet.prune_history_to(CANDIDATE, &removal);
    let checkpoint = serde_json::to_string(&removal).expect("checkpoint JSON");
    fleet.nodes[CANDIDATE].checkpoint = Some(checkpoint);
    fleet.start(CANDIDATE);
    fleet.wait_until_voting(CANDIDATE).await;
    fleet.kill(SLEEPER);
    let height = fleet.publish_and_finalize(0, &removal.validators).await;
    let commits = signers(&fleet.block(0, height).await.expect("the new block"));
    assert!(commits.contains(&node_id(CANDIDATE)), "{commits:?}");

    println!("[7] the candidate is rebuilt from an empty data directory");
    fleet.kill(CANDIDATE);
    std::fs::remove_dir_all(fleet.data_dir(CANDIDATE)).expect("wipe the candidate");
    fleet.start(CANDIDATE);
    fleet.wait_for_tip(height).await;
    fleet.wait_until_voting(CANDIDATE).await;
    let height = fleet.publish_and_finalize(1, &removal.validators).await;
    let commits = signers(&fleet.block(0, height).await.expect("the new block"));
    assert!(commits.contains(&node_id(CANDIDATE)), "{commits:?}");

    println!("[8] a validator that was down catches up, and all nodes agree");
    fleet.start(SLEEPER);
    fleet.wait_for_tip(height).await;
    fleet.wait_until_voting(SLEEPER).await;
    let height = fleet.publish_and_finalize(0, &removal.validators).await;
    for earlier in 1..=height {
        let authority = if earlier < admission.effective_from_height {
            &genesis_set
        } else if earlier < removal.effective_from_height {
            &admission.validators
        } else {
            &removal.validators
        };
        fleet.check_block(earlier, authority).await;
    }
    println!("R9.1 binary rehearsal complete: {height} hybrid blocks, 2 transitions");
}
