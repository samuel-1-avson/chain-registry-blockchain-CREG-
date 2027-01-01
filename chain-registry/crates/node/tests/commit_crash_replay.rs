//! R-11: a validator that journaled COMMIT survives a crash without signing a
//! conflicting COMMIT.
//!
//! Four in-process validators run PBFT over a loopback libp2p mesh. After a
//! height has finalized, one validator is stopped the way a crash stops it:
//! its tasks are aborted and its in-memory state is dropped, but its data
//! directory is kept. Its durable journal is reopened with `open_existing` and
//! must (a) return the COMMIT it signed for that height and (b) refuse a
//! conflicting COMMIT at the same height and parent. The validator is then
//! restarted from the same directory, the chain advances again and every node
//! agrees on every block hash; a final journal read shows the pre-crash
//! signatures are byte-for-byte unchanged.

use chrono::Utc;
use common::{
    AnalysisBundleRefs, ChainRecord, DeterministicRiskSummary, PackageId, PackageStatus,
    Transaction, Validator, ValidatorSet, ValidatorSignature, ValidatorVote,
};
use ed25519_dalek::{Signer as _, SigningKey};
use node::{
    api, block_producer,
    chain_store::ChainStore,
    config::{CorsConfig, NodeConfig},
    consensus_admission::AttestationStore,
    equivocation_monitor::EquivocationMonitor,
    events::new_event_bus,
    finalized_tx,
    namespace_consensus::NamespaceConsensusConfig,
    p2p::{P2PCommand, P2PHandle, P2PNode},
    pbft_safety::{PbftSigningJournal, PbftVotePhase},
    pending_pool::PendingPool,
    publisher_index::PublisherIndex,
    rate_limit::{RateLimitConfig, RateLimiter},
    state::{ArcSwap, ForcedInclusionTracker, PbftEngine, ValidatorSetSyncStatus},
    validator_set_history, BridgeStatus, NodeState, P2PStatus, SharedState,
};
use std::{
    collections::HashMap,
    net::TcpListener,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tempfile::TempDir;
use tokio::{sync::RwLock, task::JoinHandle};

const CHAIN_ID: &str = "creg-commit-replay";
const PRE_CRASH_HEIGHT: u64 = 2;
const FINAL_HEIGHT: u64 = 5;

fn free_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

#[derive(Clone)]
struct ValidatorKeys {
    id: String,
    ed_seed: [u8; 32],
    ed: SigningKey,
}

fn validator_keys(index: u8) -> ValidatorKeys {
    let ed_seed = [index + 51; 32];
    ValidatorKeys {
        id: format!("replay-{}", index + 1),
        ed_seed,
        ed: SigningKey::from_bytes(&ed_seed),
    }
}

/// A legacy publish signed by every validator. Package votes are not consensus
/// signatures, so the transaction shape is accepted at every height.
fn signed_publish_tx(name: &str, signers: &[&ValidatorKeys]) -> Transaction {
    let canonical = format!("npm:{name}@1.0.0");
    let content_hash = common::sha256_hex(format!("commit-replay-{name}").as_bytes());
    let model_version = "creg-detect-v1.0.0".to_string();
    let analysis_bundles = AnalysisBundleRefs {
        policy_bundle_id: "policy-v1".into(),
        feature_schema_id: "features-v1".into(),
        expert_bundle_id: "experts-v1".into(),
        embedding_model_id: "embeddings-v1".into(),
        index_epoch: "index-epoch-1".into(),
        threshold_profile_id: "thresholds-v1".into(),
        llm_prompt_profile_id: "[REDACTED:CREG_LLM_PROMPT_PROFILE_ID]".into(),
        osv_snapshot_epoch: "osv-off".into(),
    };
    let validator_signatures = signers
        .iter()
        .map(|keys| {
            let validator_pubkey = hex::encode(keys.ed.verifying_key().as_bytes());
            let evidence_digest =
                common::sha256_hex(format!("{canonical}:{content_hash}:evidence").as_bytes());
            let scanner_profile = common::scanner_profile_digest(&model_version, &analysis_bundles);
            let msg = node::gossip::canonical_vote_message(
                &canonical,
                &content_hash,
                true,
                &validator_pubkey,
                &scanner_profile,
                &evidence_digest,
            );
            ValidatorSignature {
                validator_id: keys.id.clone(),
                validator_pubkey,
                signature: hex::encode(keys.ed.sign(msg.as_bytes()).to_bytes()),
                vote: ValidatorVote::Approve,
                signed_at: Utc::now(),
                ml_model_version: model_version.clone(),
                analysis_bundles: analysis_bundles.clone(),
                evidence_digest,
                deterministic_risk: DeterministicRiskSummary::default(),
                is_mandatory: true,
                ..Default::default()
            }
        })
        .collect();

    Transaction::Publish(ChainRecord {
        id: PackageId::new("npm", name, "1.0.0"),
        content_hash,
        ipfs_cid: "bafycommitreplay".into(),
        publisher_pubkey: "pk-commit-replay".into(),
        block_hash: "0".repeat(64),
        published_at: Utc::now(),
        validator_signatures,
        status: PackageStatus::Verified,
        ..Default::default()
    })
}

struct NodeHarness {
    /// Each validator runs on its own runtime, so crashing one is a real
    /// runtime shutdown: every task it spawned dies and releases its RocksDB
    /// handles, exactly like a killed process.
    runtime: Option<tokio::runtime::Runtime>,
    data_dir: PathBuf,
    /// Owns the data directory for a freshly spawned validator. A crashed
    /// validator must hand this out before it is dropped, otherwise the temp
    /// directory (and the journal under test) is deleted.
    temp_dir: Option<TempDir>,
    state: SharedState,
    p2p_handle: P2PHandle,
    p2p_multiaddr: String,
    tx_sender: finalized_tx::FinalizedTxSender,
    http_url: String,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for NodeHarness {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

/// Spawn a validator on a dedicated runtime. The runtime handle is kept so a
/// crash can shut it down without blocking inside the test's async context.
fn spawn_isolated(
    keys: &ValidatorKeys,
    bootstrap: &ValidatorSet,
    resume: Option<&Path>,
) -> NodeHarness {
    let keys = keys.clone();
    let bootstrap = bootstrap.clone();
    let resume = resume.map(Path::to_path_buf);
    let (send, recv) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("validator runtime");
        let mut harness = runtime.block_on(spawn_validator(&keys, &bootstrap, resume.as_deref()));
        harness.runtime = Some(runtime);
        let _ = send.send(harness);
    });
    recv.recv().expect("validator runtime thread")
}

/// Spawn a validator. `resume` re-opens an existing data directory: the chain
/// store, the durable PBFT journal and the validator-set history are reused.
async fn spawn_validator(
    keys: &ValidatorKeys,
    bootstrap: &ValidatorSet,
    resume: Option<&Path>,
) -> NodeHarness {
    let (data_dir, temp_dir) = match resume {
        Some(path) => (path.to_path_buf(), None),
        None => {
            let temp_dir = TempDir::new().expect("temp dir");
            let data_dir = temp_dir.path().to_path_buf();
            (data_dir, Some(temp_dir))
        }
    };
    let resuming = resume.is_some();
    let ed_pub_hex = hex::encode(keys.ed.verifying_key().as_bytes());

    let chain = ChainStore::open(&data_dir).expect("open chain store");
    let genesis_hash = chain
        .get_block_by_height(0)
        .expect("read genesis")
        .expect("genesis present")
        .hash();
    if !resuming {
        validator_set_history::record(&data_dir, 0, bootstrap).expect("seed history");
    }
    chain
        .initialize_pbft_safety_journal(&genesis_hash, &keys.id, &ed_pub_hex)
        .expect("init pbft journal");

    let p2p_multiaddr = format!("/ip4/127.0.0.1/tcp/{}", free_loopback_port());
    let (p2p_node, p2p_handle) = P2PNode::new(&p2p_multiaddr).expect("create p2p");

    let mut cfg = NodeConfig {
        chain_id: CHAIN_ID.into(),
        network_genesis_hash: genesis_hash,
        node_id: keys.id.clone(),
        data_dir: data_dir.clone(),
        p2p_listen: p2p_multiaddr.clone(),
        validator_privkey: Some(hex::encode(keys.ed_seed).into()),
        is_validator: true,
        is_testnet: true,
        block_interval_secs: 1,
        validator_set: bootstrap.clone(),
        ..Default::default()
    };
    for validator in &mut cfg.validator_set.validators {
        validator.status = if validator.id == keys.id {
            "self".into()
        } else {
            "online".into()
        };
    }
    chain
        .configure_namespace_consensus(NamespaceConsensusConfig::from_node_config(&cfg))
        .expect("configure namespace consensus");

    let (tx_sender, tx_receiver) = finalized_tx::channel();
    let event_bus = new_event_bus();
    let store = AttestationStore::for_chain_in_dir(Some(31337), Some(data_dir.clone()));

    let state: SharedState = Arc::new(RwLock::new(NodeState {
        chain,
        pending_pool: PendingPool::open(&data_dir),
        publisher_index: PublisherIndex::new(),
        validator_set_bootstrap: bootstrap.clone(),
        validator_set_snapshot: Arc::new(ArcSwap::from_pointee(cfg.validator_set.clone())),
        validator_set: cfg.validator_set.clone(),
        package_rounds: HashMap::new(),
        package_committees: HashMap::new(),
        config: cfg,
        p2p_status: P2PStatus::default(),
        bridge_status: BridgeStatus::default(),
        vrf_proofs: HashMap::new(),
        decryption_shares: HashMap::new(),
        validator_registrations: HashMap::new(),
        validator_set_sync: ValidatorSetSyncStatus::default(),
        view_change_certs: HashMap::new(),
        reorgs: Vec::new(),
        pbft_engine: PbftEngine::with_config(consensus::pbft::PbftConfig::default()),
        forced_inclusion_tracker: ForcedInclusionTracker::new(),
        sync_lag_blocks: 0,
        sync_max_peer_tip: 0,
        reward_emissions_succeeded: 0,
        reward_emissions_failed: 0,
        reward_emissions_skipped: 0,
        treasury_balance: 0,
        pending_rewards_estimate: 0,
        total_rewards_distributed: 0,
        rewards_pool_balance: 0,
        last_incentives_refresh: None,
        publisher_stake_cache: HashMap::new(),
        equivocation: EquivocationMonitor::disabled(),
    }));

    let p2p_task = {
        let st = Arc::clone(&state);
        let eb = Arc::clone(&event_bus);
        let adm = Arc::clone(&store);
        tokio::spawn(async move {
            let _ = p2p_node.run(st, eb, adm).await;
        })
    };
    let producer_task = tokio::spawn(block_producer::run(
        Arc::clone(&state),
        tx_receiver,
        p2p_handle.clone(),
    ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind http");
    let http_url = format!("http://{}", listener.local_addr().unwrap());
    let router = api::router(
        Arc::clone(&state),
        event_bus,
        RateLimiter::new(RateLimitConfig::default()),
        Arc::clone(&store),
        CorsConfig::default(),
        tx_sender.clone(),
        p2p_handle.clone(),
    );
    let http_task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    NodeHarness {
        runtime: None,
        data_dir,
        temp_dir,
        state,
        p2p_handle,
        p2p_multiaddr,
        tx_sender,
        http_url,
        tasks: vec![p2p_task, producer_task, http_task],
    }
}

/// Open the crashed validator's journal. A crashed process releases the
/// RocksDB lock only once its aborted tasks drop their state clones, so retry
/// briefly instead of racing the runtime.
async fn open_journal(
    data_dir: &Path,
    genesis_hash: &str,
    validator_id: &str,
    validator_pubkey: &str,
) -> PbftSigningJournal {
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    loop {
        match PbftSigningJournal::open_existing(
            data_dir,
            genesis_hash,
            validator_id,
            validator_pubkey,
        ) {
            Ok(journal) => return journal,
            Err(error) if std::time::Instant::now() < deadline => {
                let _ = error;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(error) => panic!("reopen the validator journal: {error:#}"),
        }
    }
}

async fn wait_for_height(nodes: &[&NodeHarness], height: u64, timeout: Duration) {
    tokio::time::timeout(timeout, async {
        loop {
            let mut reached = true;
            for node in nodes {
                if node.state.read().await.chain.tip_height().unwrap_or(0) < height {
                    reached = false;
                    break;
                }
            }
            if reached {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("every live validator reaches height {height}"));
}

async fn connect_mesh(nodes: &[&NodeHarness], expected_peers: usize) {
    for (index, node) in nodes.iter().enumerate() {
        for peer in nodes.iter().skip(index + 1) {
            node.p2p_handle
                .sender
                .send(P2PCommand::Dial {
                    addr: peer.p2p_multiaddr.parse().unwrap(),
                })
                .await
                .unwrap();
        }
    }
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let mut connected = true;
            for node in nodes {
                if node.state.read().await.p2p_status.peers.len() < expected_peers {
                    connected = false;
                    break;
                }
            }
            if connected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("loopback P2P mesh connects");
    tokio::time::sleep(Duration::from_secs(1)).await;
}

/// Finalize one block per height.
///
/// Only the proposer of a height gets its transaction. Given to every node, it
/// would stay queued on the others after the block and make them propose more
/// heights on their own, also while the crashed validator is down. That
/// validator would then need block sync, which this rehearsal does not run.
async fn drive_to(nodes: &[&NodeHarness], from: u64, to: u64, signers: &[&ValidatorKeys]) {
    let candidates: Vec<consensus::vrf::VrfValidator> = signers
        .iter()
        .map(|keys| consensus::vrf::VrfValidator {
            id: keys.id.clone(),
            pubkey: hex::encode(keys.ed.verifying_key().as_bytes()),
            vrf_output: None,
            vrf_proof: None,
        })
        .collect();
    for height in from..=to {
        let tip = nodes[0].state.read().await.chain.tip_hash().unwrap();
        let proposer = &consensus::vrf::rank_proposers(&candidates, &tip)[0];
        let position = signers
            .iter()
            .position(|keys| &keys.id == proposer)
            .expect("the proposer is one of the validators");
        nodes[position]
            .tx_sender
            .send(signed_publish_tx(
                &format!("commit-replay-{height}"),
                signers,
            ))
            .await
            .unwrap();
        wait_for_height(nodes, height, Duration::from_secs(30)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_journaled_commit_survives_a_crash_and_a_restart() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,consensus::pbft=info")
        .try_init();

    let keys: Vec<ValidatorKeys> = (0..4).map(validator_keys).collect();
    let bootstrap = ValidatorSet::new(
        keys.iter()
            .enumerate()
            .map(|(index, keys)| Validator {
                id: keys.id.clone(),
                alias: keys.id.clone(),
                pubkey: hex::encode(keys.ed.verifying_key().as_bytes()),
                eth_address: format!("0x{:040x}", index + 1),
                stake: 100,
                reputation: 100,
                status: "active".into(),
                performance_score: 500,
                contribution_count: 0,
                pq_pubkey: None,
            })
            .collect(),
    );

    let mut nodes = Vec::new();
    for validator in &keys {
        nodes.push(spawn_isolated(validator, &bootstrap, None));
    }

    {
        let refs: Vec<&NodeHarness> = nodes.iter().collect();
        connect_mesh(&refs, 3).await;
        let signers: Vec<&ValidatorKeys> = keys.iter().collect();
        drive_to(&refs, 1, PRE_CRASH_HEIGHT, &signers).await;

        // Reference hashes for every height produced before the crash.
        for height in 1..=PRE_CRASH_HEIGHT {
            let reference = nodes[0]
                .state
                .read()
                .await
                .chain
                .get_block_by_height(height)
                .unwrap()
                .expect("block present");
            for node in &nodes[1..] {
                let block = node
                    .state
                    .read()
                    .await
                    .chain
                    .get_block_by_height(height)
                    .unwrap()
                    .expect("block present");
                assert_eq!(
                    block.hash(),
                    reference.hash(),
                    "nodes disagree at height {height} before the crash"
                );
            }
        }
    }

    // Crash the last validator: abort its tasks, drop its in-memory state,
    // keep its data directory.
    let mut crashed = nodes.pop().expect("a validator to crash");
    let crashed_dir = crashed.data_dir.clone();
    // Keep the crashed validator's data directory alive across the drop.
    let _crashed_temp_dir = crashed.temp_dir.take();
    let genesis_hash = crashed
        .state
        .read()
        .await
        .chain
        .get_block_by_height(0)
        .unwrap()
        .unwrap()
        .hash();
    let crashed_hash_at_pre_crash = nodes[0]
        .state
        .read()
        .await
        .chain
        .get_block_by_height(PRE_CRASH_HEIGHT)
        .unwrap()
        .unwrap()
        .hash();
    drop(crashed);

    // The crashed validator's journal reopens and names exactly the block the
    // live validators finalized, and refuses a conflicting COMMIT at the same
    // height and parent.
    let pre_crash_signatures = {
        let journal = open_journal(
            &crashed_dir,
            &genesis_hash,
            &keys[3].id,
            &hex::encode(keys[3].ed.verifying_key().as_bytes()),
        )
        .await;
        let commits = journal.recovered_commits().expect("read recovered commits");
        let pre_crash = commits
            .iter()
            .find(|(height, ..)| *height == PRE_CRASH_HEIGHT)
            .expect("the crashed validator journaled its COMMIT before the crash")
            .clone();
        assert_eq!(pre_crash.1, {
            nodes[0]
                .state
                .read()
                .await
                .chain
                .get_block_by_height(PRE_CRASH_HEIGHT - 1)
                .unwrap()
                .unwrap()
                .hash()
        });
        assert_eq!(pre_crash.2, crashed_hash_at_pre_crash);

        let conflicting_value = "dd".repeat(32);
        let conflicting_message =
            consensus::pbft::pbft_signature_message("commit", &conflicting_value);
        assert!(
            journal
                .record_decision(
                    PbftVotePhase::Commit,
                    PRE_CRASH_HEIGHT,
                    &pre_crash.1,
                    3,
                    &conflicting_value,
                    &conflicting_message,
                    &hex::encode(keys[3].ed.sign(conflicting_message.as_bytes()).to_bytes()),
                    None,
                )
                .is_err(),
            "a conflicting COMMIT at the crashed height must be refused"
        );
        (
            pre_crash.0,
            pre_crash.1.clone(),
            pre_crash.2.clone(),
            pre_crash.3.clone(),
        )
    };

    // Restart from the same data directory and rejoin the mesh.
    nodes.push(spawn_isolated(&keys[3], &bootstrap, Some(&crashed_dir)));
    {
        let refs: Vec<&NodeHarness> = nodes.iter().collect();
        connect_mesh(&refs, 3).await;
        let signers: Vec<&ValidatorKeys> = keys.iter().collect();
        drive_to(&refs, PRE_CRASH_HEIGHT + 1, FINAL_HEIGHT, &signers).await;
    }

    // The restarted validator serves its API again.
    let health = reqwest::get(format!("{}/v1/public/health", nodes[3].http_url))
        .await
        .expect("GET public health on the restarted validator");
    assert!(health.status().is_success(), "restarted validator health");

    // Every node agrees on every height, including the restarted one.
    let mut canonical = Vec::new();
    for height in 1..=FINAL_HEIGHT {
        let reference = nodes[0]
            .state
            .read()
            .await
            .chain
            .get_block_by_height(height)
            .unwrap()
            .expect("block present");
        for node in &nodes[1..] {
            let block = node
                .state
                .read()
                .await
                .chain
                .get_block_by_height(height)
                .unwrap()
                .expect("block present");
            assert_eq!(
                block.hash(),
                reference.hash(),
                "nodes disagree at height {height} after the restart"
            );
        }
        canonical.push((height, reference.hash()));
    }

    drop(nodes);

    // The durable COMMITs are unchanged after the restart: the same signature
    // for the crashed height and no hash outside the canonical chain.
    let journal = open_journal(
        &crashed_dir,
        &genesis_hash,
        &keys[3].id,
        &hex::encode(keys[3].ed.verifying_key().as_bytes()),
    )
    .await;
    let commits = journal.recovered_commits().expect("read recovered commits");
    assert!(commits.len() >= FINAL_HEIGHT as usize);
    for (height, prev_hash, value_hash, signature, _) in &commits {
        let expected = canonical
            .iter()
            .find(|(candidate, _)| candidate == height)
            .unwrap_or_else(|| panic!("journaled COMMIT at height {height} is canonical"));
        assert_eq!(
            value_hash, &expected.1,
            "durable COMMIT at height {height} matches the chain"
        );
        if *height == PRE_CRASH_HEIGHT {
            assert_eq!(prev_hash, &pre_crash_signatures.1);
            assert_eq!(signature, &pre_crash_signatures.3);
        }
    }
}
