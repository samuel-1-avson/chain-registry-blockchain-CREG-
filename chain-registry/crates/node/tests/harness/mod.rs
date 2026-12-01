//! Shared in-process four-validator harness for the WP-7.2 rehearsals.
//!
//! Every scenario runs in its own test binary (`pbft_view_change`,
//! `pbft_partition_split`, `pbft_equivocation`) so process-wide state - the
//! finalized-transaction buffer, static counters, the tokio runtime - never
//! leaks between scenarios. The harness itself is the one from
//! `commit_crash_replay.rs`: validators run in-process over a loopback libp2p
//! mesh, with real RocksDB data directories under a `TempDir`.

#![allow(dead_code)]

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
    pending_pool::PendingPool,
    publisher_index::PublisherIndex,
    rate_limit::{RateLimitConfig, RateLimiter},
    state::{ArcSwap, ForcedInclusionTracker, PbftEngine, ValidatorSetSyncStatus},
    validator_set_history, BridgeStatus, NodeState, P2PStatus, SharedState,
};
use std::{collections::HashMap, net::TcpListener, path::PathBuf, sync::Arc, time::Duration};
use tempfile::TempDir;
use tokio::{sync::RwLock, task::JoinHandle};

pub const CHAIN_ID: &str = "creg-partition-rehearsal";
pub const NODES: usize = 4;
pub const QUORUM: usize = 3;

pub fn free_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

#[derive(Clone)]
pub struct ValidatorKeys {
    pub id: String,
    pub ed_seed: [u8; 32],
    pub ed: SigningKey,
}

pub fn validator_keys(index: u8) -> ValidatorKeys {
    let ed_seed = [index + 61; 32];
    ValidatorKeys {
        id: format!("partition-{}", index + 1),
        ed_seed,
        ed: SigningKey::from_bytes(&ed_seed),
    }
}

pub fn bootstrap_for(keys: &[ValidatorKeys]) -> ValidatorSet {
    ValidatorSet::new(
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
    )
}

/// Deterministic proposer ordering for a height whose parent is `prev_hash`.
pub fn proposer_ranking(keys: &[ValidatorKeys], prev_hash: &str) -> Vec<String> {
    let active: Vec<consensus::vrf::VrfValidator> = keys
        .iter()
        .map(|keys| consensus::vrf::VrfValidator {
            id: keys.id.clone(),
            pubkey: hex::encode(keys.ed.verifying_key().as_bytes()),
            vrf_output: None,
            vrf_proof: None,
        })
        .collect();
    consensus::vrf::rank_proposers(&active, prev_hash)
}

pub fn signed_publish_tx(name: &str, signers: &[&ValidatorKeys]) -> Transaction {
    let canonical = format!("npm:{name}@1.0.0");
    let content_hash = common::sha256_hex(format!("partition-rehearsal-{name}").as_bytes());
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
        ipfs_cid: "bafypartition".into(),
        publisher_pubkey: "pk-partition".into(),
        block_hash: "0".repeat(64),
        published_at: Utc::now(),
        validator_signatures,
        status: PackageStatus::Verified,
        ..Default::default()
    })
}

pub struct NodeHarness {
    pub data_dir: PathBuf,
    _temp_dir: Option<TempDir>,
    pub state: SharedState,
    pub p2p_handle: P2PHandle,
    pub p2p_multiaddr: String,
    pub tx_sender: finalized_tx::FinalizedTxSender,
    pub http_url: String,
    tasks: Vec<JoinHandle<()>>,
    p2p_task: JoinHandle<()>,
}

impl Drop for NodeHarness {
    fn drop(&mut self) {
        self.p2p_task.abort();
        for task in &self.tasks {
            task.abort();
        }
    }
}

pub async fn spawn_validator(keys: &ValidatorKeys, bootstrap: &ValidatorSet) -> NodeHarness {
    let temp_dir = TempDir::new().expect("temp dir");
    let data_dir = temp_dir.path().to_path_buf();
    let ed_pub_hex = hex::encode(keys.ed.verifying_key().as_bytes());

    let chain = ChainStore::open(&data_dir).expect("open chain store");
    let genesis_hash = chain
        .get_block_by_height(0)
        .expect("read genesis")
        .expect("genesis present")
        .hash();
    validator_set_history::record(&data_dir, 0, bootstrap).expect("seed history");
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
    let equivocation = EquivocationMonitor::new(
        true,
        Some(data_dir.join(node::equivocation_monitor::EVIDENCE_DIR)),
    );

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
        equivocation,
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
        data_dir,
        _temp_dir: Some(temp_dir),
        state,
        p2p_handle,
        p2p_multiaddr,
        p2p_task,
        tx_sender,
        http_url,
        tasks: vec![producer_task, http_task],
    }
}

/// Dial `from` to every node in `to` (one-way dials; libp2p links are
/// bidirectional once established).
pub async fn dial_all(from: &NodeHarness, to: &[&NodeHarness]) {
    for peer in to {
        from.p2p_handle
            .sender
            .send(P2PCommand::Dial {
                addr: peer.p2p_multiaddr.parse().unwrap(),
            })
            .await
            .unwrap();
    }
}

pub async fn wait_for_peers(nodes: &[&NodeHarness], expected: usize, timeout: Duration) {
    tokio::time::timeout(timeout, async {
        loop {
            let mut connected = true;
            for node in nodes {
                if node.state.read().await.p2p_status.peers.len() < expected {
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
    .expect("p2p mesh connects");
    tokio::time::sleep(Duration::from_secs(1)).await;
}

pub async fn wait_for_height(nodes: &[&NodeHarness], height: u64, timeout: Duration) {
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
    .unwrap_or_else(|_| panic!("every listed validator reaches height {height}"));
}

pub async fn block_at(nodes: &[&NodeHarness], height: u64) -> common::Block {
    nodes[0]
        .state
        .read()
        .await
        .chain
        .get_block_by_height(height)
        .unwrap()
        .unwrap_or_else(|| panic!("block {height} present"))
}

/// Wait for a height while feeding a fresh transaction every few seconds.
///
/// After a heal the first view-0 round can be blocked by the PREPARE locks the
/// two islands took for conflicting values; PBFT clears that with a certified
/// view change, and the view-change driver only runs while finalized work is
/// pending or a round is live. Re-feeding transactions keeps the stall clock
/// armed until the certified view publishes the height.
pub async fn wait_for_height_feeding(
    nodes: &[&NodeHarness],
    height: u64,
    signers: &[&ValidatorKeys],
    timeout: Duration,
) {
    let deadline = std::time::Instant::now() + timeout;
    let mut attempt = 0u64;
    loop {
        let tx = signed_publish_tx(&format!("feed-{height}-{attempt}"), signers);
        for node in nodes {
            node.tx_sender.send(tx.clone()).await.unwrap();
        }
        let reached = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let mut all = true;
                for node in nodes {
                    if node.state.read().await.chain.tip_height().unwrap_or(0) < height {
                        all = false;
                        break;
                    }
                }
                if all {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .is_ok();
        if reached {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the healed chain finalizes height {height} after a certified view change"
        );
        attempt += 1;
    }
}

pub async fn drive_to(nodes: &[&NodeHarness], from: u64, to: u64, signers: &[&ValidatorKeys]) {
    for height in from..=to {
        let tx = signed_publish_tx(&format!("partition-{height}"), signers);
        for node in nodes {
            node.tx_sender.send(tx.clone()).await.unwrap();
        }
        wait_for_height(nodes, height, Duration::from_secs(90)).await;
    }
}

/// Perform the view-change vote exchange for `height` through the PBFT engine
/// on every given node and return the certified view.
///
/// The producers normally do this through gossipsub after the stall timeout.
/// The test performs the same steps deterministically (unsigned vote from the
/// engine, signed by the validator key, fed back through
/// `receive_view_change` in every node) so the assertion never depends on when
/// each node's wall-clock timeout fires.
pub async fn certify_view_change(nodes: &[&NodeHarness], height: u64, prev_hash: &str) -> u32 {
    let authority: consensus::ValidatorSet = {
        let state = nodes[0].state.read().await;
        state.validator_set_bootstrap.clone().into()
    };

    let mut votes = Vec::new();
    for node in nodes {
        let mut state = node.state.write().await;
        let validator_id = state.config.node_id.clone();
        let signal = state
            .pbft_engine
            .request_view_change_for_tip(height, prev_hash, &validator_id)
            .unwrap_or_else(|| panic!("{validator_id} produces a view-change vote"));
        let mut vote = signal.vote;
        let signing_keys = state
            .config
            .validator_signing_keys()
            .expect("validator key configuration")
            .expect("validator signing keys present");
        let message = vote.signing_message();
        vote.signature = signing_keys
            .sign_combined_at(
                state.config.vote_v4_activation_height,
                height,
                message.as_bytes(),
            )
            .expect("sign the view-change vote");
        assert_eq!(vote.new_view, 1, "every live validator targets view 1");
        votes.push(vote);
    }

    let mut certified = None;
    for node in nodes {
        let mut state = node.state.write().await;
        for vote in &votes {
            state
                .pbft_engine
                .receive_view_change(vote.clone(), &authority)
                .expect("accept the view-change votes");
        }
        let (view, certificate, _) = state
            .pbft_engine
            .certified_view(height, prev_hash)
            .expect("the votes certify the view");
        assert!(certificate.len() >= QUORUM);
        certified = Some(view);
    }
    certified.expect("at least one live validator")
}
