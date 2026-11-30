//! ADR-017 Increment 4c: a validator rotates its ML-DSA-44 key on a running
//! hybrid chain.
//!
//! Four in-process validators run hybrid PBFT from height 2 over a loopback
//! libp2p mesh. Validator 1 holds its current seed and a next seed
//! (`CREG_VALIDATOR_PQ_KEY_NEXT`), registers the new key with a
//! `creg-pq-rotation-v1` statement signed by the current key, and the four
//! validators certify the key update for the next height through the
//! ordinary admission loop, with hybrid transition approvals gossiped
//! between them. The rehearsal checks that:
//!
//! 1. every node certifies validator 1's new key from the same height `E`,
//!    and only that key changes;
//! 2. validator 1 switches seeds when the rotation installs, without a
//!    restart;
//! 3. its COMMIT signatures verify with the old key below `E` and only with
//!    the new key from it;
//! 4. every certificate verifies against the certified set at its height,
//!    and all nodes agree on every block.

use alloy::{
    primitives::keccak256,
    signers::{local::PrivateKeySigner, Signer as _},
};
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
    consensus_admission::{self, AttestationStore},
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

const CHAIN_ID: &str = "creg-pq-rotation-rehearsal";
const ACTIVATION: u64 = 2;
/// Blocks produced from the rotation's effective height on.
const BLOCKS_AFTER_ROTATION: u64 = 2;
/// Foundry's public test keys 1..=4.
const EVM_KEYS: [&str; 4] = [
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
    "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
];

fn free_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn mldsa44_pubkey(ed_seed: &[u8; 32], pq_seed: &[u8; 32]) -> String {
    let hybrid = common::crypto::SigningKey::hybrid_from_seeds(ed_seed, pq_seed);
    common::validator_signature::validator_mldsa44_pubkey_hex(&hybrid).expect("hybrid key")
}

struct ValidatorKeys {
    id: String,
    ed_seed: [u8; 32],
    pq_seed: [u8; 32],
    next_pq_seed: Option<[u8; 32]>,
    ed: SigningKey,
    evm: PrivateKeySigner,
    pq_pubkey: String,
}

impl ValidatorKeys {
    fn new(index: u8) -> Self {
        let ed_seed = [index + 41; 32];
        let pq_seed = [index + 81; 32];
        Self {
            id: format!("val-{}", index + 1),
            ed_seed,
            pq_seed,
            // Only validator 1 rotates.
            next_pq_seed: (index == 0).then_some([index + 121; 32]),
            ed: SigningKey::from_bytes(&ed_seed),
            evm: EVM_KEYS[usize::from(index)].parse().unwrap(),
            pq_pubkey: mldsa44_pubkey(&ed_seed, &pq_seed),
        }
    }

    fn ed_pubkey(&self) -> String {
        hex::encode(self.ed.verifying_key().as_bytes())
    }

    fn evm_address(&self) -> String {
        format!("0x{:040x}", self.evm.address())
    }

    fn next_pq_pubkey(&self) -> String {
        mldsa44_pubkey(&self.ed_seed, &self.next_pq_seed.expect("next seed"))
    }
}

/// A legacy publish with Ed25519 package votes, valid on both sides of the
/// activation height (it is only rejected after namespace activation).
fn signed_publish_tx(name: &str, signers: &[ValidatorKeys]) -> Transaction {
    let canonical = format!("npm:{name}@1.0.0");
    let content_hash = common::sha256_hex(format!("pq-rotation-{name}").as_bytes());
    let model_version = "creg-detect-v1.0.0".to_string();
    let analysis_bundles = AnalysisBundleRefs {
        policy_bundle_id: "policy-v1".into(),
        feature_schema_id: "features-v1".into(),
        expert_bundle_id: "experts-v1".into(),
        embedding_model_id: "embeddings-v1".into(),
        index_epoch: "index-epoch-1".into(),
        threshold_profile_id: "thresholds-v1".into(),
        llm_prompt_profile_id: "llm-prompt-v1".into(),
        osv_snapshot_epoch: "osv-off".into(),
    };
    let validator_signatures = signers
        .iter()
        .map(|keys| {
            let validator_pubkey = keys.ed_pubkey();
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
        ipfs_cid: "bafypqrotation".into(),
        publisher_pubkey: "pk-pq-rotation".into(),
        block_hash: "0".repeat(64),
        published_at: Utc::now(),
        validator_signatures,
        status: PackageStatus::Verified,
        ..Default::default()
    })
}

/// The registration `creg validator onboard --rotate-pq-key` sends: the
/// identity proofs, the new key's binding, and the rotation signed with the
/// current key.
async fn rotation_registration(keys: &ValidatorKeys) -> serde_json::Value {
    let nonce = "pq-rotation-nonce-1";
    let message = common::validator_identity_registration_message(
        CHAIN_ID,
        &keys.evm_address(),
        &keys.id,
        &keys.ed_pubkey(),
        nonce,
    );
    let digest = keccak256(format!(
        "\x19Ethereum Signed Message:\n{}{}",
        message.len(),
        message
    ));
    let evm_signature = keys.evm.sign_hash(&digest).await.unwrap();
    let current = common::crypto::SigningKey::hybrid_from_seeds(&keys.ed_seed, &keys.pq_seed);
    let next = common::crypto::SigningKey::hybrid_from_seeds(
        &keys.ed_seed,
        &keys.next_pq_seed.expect("next seed"),
    );
    let binding = common::PqKeyBindingV1::sign_with(keys.id.as_str(), CHAIN_ID, &next).unwrap();
    let rotation =
        common::sign_pq_key_rotation(&keys.id, CHAIN_ID, &current, &binding.pq_pubkey).unwrap();
    serde_json::json!({
        "evm_address": keys.evm_address(),
        "node_id": keys.id,
        "ed25519_pubkey": keys.ed_pubkey(),
        "alias": keys.id,
        "nonce": nonce,
        "evm_signature": format!("0x{}", hex::encode(evm_signature.as_bytes())),
        "ed25519_signature": hex::encode(keys.ed.sign(message.as_bytes()).to_bytes()),
        "pq_pubkey": binding.pq_pubkey,
        "pq_binding_signature": binding.compact_signature(),
        "pq_previous_pubkey": keys.pq_pubkey,
        "pq_rotation_signature": rotation,
    })
}

struct NodeHarness {
    data_dir: PathBuf,
    _temp_dir: TempDir,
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
    }
}

async fn spawn_validator(keys: &ValidatorKeys, bootstrap: &ValidatorSet) -> NodeHarness {
    let temp_dir = TempDir::new().expect("temp dir");
    let data_dir = temp_dir.path().to_path_buf();

    let chain = ChainStore::open(&data_dir).expect("open chain store");
    let genesis_hash = chain.get_block_by_height(0).unwrap().unwrap().hash();
    validator_set_history::record(&data_dir, 0, bootstrap).expect("seed history");
    chain
        .initialize_pbft_safety_journal(&genesis_hash, &keys.id, &keys.ed_pubkey())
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
        validator_pq_seed: Some(hex::encode(keys.pq_seed).into()),
        validator_pq_seed_next: keys.next_pq_seed.map(|seed| hex::encode(seed).into()),
        vote_v4_activation_height: Some(ACTIVATION),
        hybrid_activation_source: Some(common::ActivationSource::Upgrade),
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
        pbft_engine: PbftEngine::with_config(consensus::pbft::PbftConfig {
            hybrid_activation_height: Some(ACTIVATION),
            ..consensus::pbft::PbftConfig::default()
        }),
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
    // The admission loop also runs the ML-DSA-44 key updates.
    let admission_task = tokio::spawn(consensus_admission::run_with_interval(
        Arc::clone(&state),
        Arc::clone(&store),
        p2p_handle.clone(),
        Duration::from_millis(250),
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
        _temp_dir: temp_dir,
        state,
        p2p_handle,
        p2p_multiaddr,
        tx_sender,
        http_url,
        tasks: vec![p2p_task, producer_task, admission_task, http_task],
    }
}

async fn wait_until<F, Fut>(what: &str, timeout: Duration, mut condition: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    tokio::time::timeout(timeout, async {
        while !condition().await {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

async fn produce_block(nodes: &[NodeHarness], keys: &[ValidatorKeys], height: u64) {
    let tx = signed_publish_tx(&format!("pq-rotation-{height}"), keys);
    for node in nodes {
        node.tx_sender.send(tx.clone()).await.unwrap();
    }
    wait_until(
        &format!("all validators at height {height}"),
        Duration::from_secs(90),
        move || async move {
            for node in nodes {
                if node.state.read().await.chain.tip_height().unwrap_or(0) < height {
                    return false;
                }
            }
            true
        },
    )
    .await;
}

fn certified_key(node: &NodeHarness, bootstrap: &ValidatorSet, height: u64, id: &str) -> String {
    validator_set_history::verification_set_at(&node.data_dir, height, bootstrap)
        .unwrap()
        .validators
        .iter()
        .find(|validator| validator.id == id)
        .and_then(|validator| validator.pq_pubkey.clone())
        .expect("certified ML-DSA-44 key")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_validator_rotates_its_ml_dsa_key_on_a_running_hybrid_chain() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,consensus::pbft=info")
        .try_init();
    // Sign the pending key update without the production quiet period.
    std::env::set_var("CREG_PQ_ENROLLMENT_QUIET_SECS", "0");

    let keys: Vec<ValidatorKeys> = (0..4).map(ValidatorKeys::new).collect();
    let rotating = &keys[0];
    let old_pq = rotating.pq_pubkey.clone();
    let new_pq = rotating.next_pq_pubkey();
    assert_ne!(old_pq, new_pq);
    let bootstrap = ValidatorSet::new(
        keys.iter()
            .map(|keys| Validator {
                id: keys.id.clone(),
                alias: keys.id.clone(),
                pubkey: keys.ed_pubkey(),
                eth_address: keys.evm_address(),
                stake: 100,
                reputation: 100,
                status: "active".into(),
                performance_score: 500,
                contribution_count: 0,
                pq_pubkey: Some(keys.pq_pubkey.clone()),
            })
            .collect(),
    );

    let mut nodes = Vec::new();
    for validator in &keys {
        nodes.push(spawn_validator(validator, &bootstrap).await);
    }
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
    let (nodes_ref, bootstrap_ref, new_pq_ref) = (&nodes, &bootstrap, &new_pq);
    wait_until(
        "the P2P mesh",
        Duration::from_secs(15),
        move || async move {
            for node in nodes_ref {
                if node.state.read().await.p2p_status.peers.len() < 3 {
                    return false;
                }
            }
            true
        },
    )
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;

    // Block 1 is classical, block 2 hybrid under the original keys.
    for height in 1..=ACTIVATION {
        produce_block(&nodes, &keys, height).await;
    }

    // 1. Validator 1 registers its new key with a rotation by the old one,
    //    and the validators certify the key update for the next height.
    let response = reqwest::Client::new()
        .post(format!("{}/v1/validator/register", nodes[0].http_url))
        .json(&rotation_registration(rotating).await)
        .send()
        .await
        .expect("POST /v1/validator/register");
    assert_eq!(response.status(), reqwest::StatusCode::ACCEPTED);
    wait_until(
        "every node to certify the rotated key",
        Duration::from_secs(60),
        move || async move {
            for node in nodes_ref {
                let next = node
                    .state
                    .read()
                    .await
                    .chain
                    .tip_height()
                    .unwrap_or(0)
                    .saturating_add(1);
                if certified_key(node, bootstrap_ref, next, &rotating.id) != *new_pq_ref {
                    return false;
                }
            }
            true
        },
    )
    .await;
    // Copies of earlier transactions can add blocks while the approvals are
    // collected, so the effective height is read from certified history.
    let rotation_height = |node: &NodeHarness| {
        validator_set_history::latest_certified_transition(&node.data_dir)
            .unwrap()
            .expect("certified key update")
            .effective_from_height
    };
    let rotation = rotation_height(&nodes[0]);
    assert!(
        rotation > ACTIVATION,
        "the rotation follows hybrid activation"
    );
    for node in &nodes {
        assert_eq!(rotation_height(node), rotation, "one certified rotation");
        let before =
            validator_set_history::verification_set_at(&node.data_dir, rotation - 1, &bootstrap)
                .unwrap();
        let after =
            validator_set_history::verification_set_at(&node.data_dir, rotation, &bootstrap)
                .unwrap();
        for (old, new) in before.validators.iter().zip(&after.validators) {
            let mut unchanged = new.clone();
            if new.id == rotating.id {
                assert_eq!(old.pq_pubkey.as_deref(), Some(old_pq.as_str()));
                unchanged.pq_pubkey = old.pq_pubkey.clone();
            }
            assert_eq!(
                serde_json::to_value(&unchanged).unwrap(),
                serde_json::to_value(old).unwrap(),
                "the key update changes only the rotated key"
            );
        }
    }

    // 2. Validator 1 switched seeds when the rotation installed.
    wait_until(
        "validator 1 to sign with its next seed",
        Duration::from_secs(10),
        move || async move {
            nodes_ref[0]
                .state
                .read()
                .await
                .config
                .validator_mldsa44_pubkeys()
                .unwrap()
                .0
                .as_deref()
                == Some(new_pq_ref.as_str())
        },
    )
    .await;

    let last = rotation + BLOCKS_AFTER_ROTATION;
    for height in rotation..=last {
        produce_block(&nodes, &keys, height).await;
    }

    // 3 and 4. Certificates follow the certified set at each height.
    for height in 1..=last {
        let reference = nodes[0]
            .state
            .read()
            .await
            .chain
            .get_block_by_height(height)
            .unwrap()
            .expect("block present");
        let block_hash = reference.hash();
        let message = consensus::pbft::pbft_signature_message("commit", &block_hash);
        let hybrid = height >= ACTIVATION;
        let mut copies = Vec::new();
        for node in &nodes {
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
                block_hash,
                "nodes disagree at height {height}"
            );
            let authority =
                validator_set_history::verification_set_at(&node.data_dir, height, &bootstrap)
                    .unwrap();
            assert!(block.pbft_signatures.len() >= 3);
            for signature in &block.pbft_signatures {
                let validator = authority
                    .validators
                    .iter()
                    .find(|validator| validator.id == signature.validator_id)
                    .expect("certificate signer is a validator");
                common::validator_signature::verify_validator_signature(
                    &validator.pubkey,
                    validator.pq_pubkey.as_deref(),
                    message.as_bytes(),
                    &signature.signature,
                    signature.pq_signature.as_deref(),
                    hybrid,
                )
                .unwrap_or_else(|error| {
                    panic!(
                        "{} COMMIT at height {height} does not verify: {error:#}",
                        signature.validator_id
                    )
                });
            }
            copies.push(block);
        }

        // Validator 1's COMMIT, from any node's copy of the certificate (its
        // own node always holds it).
        if !hybrid {
            continue;
        }
        let own = copies
            .iter()
            .flat_map(|block| block.pbft_signatures.iter())
            .find(|signature| signature.validator_id == rotating.id)
            .expect("validator 1 signed the block");
        let verifies_with = |pq_pubkey: &str| {
            common::validator_signature::verify_validator_signature(
                &rotating.ed_pubkey(),
                Some(pq_pubkey),
                message.as_bytes(),
                &own.signature,
                own.pq_signature.as_deref(),
                true,
            )
            .is_ok()
        };
        let (signed_with, not_with) = if height < rotation {
            (&old_pq, &new_pq)
        } else {
            (&new_pq, &old_pq)
        };
        assert!(verifies_with(signed_with), "validator 1 at height {height}");
        assert!(
            !verifies_with(not_with),
            "validator 1 at height {height} used the wrong key"
        );
    }
}
