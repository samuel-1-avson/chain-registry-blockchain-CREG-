//! ADR-017 Increment 4b: four validators cross a signed hybrid activation.
//!
//! Four in-process validators with Ed25519 + ML-DSA-44 keys run PBFT over a
//! loopback libp2p mesh, with hybrid signatures scheduled from genesis (height 1)
//! in `consensus_params`. The rehearsal checks that:
//!
//! 1. every node adopts the schedule and reports 2f+1 enrolment;
//! 2. there is no classical block at all: block 1 is already hybrid;
//! 3. every certificate signature is hybrid over the
//!    domain-separated message, and its Ed25519 half alone does not verify;
//! 4. every publication carries a hybrid committee approval
//!    certificate (ADR-019 2b): a legacy publish is refused at `H`;
//! 5. all four nodes agree on every block;
//! 6. the adoption record refuses a later move of the height, and a lost
//!    record is rebuilt from the hybrid history.
//!
//! This is the R9 shape: no block is ever Ed25519-only.

use chrono::Utc;
use common::{
    ActivationSource, AnalysisBundleRefs, ChainRecord, CommitteeQuorumCertificateV1,
    DeterministicRiskSummary, PackageId, PackageManifest, PackageStatus, PublisherAuthorizationV1,
    Transaction, Validator, ValidatorSet, ValidatorSignature, ValidatorVote, APPROVAL_QC_DOMAIN,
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
    hybrid_activation::{self, AdoptionOutcome},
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

const CHAIN_ID: &str = "creg-hybrid-rehearsal";
const ACTIVATION: u64 = 1;
const BLOCKS: u64 = 5;
/// The Staking contract a CR-07 publisher authorization binds. Nothing here
/// talks to L1: the rehearsal runs no admission or validator-set sync loop.
const STAKING_CONTRACT: &str = "0x1111111111111111111111111111111111111111";
const MODEL_VERSION: &str = "creg-detect-v1.0.0";

fn free_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

struct ValidatorKeys {
    id: String,
    ed_seed: [u8; 32],
    pq_seed: [u8; 32],
    ed: SigningKey,
    pq_pubkey: String,
}

fn validator_keys(index: u8) -> ValidatorKeys {
    let ed_seed = [index + 31; 32];
    let pq_seed = [index + 71; 32];
    let hybrid = common::crypto::SigningKey::hybrid_from_seeds(&ed_seed, &pq_seed);
    ValidatorKeys {
        id: format!("val-{}", index + 1),
        ed_seed,
        pq_seed,
        ed: SigningKey::from_bytes(&ed_seed),
        pq_pubkey: common::validator_signature::validator_mldsa44_pubkey_hex(&hybrid)
            .expect("hybrid key has an ML-DSA-44 half"),
    }
}

fn analysis_bundles() -> AnalysisBundleRefs {
    AnalysisBundleRefs {
        policy_bundle_id: "policy-v1".into(),
        feature_schema_id: "features-v1".into(),
        expert_bundle_id: "experts-v1".into(),
        embedding_model_id: "embeddings-v1".into(),
        index_epoch: "index-epoch-1".into(),
        threshold_profile_id: "thresholds-v1".into(),
        llm_prompt_profile_id: "llm-prompt-v1".into(),
        osv_snapshot_epoch: "osv-off".into(),
    }
}

/// A legacy publish carrying Ed25519 package votes. Valid before `H` only:
/// it has no field for the committee approval certificate.
fn signed_publish_tx(name: &str, signers: &[&ValidatorKeys]) -> Transaction {
    let canonical = format!("npm:{name}@1.0.0");
    let content_hash = common::sha256_hex(format!("hybrid-rehearsal-{name}").as_bytes());
    let model_version = MODEL_VERSION.to_string();
    let analysis_bundles = analysis_bundles();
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
        ipfs_cid: "bafyhybridrehearsal".into(),
        publisher_pubkey: "pk-hybrid-rehearsal".into(),
        block_hash: "0".repeat(64),
        published_at: Utc::now(),
        validator_signatures,
        status: PackageStatus::Verified,
        ..Default::default()
    })
}

/// `personal_sign` over `message` with `key`, as a wallet signs a publish.
fn sign_evm(key: &k256::ecdsa::SigningKey, message: &str) -> String {
    let mut payload = format!("\x19Ethereum Signed Message:\n{}", message.len()).into_bytes();
    payload.extend_from_slice(message.as_bytes());
    let digest = alloy::primitives::keccak256(payload);
    let (signature, recovery) = key
        .sign_prehash_recoverable(digest.as_slice())
        .expect("EVM signature");
    let mut bytes = signature.to_bytes().to_vec();
    bytes.push(recovery.to_byte() + 27);
    hex::encode(bytes)
}

/// What the pipeline finalizes from `H`: a CR-07 publish whose package votes
/// bind the publisher authorization, carrying the committee approval
/// certificate signed with the members' hybrid keys. Block validation refuses
/// a publication at or after `H` without one.
fn certified_publish_tx(
    name: &str,
    signers: &[&ValidatorKeys],
    genesis_hash: &str,
    authority: &[Validator],
) -> Transaction {
    let id = PackageId::new("npm", name, "1.0.0");
    let canonical = id.canonical();
    let content_hash = common::sha256_hex(format!("hybrid-rehearsal-{name}").as_bytes());
    let evidence_digest =
        common::sha256_hex(format!("{canonical}:{content_hash}:evidence").as_bytes());

    // The publisher's keys, derived from the package name.
    let publisher = common::crypto::SigningKey::from_ed25519_seed(&common::sha256(
        format!("publisher-ed25519:{name}").as_bytes(),
    ));
    let publisher_pubkey = publisher.public_key().to_hex();
    let evm = k256::ecdsa::SigningKey::from_slice(&common::sha256(
        format!("publisher-evm:{name}").as_bytes(),
    ))
    .expect("EVM key");
    let point = evm.verifying_key().to_encoded_point(false);
    let address_hash = alloy::primitives::keccak256(&point.as_bytes()[1..]);
    let publisher_address = format!("0x{}", hex::encode(&address_hash.as_slice()[12..]));

    let mut record = ChainRecord {
        id: id.clone(),
        content_hash: content_hash.clone(),
        ipfs_cid: format!("bafy-{name}"),
        publisher_pubkey: publisher_pubkey.clone(),
        publisher_pubkeys: vec![publisher_pubkey.clone()],
        threshold: 1,
        manifest: Some(PackageManifest::default()),
        block_hash: "0".repeat(64),
        published_at: Utc::now(),
        evidence_digest: evidence_digest.clone(),
        status: PackageStatus::Verified,
        ..Default::default()
    };
    let manifest = serde_json::to_vec(record.manifest.as_ref().unwrap()).unwrap();
    let namespace = common::authoritative_package_namespace(&id).unwrap();
    let issued_at = Utc::now().timestamp() - 60;
    let mut authorization = PublisherAuthorizationV1 {
        schema_version: common::PUBLISHER_AUTHORIZATION_SCHEMA_VERSION,
        chain_id: CHAIN_ID.into(),
        genesis_hash: genesis_hash.into(),
        staking_contract: STAKING_CONTRACT.into(),
        publisher_address,
        publisher_ed25519_pubkey: publisher_pubkey,
        publisher_ed25519_signature: String::new(),
        publisher_evm_signature: String::new(),
        nonce: format!("nonce-{name}"),
        issued_at,
        expires_at: u64::try_from(issued_at + 3_600).unwrap(),
        source_hash: "3".repeat(64),
        manifest_hash: common::sha256_hex(&manifest),
        ipfs_cid: record.ipfs_cid.clone(),
        shielded: false,
        key_bundle_sha256: String::new(),
        pgp_signature_sha256: String::new(),
        pgp_public_key_sha256: String::new(),
        ownership_claim: namespace.trim_end_matches('@').into(),
        threshold: 1,
        publisher_pubkeys: record.publisher_pubkeys.clone(),
        signatures: Vec::new(),
        publisher_pq_pubkeys: Vec::new(),
        pq_signatures: Vec::new(),
        ownership_proof: None,
        authority_certificate: None,
    };
    let message = authorization.signing_message(&id, &content_hash);
    let (ed25519, _) = common::publisher_signature::sign_publisher_message(&publisher, &message);
    authorization.signatures = vec![ed25519];
    authorization.publisher_evm_signature = sign_evm(&evm, &message);

    // Package votes bind the authorization and the vote metadata.
    let authorization_digest = authorization.authorization_digest(&id, &content_hash);
    let analysis_bundles = analysis_bundles();
    let scanner_profile = common::scanner_profile_digest(MODEL_VERSION, &analysis_bundles);
    let vote_metadata = consensus::vote_accumulator::vote_metadata_digest(
        true,
        &DeterministicRiskSummary::default(),
        None,
    );
    record.validator_signatures = signers
        .iter()
        .map(|keys| {
            let validator_pubkey = hex::encode(keys.ed.verifying_key().as_bytes());
            let msg = consensus::vote_accumulator::canonical_authorized_vote_message(
                &canonical,
                &content_hash,
                true,
                &validator_pubkey,
                &scanner_profile,
                &evidence_digest,
                &authorization_digest,
                &vote_metadata,
            );
            ValidatorSignature {
                validator_id: keys.id.clone(),
                validator_pubkey,
                signature: hex::encode(keys.ed.sign(msg.as_bytes()).to_bytes()),
                vote: ValidatorVote::Approve,
                signed_at: Utc::now(),
                ml_model_version: MODEL_VERSION.into(),
                analysis_bundles: analysis_bundles.clone(),
                evidence_digest: evidence_digest.clone(),
                deterministic_risk: DeterministicRiskSummary::default(),
                is_mandatory: true,
                ..Default::default()
            }
        })
        .collect();

    // The record names no analysis committee, so the full active set at the
    // authority height signs.
    let mut committee_qc = CommitteeQuorumCertificateV1::new(
        APPROVAL_QC_DOMAIN,
        &canonical,
        &content_hash,
        &evidence_digest,
        &consensus::vote_v4::full_set_committee(authority),
        1,
    );
    for keys in signers {
        let hybrid = common::crypto::SigningKey::hybrid_from_seeds(&keys.ed_seed, &keys.pq_seed);
        committee_qc.add_signature(committee_qc.sign_member(&keys.id, &hybrid));
    }

    Transaction::PublishAuthorizedV1 {
        record,
        authorization,
        committee_qc: Some(committee_qc),
    }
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
    let ed_pub_hex = hex::encode(keys.ed.verifying_key().as_bytes());

    let chain = ChainStore::open(&data_dir).expect("open chain store");
    let genesis_hash = chain.get_block_by_height(0).unwrap().unwrap().hash();
    validator_set_history::record(&data_dir, 0, bootstrap).expect("seed history");
    chain
        .initialize_pbft_safety_journal(&genesis_hash, &keys.id, &ed_pub_hex)
        .expect("init pbft journal");

    // The node adopts the signed upgrade before joining consensus.
    let adoption = hybrid_activation::reconcile(
        &data_dir,
        CHAIN_ID,
        &genesis_hash,
        Some((ACTIVATION, ActivationSource::Genesis)),
        0,
        |_| Ok(None),
    )
    .expect("adopt the scheduled activation");
    assert!(matches!(
        adoption,
        AdoptionOutcome::Adopted(ref record) if record.activation_height == ACTIVATION
    ));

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
        vote_v4_activation_height: Some(ACTIVATION),
        hybrid_activation_source: Some(ActivationSource::Genesis),
        is_validator: true,
        is_testnet: true,
        block_interval_secs: 1,
        validator_set: bootstrap.clone(),
        staking_addr: STAKING_CONTRACT.into(),
        ..Default::default()
    };
    for validator in &mut cfg.validator_set.validators {
        validator.status = if validator.id == keys.id {
            "self".into()
        } else {
            "online".into()
        };
    }
    assert!(
        cfg.validate()
            .iter()
            .all(|error| !error.contains("CREG_VALIDATOR_PQ_KEY")),
        "the ML-DSA-44 seed matches the registered key"
    );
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
        // ADR-017: the engine takes the activation height from the signed
        // spec, exactly as the node binary does.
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
        tasks: vec![p2p_task, producer_task, http_task],
    }
}

async fn wait_for_height(nodes: &[NodeHarness], height: u64, timeout: Duration) {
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
    .unwrap_or_else(|_| panic!("all four validators reach height {height}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn four_validators_cross_a_signed_hybrid_activation() {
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
                pq_pubkey: Some(keys.pq_pubkey.clone()),
            })
            .collect(),
    );

    let mut nodes = Vec::new();
    for validator in &keys {
        nodes.push(spawn_validator(validator, &bootstrap).await);
    }

    // Full loopback mesh.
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
            for node in &nodes {
                if node.state.read().await.p2p_status.peers.len() < 3 {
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

    // 1. Before H every node reports the schedule and 2f+1 enrolment.
    let http = reqwest::Client::new();
    let readiness: common::validator_signature::HybridActivationReadinessV1 = http
        .get(format!(
            "{}/v1/public/consensus/hybrid-activation",
            nodes[0].http_url
        ))
        .send()
        .await
        .expect("GET hybrid-activation")
        .error_for_status()
        .expect("readiness endpoint answers")
        .json()
        .await
        .expect("readiness json");
    assert_eq!(readiness.chain_id, CHAIN_ID);
    assert_eq!(readiness.activation_height, Some(ACTIVATION));
    assert_eq!(readiness.activation_source, Some(ActivationSource::Genesis));
    assert_eq!(readiness.active_validators, 4);
    assert_eq!(readiness.enrolled_validators, 4);
    assert_eq!(readiness.required_validators, 3);
    assert!(readiness.ready && readiness.not_enrolled.is_empty());

    // 2. Produce blocks 1..=5, one publication each, across H = 3: legacy
    //    before H, certified from it.
    let signers: Vec<&ValidatorKeys> = keys.iter().collect();
    let genesis_hash = nodes[0]
        .state
        .read()
        .await
        .config
        .network_genesis_hash
        .clone();
    for height in 1..=BLOCKS {
        let name = format!("hybrid-rehearsal-{height}");
        let tx = if height < ACTIVATION {
            signed_publish_tx(&name, &signers)
        } else {
            certified_publish_tx(&name, &signers, &genesis_hash, &bootstrap.validators)
        };
        for node in &nodes {
            node.tx_sender.send(tx.clone()).await.unwrap();
        }
        wait_for_height(&nodes, height, Duration::from_secs(30)).await;
    }

    // 3. Certificates follow the height rule, and all nodes agree.
    for height in 1..=BLOCKS {
        let reference = nodes[0]
            .state
            .read()
            .await
            .chain
            .get_block_by_height(height)
            .unwrap()
            .expect("block present");
        let block_hash = reference.hash();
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
                block_hash,
                "nodes disagree at height {height}"
            );
        }

        let hybrid = height >= ACTIVATION;
        assert_eq!(
            reference.header.status_root.is_some(),
            hybrid,
            "status_root follows the activation at height {height}"
        );
        if hybrid {
            assert!(
                reference.transactions.iter().any(|tx| matches!(
                    tx,
                    Transaction::PublishAuthorizedV1 {
                        committee_qc: Some(_),
                        ..
                    }
                )),
                "a certified publication at height {height}"
            );
            assert!(
                !reference
                    .transactions
                    .iter()
                    .any(|tx| matches!(tx, Transaction::Publish(_))),
                "no legacy publication at height {height}"
            );
        }
        assert_eq!(
            hybrid_activation::block_has_hybrid_certificate(&reference),
            hybrid,
            "certificate scheme at height {height}"
        );
        assert!(
            reference.pbft_signatures.len() >= 3,
            "a 2f+1 certificate at height {height}"
        );
        let message = consensus::pbft::pbft_signature_message("commit", &block_hash);
        for signature in &reference.pbft_signatures {
            let validator = bootstrap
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
            if hybrid {
                // The Ed25519 half signs M', so it is no classical signature.
                assert!(common::validator_signature::verify_validator_signature(
                    &validator.pubkey,
                    None,
                    message.as_bytes(),
                    &signature.signature,
                    None,
                    false,
                )
                .is_err());
            } else {
                assert!(signature.pq_signature.is_none());
            }
        }
    }

    // 4. The adoption record holds the schedule against the stored history.
    let node = &nodes[0];
    let s = node.state.read().await;
    let genesis_hash = s.config.network_genesis_hash.clone();
    let history = |height: u64| -> anyhow::Result<Option<bool>> {
        Ok(s.chain
            .get_block_by_height(height)?
            .map(|block| hybrid_activation::block_has_hybrid_certificate(&block)))
    };
    let unchanged = hybrid_activation::reconcile(
        &node.data_dir,
        CHAIN_ID,
        &genesis_hash,
        Some((ACTIVATION, ActivationSource::Genesis)),
        BLOCKS,
        history,
    )
    .unwrap();
    assert!(matches!(unchanged, AdoptionOutcome::Unchanged(_)));
    let moved = hybrid_activation::reconcile(
        &node.data_dir,
        CHAIN_ID,
        &genesis_hash,
        Some((BLOCKS + 10, ActivationSource::Upgrade)),
        BLOCKS,
        history,
    );
    assert!(
        moved.is_err(),
        "a node past H refuses a spec that moves the activation"
    );
    let withdrawn = hybrid_activation::reconcile(
        &node.data_dir,
        CHAIN_ID,
        &genesis_hash,
        None,
        BLOCKS,
        history,
    );
    assert!(
        withdrawn.is_err(),
        "a node past H refuses a spec that withdraws the activation"
    );

    // A lost record is rebuilt from history that switches exactly at H.
    std::fs::remove_file(hybrid_activation::adoption_path(&node.data_dir)).unwrap();
    let rebuilt = hybrid_activation::reconcile(
        &node.data_dir,
        CHAIN_ID,
        &genesis_hash,
        Some((ACTIVATION, ActivationSource::Genesis)),
        BLOCKS,
        history,
    )
    .unwrap();
    assert!(matches!(rebuilt, AdoptionOutcome::Adopted(_)));
    std::fs::remove_file(hybrid_activation::adoption_path(&node.data_dir)).unwrap();
    assert!(
        hybrid_activation::reconcile(
            &node.data_dir,
            CHAIN_ID,
            &genesis_hash,
            Some((ACTIVATION + 1, ActivationSource::Upgrade)),
            BLOCKS,
            history,
        )
        .is_err(),
        "history that switched at another height does not match the schedule"
    );
}
