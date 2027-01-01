use super::*;
use crate::{
    consensus_admission::AttestationStore,
    events::new_event_bus,
    p2p::P2PHandle,
    pending_pool::PendingPool,
    publisher_index::PublisherIndex,
    rate_limit::{RateLimitConfig, RateLimiter},
    BridgeStatus, P2PStatus,
};
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    routing::post,
    Json, Router,
};
use common::proto::{registry_service_server::RegistryService, SubmitRequest};
use common::{ChainRecord, PackageId, PackageManifest, PackageStatus, Transaction};
use ed25519_dalek::{Signer, SigningKey};
use k256::ecdsa::SigningKey as K256SigningKey;
use rand::rngs::OsRng;
use serde_json::Value;
use std::{collections::HashMap, sync::Arc};
use tempfile::TempDir;
use tokio::{
    net::TcpListener,
    sync::{mpsc, Mutex, RwLock},
};
use tonic::{Code, Request as GrpcRequest};
use tower::ServiceExt;

fn api_env_lock() -> &'static Mutex<()> {
    crate::config::global_test_env_lock()
}

#[test]
fn validator_transition_record_errors_have_stable_http_classification() {
    use crate::validator_set_history::RecordAuthenticatedError;

    assert_eq!(
        validator_transition_record_status(&RecordAuthenticatedError::InvalidCertificate(
            "insufficient quorum".into()
        )),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        validator_transition_record_status(&RecordAuthenticatedError::Conflict(
            "persisted authority differs".into()
        )),
        StatusCode::CONFLICT
    );
    assert_eq!(
        validator_transition_record_status(&RecordAuthenticatedError::Persistence {
            source: anyhow::Error::new(std::io::Error::other("disk unavailable")),
        }),
        StatusCode::INTERNAL_SERVER_ERROR
    );
}

struct EnvRestore {
    key: &'static str,
    previous: Option<String>,
}

impl EnvRestore {
    fn set(key: &'static str, value: impl AsRef<str>) -> Self {
        let previous = std::env::var(key).ok();
        std::env::set_var(key, value.as_ref());
        Self { key, previous }
    }

    fn remove(key: &'static str) -> Self {
        let previous = std::env::var(key).ok();
        std::env::remove_var(key);
        Self { key, previous }
    }
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        match &self.previous {
            Some(value) => std::env::set_var(self.key, value),
            None => std::env::remove_var(self.key),
        }
    }
}

fn make_keypair() -> (SigningKey, String) {
    let sk = SigningKey::generate(&mut OsRng);
    let pk = hex::encode(sk.verifying_key().as_bytes());
    (sk, pk)
}

fn make_evm_keypair() -> (K256SigningKey, String) {
    let signing_key = K256SigningKey::random(&mut OsRng);
    let uncompressed = signing_key.verifying_key().to_encoded_point(false);
    let hashed = keccak256(&uncompressed.as_bytes()[1..]);
    let address = Address::from_slice(&hashed.as_slice()[12..])
        .to_string()
        .to_ascii_lowercase();
    (signing_key, address)
}

fn sign_evm_personal_message(signing_key: &K256SigningKey, message: &str) -> String {
    let digest = ethereum_personal_message_digest(message);
    let (signature, recovery_id) = signing_key
        .sign_prehash_recoverable(digest.as_slice())
        .expect("test EVM signature should be produced");
    let mut bytes = [0u8; 65];
    bytes[..64].copy_from_slice(&signature.to_bytes());
    bytes[64] = recovery_id.to_byte() + 27;
    hex::encode(bytes)
}

fn identity_proof_request(
    chain_id: &str,
    evm_signing_key: &K256SigningKey,
    evm_address: &str,
    ed25519_signing_key: &SigningKey,
    ed25519_pubkey: &str,
) -> serde_json::Value {
    let node_id = "node-1";
    let nonce = "registration-test-nonce";
    let message = validator_identity_registration_message(
        chain_id,
        evm_address,
        node_id,
        ed25519_pubkey,
        nonce,
    );
    serde_json::json!({
        "evm_address": evm_address,
        "node_id": node_id,
        "ed25519_pubkey": ed25519_pubkey,
        "nonce": nonce,
        "evm_signature": sign_evm_personal_message(evm_signing_key, &message),
        "ed25519_signature": hex::encode(ed25519_signing_key.sign(message.as_bytes()).to_bytes()),
        "alias": "Node One",
    })
}

fn validator(id: &str, pubkey: &str) -> common::Validator {
    common::Validator {
        id: id.into(),
        alias: id.into(),
        pubkey: pubkey.into(),
        eth_address: String::new(),
        stake: 100,
        reputation: 100,
        status: "online".into(),
        performance_score: 500,
        contribution_count: 0,
        pq_pubkey: None,
    }
}

fn make_vote_message(
    canonical: &str,
    content_hash: &str,
    validator_id: &str,
    signing_key: &SigningKey,
    validator_pubkey: &str,
    ml_model_version: &str,
    approved: bool,
) -> crate::gossip::VoteGossip {
    let analysis_bundles = test_analysis_bundles();
    let evidence_digest = common::sha256_hex(
        format!("{canonical}:{content_hash}:{validator_id}:{ml_model_version}").as_bytes(),
    );
    let message = crate::gossip::canonical_vote_message(
        canonical,
        content_hash,
        approved,
        validator_pubkey,
        &common::scanner_profile_digest(ml_model_version, &analysis_bundles),
        &evidence_digest,
    );

    crate::gossip::VoteGossip {
        consensus_subject: canonical.into(),
        content_hash: content_hash.into(),
        publisher_authorization_digest: String::new(),
        validator_id: validator_id.into(),
        phase: "commit".into(),
        signature: hex::encode(signing_key.sign(message.as_bytes()).to_bytes()),
        validator_pubkey: validator_pubkey.into(),
        ml_model_version: ml_model_version.into(),
        analysis_bundles,
        evidence_digest,
        deterministic_risk: common::DeterministicRiskSummary::default(),
        approved,
        reject_reason: None,
        is_mandatory: false,
        committee_qc_signature: None,
        committee_qc_domain: None,
        vote_v4: None,
    }
}

/// Add the parts a vote carries once hybrid signatures are active, built as
/// the validator pipeline builds them: the signed `creg-vote-v4` envelope and
/// the committee certificate signature for the vote's own decision.
fn add_hybrid_parts(
    vote: &mut crate::gossip::VoteGossip,
    committee: &common::AnalysisCommittee,
    key: &common::crypto::SigningKey,
) -> anyhow::Result<()> {
    let mut envelope = common::VoteV4Envelope {
        package_canonical: vote.consensus_subject.clone(),
        content_hash: vote.content_hash.clone(),
        approved: vote.approved,
        reject_reason: vote.reject_reason.clone(),
        validator_id: vote.validator_id.clone(),
        voter_key_id: String::new(),
        scanner_profile_digest: common::scanner_profile_digest(
            &vote.ml_model_version,
            &vote.analysis_bundles,
        ),
        evidence_digest: vote.evidence_digest.clone(),
        publisher_authorization_digest: vote.publisher_authorization_digest.clone(),
        vote_metadata_digest: crate::gossip::vote_metadata_digest(
            vote.is_mandatory,
            &vote.deterministic_risk,
            vote.reject_reason.as_deref(),
        ),
        ml_model_version: vote.ml_model_version.clone(),
        analysis_bundles: vote.analysis_bundles.clone(),
        deterministic_risk: vote.deterministic_risk.clone(),
        is_mandatory: vote.is_mandatory,
        witness: None,
        semantic_vote: None,
        signature: String::new(),
        pq_signature: None,
    };
    envelope.sign_with(key)?;
    vote.vote_v4 = Some(envelope);
    vote.committee_qc_signature = Some(crate::committee_qc::sign_qc(
        committee,
        crate::committee_qc::vote_qc_domain(vote.approved),
        &vote.consensus_subject,
        &vote.content_hash,
        &vote.evidence_digest,
        &vote.validator_id,
        key,
    ));
    Ok(())
}

fn test_analysis_bundles() -> common::AnalysisBundleRefs {
    common::AnalysisBundleRefs {
        policy_bundle_id: "policy-v1".into(),
        feature_schema_id: "features-v2".into(),
        expert_bundle_id: "experts-v3".into(),
        embedding_model_id: "embed-v1".into(),
        index_epoch: "2026-05-07".into(),
        threshold_profile_id: "thresholds-v1".into(),
        llm_prompt_profile_id: "prompt-v2".into(),
        osv_snapshot_epoch: "osv-off".into(),
    }
}

fn test_deterministic_risk() -> common::DeterministicRiskSummary {
    common::DeterministicRiskSummary {
        score: 67,
        deterministic_score: 67,
        advisory_score: 18,
        band: "elevated".into(),
        disposition: "review".into(),
        deterministic_findings: 2,
        advisory_findings: 1,
        critical_findings: 0,
        high_findings: 1,
        medium_findings: 1,
        low_findings: 0,
        reasons: vec!["[SA001] Suspicious install script".into()],
    }
}

fn make_request_with_sigs(
    publisher_pubkeys: Vec<String>,
    signatures: Vec<String>,
    threshold: usize,
) -> PublishRequest {
    PublishRequest {
        id: PackageId::new("npm", "test", "1.0.0"),
        content_hash: common::sha256_hex(b"test"),
        ipfs_cid: "bafytest".into(),
        publisher_address: "0x1111111111111111111111111111111111111111".into(),
        publisher_pubkey: publisher_pubkeys.first().cloned().unwrap_or_default(),
        signature: signatures.first().cloned().unwrap_or_default(),
        manifest: PackageManifest::default(),
        submitted_at: chrono::Utc::now(),
        shielded: false,
        key_bundle: None,
        pgp_signature: None,
        pgp_public_key: None,
        threshold,
        publisher_pubkeys,
        signatures,
        ..Default::default()
    }
}

fn make_signed_request(chain_id: &str, staking_contract: &str) -> PublishRequest {
    let (ed25519_key, ed25519_pubkey) = make_keypair();
    let (evm_key, publisher_address) = make_evm_keypair();
    let mut req = make_request_with_sigs(vec![], vec![], 0);
    req.publisher_address = publisher_address;
    req.publisher_pubkey = ed25519_pubkey;
    req.publisher_chain_id = chain_id.into();
    req.publisher_staking_contract = staking_contract.into();
    req.publisher_nonce = format!("api-unstaked-{}", uuid::Uuid::new_v4());
    req.publisher_expires_at = (req.submitted_at + chrono::Duration::hours(1)).timestamp() as u64;
    req.source_hash = common::sha256_hex(b"api-unstaked-source");
    req.manifest_hash = common::sha256_hex(&serde_json::to_vec(&req.manifest).unwrap());
    req.ownership_claim = format!("{}:{}", req.id.ecosystem, req.id.name);
    let message = common::publish_signature_message_v2(
        &req.publisher_chain_id,
        &req.publisher_staking_contract,
        &req.id,
        &req.content_hash,
        &req.source_hash,
        &req.manifest_hash,
        &req.publisher_pubkey,
        &req.publisher_address,
        &req.ownership_claim,
        &req.publisher_nonce,
        req.submitted_at.timestamp(),
        req.publisher_expires_at,
    );
    req.signature = hex::encode(ed25519_key.sign(message.as_bytes()).to_bytes());
    req.publisher_evm_signature = sign_evm_personal_message(&evm_key, &message);
    req
}

fn signed_namespace_lifecycle_event(
    action: common::NamespaceLifecycleAction,
    namespace: &str,
    current: &SigningKey,
    next: &SigningKey,
    nonce: u64,
    issued_at: chrono::DateTime<chrono::Utc>,
    expires_at: chrono::DateTime<chrono::Utc>,
) -> common::NamespaceLifecycleEvent {
    let mut event = common::NamespaceLifecycleEvent {
        schema_version: common::OWNERSHIP_SCHEMA_VERSION,
        action,
        namespace: namespace.into(),
        current_controller_ed25519_pubkey: hex::encode(current.verifying_key().as_bytes()),
        next_controller_ed25519_pubkey: hex::encode(next.verifying_key().as_bytes()),
        nonce,
        issued_at,
        expires_at,
        current_controller_signature: String::new(),
        next_controller_signature: String::new(),
        authority_proof_digest: if matches!(action, common::NamespaceLifecycleAction::Recover) {
            "a".repeat(64)
        } else {
            String::new()
        },
    };
    let message = event.signing_message();
    if !matches!(action, common::NamespaceLifecycleAction::Recover) {
        event.current_controller_signature =
            hex::encode(current.sign(message.as_bytes()).to_bytes());
    }
    event.next_controller_signature = hex::encode(next.sign(message.as_bytes()).to_bytes());
    event
}

#[allow(clippy::too_many_arguments)]
fn signed_namespace_lifecycle_event_v2(
    chain_id: &str,
    genesis_hash: &str,
    namespace: &str,
    current: &SigningKey,
    next: &SigningKey,
    nonce: u64,
    issued_at: i64,
    expires_at: i64,
) -> common::NamespaceLifecycleEventV2 {
    let mut event = common::NamespaceLifecycleEventV2 {
        schema_version: 2,
        chain_id: chain_id.into(),
        genesis_hash: genesis_hash.into(),
        action: common::NamespaceLifecycleAction::Transfer,
        namespace: namespace.into(),
        current_controller_ed25519_pubkey: hex::encode(current.verifying_key().as_bytes()),
        current_controller_evm_address: String::new(),
        next_controller_ed25519_pubkey: hex::encode(next.verifying_key().as_bytes()),
        next_controller_evm_address: "0x2222222222222222222222222222222222222222".into(),
        delegation_scopes: Vec::new(),
        delegation_expires_at: None,
        nonce,
        issued_at,
        expires_at,
        current_controller_signature: String::new(),
        next_controller_signature: String::new(),
        current_controller_pq_pubkey: None,
        current_controller_pq_signature: None,
        next_controller_pq_pubkey: None,
        next_controller_pq_signature: None,
        authority_proof_digest: String::new(),
        authority_certificate: None,
    };
    let message = event.signing_message();
    event.current_controller_signature = hex::encode(current.sign(message.as_bytes()).to_bytes());
    event.next_controller_signature = hex::encode(next.sign(message.as_bytes()).to_bytes());
    event
}

async fn establish_test_namespace_controller(
    state: &SharedState,
    namespace_name: &str,
    controller_pubkey: String,
) -> anyhow::Result<String> {
    let record = ChainRecord {
        id: PackageId::new("npm", namespace_name, "1.0.0"),
        content_hash: common::sha256_hex(namespace_name.as_bytes()),
        ipfs_cid: "bafylifecycletest".into(),
        publisher_pubkey: controller_pubkey,
        block_hash: "0xabc123".into(),
        published_at: chrono::Utc::now(),
        status: PackageStatus::Verified,
        ..ChainRecord::default()
    };
    let namespace = common::package_namespace_prefix(&record.id);
    state.read().await.chain.save_package(&record)?;
    Ok(namespace)
}

async fn spawn_mock_staking_rpc(staked_balance: u64) -> String {
    async fn handle_rpc(Json(payload): Json<Value>, staked_result: String) -> Json<Value> {
        Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": payload.get("id").cloned().unwrap_or_else(|| serde_json::json!(1)),
            "result": staked_result,
        }))
    }

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let staked_result = format!("0x{:064x}", staked_balance);
    let app = Router::new().route(
        "/",
        post({
            let staked_result = staked_result.clone();
            move |payload| handle_rpc(payload, staked_result.clone())
        }),
    );

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    format!("http://{}", addr)
}

async fn make_test_state(
    staked_balance: u64,
) -> anyhow::Result<(
    SharedState,
    TempDir,
    P2PHandle,
    FinalizedTxSender,
    crate::finalized_tx::FinalizedTxReceiver,
)> {
    let rpc_url = spawn_mock_staking_rpc(staked_balance).await;
    let tempdir = tempfile::tempdir()?;
    let chain = crate::chain_store::ChainStore::open(tempdir.path())?;
    let (p2p_sender, _p2p_receiver) = mpsc::channel(4);
    let p2p_handle = P2PHandle { sender: p2p_sender };
    let (tx_sender, tx_receiver) = crate::finalized_tx::channel();

    let state = Arc::new(RwLock::new(crate::NodeState {
        chain,
        pending_pool: PendingPool::new(),
        publisher_index: PublisherIndex::new(),
        validator_set_bootstrap: common::ValidatorSet::default(),
        validator_set_snapshot: Arc::new(crate::state::ArcSwap::from_pointee(
            common::ValidatorSet::default(),
        )),
        validator_set: common::ValidatorSet::default(),
        package_rounds: HashMap::new(),
        package_committees: HashMap::new(),
        config: crate::config::NodeConfig {
            chain_id: "creg-api-test".into(),
            data_dir: tempdir.path().to_path_buf(),
            eth_rpc_url: rpc_url,
            staking_addr: "0x1000000000000000000000000000000000000001".into(),
            ..Default::default()
        },
        p2p_status: P2PStatus::default(),
        bridge_status: BridgeStatus::default(),
        vrf_proofs: HashMap::new(),
        decryption_shares: HashMap::new(),
        validator_registrations: HashMap::new(),
        validator_set_sync: crate::state::ValidatorSetSyncStatus::default(),
        view_change_certs: HashMap::new(),
        reorgs: Vec::new(),
        pbft_engine: crate::state::PbftEngine::new(),
        forced_inclusion_tracker: crate::state::ForcedInclusionTracker::new(),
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
        equivocation: crate::equivocation_monitor::EquivocationMonitor::disabled(),
    }));

    Ok((state, tempdir, p2p_handle, tx_sender, tx_receiver))
}

fn transition_request_for_tip(
    effective_from_height: u64,
    previous_block_hash: String,
) -> common::AuthenticatedValidatorSetSnapshot {
    let validators = common::ValidatorSet::default();
    common::AuthenticatedValidatorSetSnapshot {
        schema_version: common::VALIDATOR_SNAPSHOT_SCHEMA_VERSION,
        effective_from_height,
        previous_block_hash,
        previous_validator_set_hash: common::canonical_validator_set_hash(&validators),
        validator_set_hash: common::canonical_validator_set_hash(&validators),
        validators,
        transition_signatures: Vec::new(),
    }
}

fn signed_checkpoint_for_tip(
    effective_from_height: u64,
    previous_block_hash: String,
) -> common::AuthenticatedValidatorSetSnapshot {
    let signing_key = SigningKey::from_bytes(&[71u8; 32]);
    let validator = common::Validator {
        id: "checkpoint-validator".into(),
        alias: "checkpoint-validator".into(),
        pubkey: hex::encode(signing_key.verifying_key().as_bytes()),
        eth_address: String::new(),
        stake: 100,
        reputation: 100,
        status: "online".into(),
        performance_score: 500,
        contribution_count: 0,
        pq_pubkey: None,
    };
    let validators = common::ValidatorSet::new(vec![validator]);
    let mut checkpoint = common::AuthenticatedValidatorSetSnapshot {
        schema_version: common::VALIDATOR_SNAPSHOT_SCHEMA_VERSION,
        effective_from_height,
        previous_block_hash,
        previous_validator_set_hash: common::canonical_validator_set_hash(&validators),
        validator_set_hash: common::canonical_validator_set_hash(&validators),
        validators,
        transition_signatures: Vec::new(),
    };
    let message = common::validator_set_transition_message(&checkpoint);
    let signer_id = checkpoint.validators.validators[0].id.clone();
    let signer_pubkey = checkpoint.validators.validators[0].pubkey.clone();
    checkpoint
        .transition_signatures
        .push(common::ValidatorSetTransitionSignature {
            validator_id: signer_id,
            validator_pubkey: signer_pubkey,
            signature: hex::encode(signing_key.sign(message.as_bytes()).to_bytes()),
            pq_signature: None,
        });
    checkpoint
}

fn make_submit_request(req: &PublishRequest) -> SubmitRequest {
    let manifest_json = serde_json::to_string(&req.manifest).unwrap();
    let manifest_hash = common::sha256_hex(manifest_json.as_bytes());
    SubmitRequest {
        ecosystem: req.id.ecosystem.clone(),
        name: req.id.name.clone(),
        version: req.id.version.clone(),
        content_hash: req.content_hash.clone(),
        ipfs_cid: req.ipfs_cid.clone(),
        publisher_address: req.publisher_address.clone(),
        publisher_pubkey: req.publisher_pubkey.clone(),
        signature: req.signature.clone(),
        // CR-02: legacy ZK admission attestations are retired and must be empty.
        publisher_attestation_proof: vec![],
        claimed_static_analysis_score: 0,
        claimed_sandbox_safe: false,
        publisher_pubkeys: req.publisher_pubkeys.clone(),
        signatures: req.signatures.clone(),
        threshold: req.threshold as u32,
        manifest_json,
        manifest_hash,
        publisher_evm_signature: req.publisher_evm_signature.clone(),
        publisher_nonce: req.publisher_nonce.clone(),
        publisher_expires_at: req.publisher_expires_at,
        source_hash: req.source_hash.clone(),
        ownership_claim: req.ownership_claim.clone(),
        publisher_chain_id: req.publisher_chain_id.clone(),
        publisher_staking_contract: req.publisher_staking_contract.clone(),
        publisher_issued_at: req.submitted_at.timestamp(),
        publisher_authorization_version: req.publisher_authorization_version as u32,
        publisher_genesis_hash: req.publisher_genesis_hash.clone(),
        ownership_proof_json: req
            .ownership_proof
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .unwrap()
            .unwrap_or_default(),
        namespace_authority_certificate_json: req
            .namespace_authority_certificate
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .unwrap()
            .unwrap_or_default(),
        shielded: req.shielded,
        key_bundle: req.key_bundle.clone().unwrap_or_default(),
        pgp_signature: req.pgp_signature.clone().unwrap_or_default(),
        pgp_public_key: req.pgp_public_key.clone().unwrap_or_default(),
        publisher_pq_pubkeys: req.publisher_pq_pubkeys.clone(),
        pq_signatures: req.pq_signatures.clone(),
    }
}

mod governance_timelock;
mod route_a;
mod route_b;
mod route_c;
mod route_reads;
