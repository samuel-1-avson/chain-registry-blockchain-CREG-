use alloy::{
    primitives::{keccak256, Address},
    sol,
};
use anyhow::Context;
use common::{PackageStatus, PublishRequest};

use crate::SharedState;

sol!(
    #[sol(rpc)]
    interface IPublisherStakingRead {
        function stakedBalance(address publisher) external view returns (uint256);
    }
);

#[derive(Debug, Clone, Copy)]
pub enum AdmissionSurface {
    Rest,
    Grpc,
    P2p,
}

impl AdmissionSurface {
    pub fn label(self) -> &'static str {
        match self {
            Self::Rest => "REST",
            Self::Grpc => "gRPC",
            Self::P2p => "P2P",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AdmissionOptions {
    pub surface: AdmissionSurface,
    pub verify_publisher_auth: bool,
}

#[derive(Debug, Clone)]
pub struct AdmissionReceipt {
    pub canonical: String,
    pub pending_count: usize,
}

#[derive(Debug)]
pub enum AdmissionError {
    InvalidPackageId(String),
    InvalidPublisherSignature(String),
    Publisher(PublisherAdmissionError),
    Scanner(crate::admission_scan::AdmissionScanError),
    AlreadyVerified(String),
    Revoked(String),
    AlreadyPending(String),
    NamespaceOwned(String),
    /// G-06: the publisher's Ed25519 key is not on the invite-only allowlist.
    PublisherNotAllowlisted(String),
    Storage(String),
    ShieldedPublishDisabled(String),
    CertifiedCommitteeRequired(String),
}

impl std::fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPackageId(message)
            | Self::InvalidPublisherSignature(message)
            | Self::AlreadyVerified(message)
            | Self::Revoked(message)
            | Self::AlreadyPending(message)
            | Self::NamespaceOwned(message)
            | Self::PublisherNotAllowlisted(message)
            | Self::Storage(message)
            | Self::ShieldedPublishDisabled(message) => write!(f, "{}", message),
            Self::CertifiedCommitteeRequired(message) => write!(f, "{}", message),
            Self::Publisher(error) => write!(f, "{}", error),
            Self::Scanner(error) => write!(f, "Pre-mempool YARA admission failed: {}", error),
        }
    }
}

impl std::error::Error for AdmissionError {}

#[derive(Debug)]
pub enum PublisherAdmissionError {
    InvalidAddress(String),
    Unstaked(String),
    Unavailable(String),
}

impl std::fmt::Display for PublisherAdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidAddress(msg) | Self::Unstaked(msg) | Self::Unavailable(msg) => {
                write!(f, "{}", msg)
            }
        }
    }
}

impl std::error::Error for PublisherAdmissionError {}

/// How far in the future a publisher proof may be issued.
pub const MAX_PUBLISHER_PROOF_CLOCK_SKEW_SECS: i64 = 300;

/// How far in the future a publisher proof may expire (24 hours).
pub const MAX_PUBLISHER_PROOF_LIFETIME_SECS: i64 = 86_400;

/// Compute the hybrid analysis committee at admission time for consistent mandatory set across nodes.
/// `validator_set` must be the set blocks at the next height are checked against
/// (`verification_set_at`): a block whose committee names another set is refused.
pub fn compute_analysis_committee_at_admission(
    validator_set: &common::ValidatorSet,
    canonical: &str,
    content_hash: &str,
    tip_hash: String,
    recent_vrf_output: Option<String>,
) -> common::AnalysisCommittee {
    let total_validators = validator_set.validators.len();
    if total_validators == 0 {
        return common::AnalysisCommittee {
            size: 0,
            members: vec![],
            seed: String::new(),
            effective_size: 0,
            performance_bias: true,
            ..Default::default()
        };
    }
    let randomness = recent_vrf_output.as_deref().unwrap_or(&tip_hash);
    let seed =
        common::sha256_hex(format!("hybrid:{canonical}:{content_hash}:{randomness}").as_bytes());
    let mut scored: Vec<(u128, u64, u32, u32, String, String)> = validator_set
        .validators
        .iter()
        .map(|v| {
            let id = v.id.clone();
            let eth = v.eth_address.clone();
            let stake = v.stake;
            let rep = v.reputation;
            let perf = v.performance_score; // higher = better demonstrated resources/reliability
            let score_hex = common::sha256_hex(format!("{}:{}", hex::encode(&seed), id).as_bytes());
            let score = u128::from_str_radix(&score_hex[0..32], 16).unwrap_or(u128::MAX);
            let stake_w = if stake > 0 {
                score / (stake as u128)
            } else {
                u128::MAX
            };
            // Reputation feedback: higher rep -> smaller effective weight (earlier in list)
            let rep_w = if rep > 0 {
                stake_w / (rep as u128)
            } else {
                stake_w
            };
            // Performance/resources proxy: higher perf -> smaller weight -> earlier selection
            // This biases the mandatory committee toward nodes that have proven they can
            // successfully run the expensive verification pipeline.
            let weighted = if perf > 0 {
                rep_w / (perf as u128)
            } else {
                rep_w
            };
            (weighted, stake, rep, perf, id, eth)
        })
        .collect();

    // Sort ascending by weighted score (high stake + high rep + high performance makes weighted smaller -> earlier in list)
    // Performance (resources/reliability) is now factored so nodes proven capable of running
    // the full verification pipeline (IPFS fetch, sandbox, evidence) are preferred for mandatory slots.
    // Then by higher stake, rep, perf for ties.
    scored.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| b.3.cmp(&a.3))
    });

    // Apply per-eth cap (max 4 per eth_address to prevent concentration) to
    // the ranked order, but retain the complete ranked tail.  The first 100
    // members are the primary committee; later members are deterministic
    // expansion candidates when the primary committee has dropouts.
    const MAX_PER_ETH: u32 = 4;
    let mut members: Vec<String> = vec![];
    let mut eth_count: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    let mut selected = std::collections::HashSet::new();
    for (_w, _stake, _rep, _perf, id, eth) in &scored {
        let count = eth_count.entry(eth.clone()).or_insert(0);
        if *count < MAX_PER_ETH {
            members.push(id.clone());
            selected.insert(id.clone());
            *count += 1;
        }
    }

    // If the control-domain cap excluded too many validators, append the
    // remaining identities in the same deterministic order.  This is bounded
    // only by the validator-set size and gives expansion a real candidate set.
    for (_w, _stake, _rep, _perf, id, _eth) in &scored {
        if selected.insert(id.clone()) {
            members.push(id.clone());
        }
    }

    let target_m = if total_validators <= 50 {
        total_validators as u32
    } else {
        100u32.min(members.len() as u32)
    };
    let mut committee = common::AnalysisCommittee {
        size: target_m,
        members,
        seed: hex::encode(seed),
        effective_size: target_m,
        performance_bias: true,
        validator_snapshot_hash: common::canonical_validator_set_hash(validator_set),
        // The caller supplies a canonical tip hash; the current local history
        // is compatibility-only until a certified transition is installed.
        validator_snapshot_height: 0,
        validator_snapshot_anchor_block_hash: tip_hash.clone(),
        selection_randomness: randomness.to_string(),
        ..Default::default()
    };
    committee.assignment_proof =
        common::committee_assignment_proof(canonical, content_hash, &committee);
    committee
}

/// Compute an assignment using a previously verified validator-set transition.
/// The transition must have been validated before persistence; this function
/// still binds its digest and fork anchor into the resulting proof so followers
/// can reject a substituted committee without trusting the admitting node.
pub fn compute_analysis_committee_for_authenticated_snapshot(
    snapshot: &common::AuthenticatedValidatorSetSnapshot,
    canonical: &str,
    content_hash: &str,
    selection_randomness: String,
) -> common::AnalysisCommittee {
    let mut committee = compute_analysis_committee_at_admission(
        &snapshot.validators,
        canonical,
        content_hash,
        snapshot.previous_block_hash.clone(),
        Some(selection_randomness),
    );
    committee.validator_snapshot_hash = snapshot.validator_set_hash.clone();
    committee.validator_snapshot_height = snapshot.effective_from_height;
    committee.validator_snapshot_anchor_block_hash = snapshot.previous_block_hash.clone();
    committee.validator_snapshot_certificate_hash =
        common::validator_snapshot_certificate_hash(snapshot);
    committee.assignment_proof =
        common::committee_assignment_proof(canonical, content_hash, &committee);
    committee
}

/// Verify both the immutable committee commitment and the deterministic
/// selection against the exact certified validator snapshot and independently
/// derived anchor-block randomness. This never treats a local compatibility
/// history entry as an authority anchor.
pub fn verify_analysis_committee_assignment(
    snapshot: &common::AuthenticatedValidatorSetSnapshot,
    canonical: &str,
    content_hash: &str,
    expected_selection_randomness: &str,
    committee: &common::AnalysisCommittee,
) -> Result<(), &'static str> {
    if !committee.assignment_proof_is_valid(canonical, content_hash) {
        return Err("committee assignment proof is invalid");
    }
    let logical_transition_id = common::validator_snapshot_certificate_hash(snapshot);
    // Migration compatibility: assignments produced before logical
    // transition IDs used the exact witness digest. Accept that binding only
    // when this node has the same audited witness; all new assignments use the
    // witness-independent logical ID above.
    let snapshot_binding_matches = committee.validator_snapshot_certificate_hash
        == logical_transition_id
        || committee.validator_snapshot_certificate_hash
            == common::validator_snapshot_witness_hash(snapshot);
    if committee.validator_snapshot_hash != snapshot.validator_set_hash
        || committee.validator_snapshot_height != snapshot.effective_from_height
        || committee.validator_snapshot_anchor_block_hash != snapshot.previous_block_hash
        || !snapshot_binding_matches
    {
        return Err("committee is not bound to the certified validator snapshot");
    }
    if committee.selection_randomness != expected_selection_randomness {
        return Err("committee selection randomness does not match its anchor block");
    }
    let expected = compute_analysis_committee_for_authenticated_snapshot(
        snapshot,
        canonical,
        content_hash,
        expected_selection_randomness.to_owned(),
    );
    if committee.size != expected.size
        || committee.effective_size != expected.effective_size
        || committee.performance_bias != expected.performance_bias
        || committee.seed != expected.seed
        || committee.members != expected.members
    {
        return Err("committee members do not match deterministic snapshot selection");
    }
    Ok(())
}

/// Update validator performance scores based on contributions to a finalized package.
/// Called from the pipeline after a package reaches Verified.
///
/// Nodes that consistently deliver timely, correct, high-quality analysis get a
/// higher performance_score. The change is local and lasts until the next
/// validator-set sync; committee selection uses the scores in the signed set.
///
/// The calculation is deterministic because it is derived from on-chain data
/// (final signatures, committee membership, outcome).
pub fn update_performance_scores(
    validator_set: &mut common::ValidatorSet,
    final_sigs: &[common::ValidatorSignature],
    committee: &common::AnalysisCommittee,
    package_was_accepted: bool,
    reference_timestamp_secs: u64,
) {
    let now = reference_timestamp_secs;

    for sig in final_sigs {
        if let Some(v) = validator_set
            .validators
            .iter_mut()
            .find(|vv| vv.id == sig.validator_id)
        {
            let is_mand =
                sig.is_mandatory && committee.members.iter().any(|m| m == &sig.validator_id);
            let was_correct =
                package_was_accepted == matches!(sig.vote, common::ValidatorVote::Approve);

            // Base delta from participation
            let mut delta: i32 = 5;

            if was_correct {
                delta += 15;
            } else {
                delta -= 10;
            }

            if is_mand {
                delta += 10; // mandatory work is harder/more valuable
            }

            // Deterministic timeliness proxy relative to committed block timestamp.
            let signed_secs = sig.signed_at.timestamp().max(0) as u64;
            let age_secs = now.saturating_sub(signed_secs).min(i32::MAX as u64) as i32;
            if age_secs < 30 {
                delta += 8;
            } else if age_secs < 60 {
                delta += 3;
            } else if age_secs > 120 {
                delta -= 5;
            }

            // Quality signal from evidence (non-degraded + bundles present)
            if !sig.ml_model_version.contains("degraded") && !sig.evidence_digest.is_empty() {
                delta += 5;
            }

            // Exact integer decay for historical scores (no floating-point drift).
            if v.contribution_count > 5 {
                v.performance_score =
                    ((u64::from(v.performance_score) * 985) / 1000).max(50) as u32;
            }

            // Apply with simple moving average (contribution_count prevents early volatility)
            let contrib = (v.contribution_count as u64).max(1);
            let current = v.performance_score as i32;
            let new_avg =
                ((current as i64 * contrib as i64) + (delta as i64 * 10)) / (contrib as i64 + 1);

            v.performance_score = new_avg.clamp(1, 1000) as u32;
            v.contribution_count = v.contribution_count.saturating_add(1);
        }
    }
}

pub async fn admit_publish_request(
    state: &SharedState,
    request: PublishRequest,
    options: AdmissionOptions,
) -> Result<AdmissionReceipt, AdmissionError> {
    validate_package_id(&request)?;
    // G-06 invite-only publishing: check the allowlist first, before any
    // download, IPFS fetch, scan or chain read, so a non-listed publisher
    // costs a node nothing. The advertised key is authenticated later by the
    // publisher signature, so checking the claim here cannot be bypassed.
    {
        let allowlist = {
            let state = state.read().await;
            state.config.publisher_allowlist.clone()
        };
        if let Some(allowlist) = allowlist {
            let advertised = request.publisher_pubkey.trim();
            let advertised = advertised.strip_prefix("0x").unwrap_or(advertised);
            let advertised = advertised.to_ascii_lowercase();
            if !allowlist.iter().any(|key| key == &advertised) {
                return Err(AdmissionError::PublisherNotAllowlisted(
                    "publisher not on the testnet allowlist".to_string(),
                ));
            }
        }
    }
    if request.shielded && !common::shielded_publish_enabled() {
        return Err(AdmissionError::ShieldedPublishDisabled(
            "shielded publish is disabled; set CREG_SHIELDED_PUBLISH_ENABLED=true on the node \
             (experimental — see docs/PHASE3_KICKOFF.md)"
                .to_string(),
        ));
    }
    if request.shielded {
        let threshold_encryption = state.read().await.config.threshold_encryption;
        if threshold_encryption {
            return Err(AdmissionError::ShieldedPublishDisabled(
                "chain spec enables threshold_encryption but t-of-n share collection is not \
                 deployed; refusing experimental single-node X25519 so confidentiality is not \
                 over-claimed"
                    .into(),
            ));
        }
        if request
            .key_bundle
            .as_deref()
            .is_none_or(|b| b.trim().is_empty())
        {
            return Err(AdmissionError::InvalidPublisherSignature(
                "Shielded package submission requires a non-empty key_bundle".into(),
            ));
        }
    }
    if options.verify_publisher_auth {
        verify_publish_auth(state, &request).await?;
    }

    let canonical = request.id.canonical();
    let namespace_prefix = if request.publisher_authorization_version == 4 {
        common::authoritative_package_namespace(&request.id)
            .map_err(|error| AdmissionError::InvalidPackageId(error.to_string()))?
    } else {
        common::package_namespace_prefix(&request.id)
    };
    let ipfs_url = {
        let state = state.read().await;
        let next_height = state.chain.tip_height().unwrap_or(0).saturating_add(1);
        let authority_active = state
            .config
            .namespace_authority_activation_height
            .is_some_and(|height| next_height >= height);
        if authority_active && request.publisher_authorization_version != 4 {
            return Err(AdmissionError::InvalidPublisherSignature(
                "Publisher authorization v4 is required after namespace-authority activation"
                    .into(),
            ));
        }
        // From hybrid activation a publication must carry a committee
        // approval certificate, which a legacy publish has no field for.
        let hybrid_active = state
            .config
            .vote_v4_activation_height
            .is_some_and(|height| next_height >= height);
        if hybrid_active && request.publisher_authorization_version != 4 {
            return Err(AdmissionError::InvalidPublisherSignature(
                "Publisher authorization v4 is required after hybrid activation".into(),
            ));
        }
        match state.chain.get_package(&canonical) {
            Ok(Some(record)) => {
                if matches!(record.status, PackageStatus::Verified) {
                    return Err(AdmissionError::AlreadyVerified(format!(
                        "{} is already verified on chain",
                        canonical
                    )));
                }
                if matches!(record.status, PackageStatus::Revoked { .. }) {
                    return Err(AdmissionError::Revoked(format!(
                        "{} is revoked and cannot be resubmitted",
                        canonical
                    )));
                }
            }
            Ok(None) => {}
            Err(error) => return Err(AdmissionError::Storage(error.to_string())),
        }
        if state.pending_pool.is_duplicate(&request) {
            return Err(AdmissionError::AlreadyPending(format!(
                "{} is already pending with the same content hash",
                canonical
            )));
        }

        // CR-07: the first accepted version establishes a namespace
        // controller.  A different publisher key may rotate only through the
        // explicit, authenticated key-rotation flow; it may not claim a later
        // version by simply presenting a staked EVM address.
        let chain_controller = state.chain.publisher_for_prefix(&namespace_prefix);
        if authority_active {
            let authorization = common::PublisherAuthorizationV1::from_publish_request(&request);
            let record = common::ChainRecord {
                id: request.id.clone(),
                content_hash: request.content_hash.clone(),
                ipfs_cid: request.ipfs_cid.clone(),
                publisher_pubkey: request.publisher_pubkey.clone(),
                publisher_pubkeys: request.publisher_pubkeys.clone(),
                threshold: request.threshold,
                shielded: request.shielded,
                key_bundle: request.key_bundle.clone(),
                manifest: Some(request.manifest.clone()),
                pgp_signature_sha256: request
                    .pgp_signature
                    .as_ref()
                    .map(|value| common::sha256_hex(value.as_bytes()))
                    .unwrap_or_default(),
                pgp_public_key_sha256: request
                    .pgp_public_key
                    .as_ref()
                    .map(|value| common::sha256_hex(value.as_bytes()))
                    .unwrap_or_default(),
                ..Default::default()
            };
            authorization
                .validate_record_binding(&record)
                .map_err(|error| AdmissionError::InvalidPublisherSignature(error.to_string()))?;
            if chain_controller.is_none() {
                let certificate =
                    authorization
                        .authority_certificate
                        .as_ref()
                        .ok_or_else(|| {
                            AdmissionError::InvalidPublisherSignature(
                        "First namespace claim requires a quorum-certified npm/PyPI authority proof"
                            .into(),
                    )
                        })?;
                let consensus_config =
                    crate::namespace_consensus::NamespaceConsensusConfig::from_node_config(
                        &state.config,
                    );
                crate::namespace_consensus::validate_authority_certificate(
                    &state.chain,
                    next_height,
                    &consensus_config,
                    certificate,
                    common::NamespaceAuthorityPurpose::Claim,
                    chrono::Utc::now().timestamp(),
                )
                .map_err(|error| AdmissionError::InvalidPublisherSignature(error.to_string()))?;
            } else if authorization.authority_certificate.is_some() {
                return Err(AdmissionError::InvalidPublisherSignature(
                    "An established namespace publish must not replay a first-claim certificate"
                        .into(),
                ));
            }
        }
        ensure_namespace_controller(
            &namespace_prefix,
            &request.publisher_pubkey,
            chain_controller,
            state.pending_pool.publisher_for_prefix(&namespace_prefix),
            active_publish_delegation(&state.chain, &namespace_prefix, &request)
                .map_err(|error| AdmissionError::Storage(error.to_string()))?,
        )?;
        state.config.ipfs_url.clone()
    };

    if let Err(error) = crate::admission_scan::run_pre_mempool_yara_gate(&request, &ipfs_url).await
    {
        tracing::warn!(
            surface = options.surface.label(),
            canonical = %canonical,
            "Pre-mempool YARA gate rejected submission: {}",
            error
        );
        return Err(AdmissionError::Scanner(error));
    }

    let pending_count = {
        let mut state = state.write().await;

        // The pre-scan check above is only an early rejection. Scanning happens
        // without the state lock, so a competing first submission can establish
        // the namespace while this request is being scanned. Re-check while
        // holding the write lock immediately before the pending-pool mutation.
        ensure_namespace_controller(
            &namespace_prefix,
            &request.publisher_pubkey,
            state.chain.publisher_for_prefix(&namespace_prefix),
            state.pending_pool.publisher_for_prefix(&namespace_prefix),
            active_publish_delegation(&state.chain, &namespace_prefix, &request)
                .map_err(|error| AdmissionError::Storage(error.to_string()))?,
        )?;
        match state.pending_pool.insert_durable(request.clone()) {
            Ok(true) => {}
            Ok(false) => {
                return Err(AdmissionError::AlreadyPending(format!(
                    "{} is already pending with the same content hash",
                    canonical
                )))
            }
            Err(error) => return Err(AdmissionError::Storage(error.to_string())),
        }
        // === WIRE REAL COMMITTEE COMPUTATION AT ADMISSION TIME (hybrid model) ===
        // Compute early so all nodes get the same mandatory committee via gossip.
        let tip = state.chain.tip_hash().unwrap_or_default();
        // Try to get recent VRF from tip block for VRF-seeded selection
        let recent_vrf = state
            .chain
            .get_block_by_hash(&tip)
            .ok()
            .flatten()
            .and_then(|b| b.header.vrf_output.clone());
        // A certificate is optional during the migration, but when one is
        // present for the active set it is the only valid committee anchor.
        // Local history entries are deliberately not upgraded by assertion.
        let next_height = state.chain.tip_height().unwrap_or(0).saturating_add(1);
        let certified = match crate::validator_set_history::committee_authority_at(
            &state.config.data_dir,
            next_height,
            &state.validator_set_bootstrap,
        ) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                tracing::error!("Weak-subjectivity checkpoint configuration rejected: {error}");
                None
            }
        };
        let committee = match certified {
            Some(snapshot) => {
                // Verification derives the expected selection randomness from
                // the snapshot's anchor block, never from the mutable tip
                // (verify_analysis_committee_assignment). Admission must use
                // the same derivation: with tip randomness, every follower
                // rejects the assignment as soon as the tip advances past the
                // anchor block.
                let anchor_randomness = state
                    .chain
                    .get_block_by_hash(&snapshot.previous_block_hash)
                    .ok()
                    .flatten()
                    .filter(|block| block.hash() == snapshot.previous_block_hash)
                    .map(|block| {
                        block
                            .header
                            .vrf_output
                            .unwrap_or_else(|| snapshot.previous_block_hash.clone())
                    });
                let Some(anchor_randomness) = anchor_randomness else {
                    state.pending_pool.remove(&canonical);
                    return Err(AdmissionError::CertifiedCommitteeRequired(
                        "Certified validator snapshot anchor block is unavailable for committee selection".into(),
                    ));
                };
                compute_analysis_committee_for_authenticated_snapshot(
                    &snapshot,
                    &canonical,
                    &request.content_hash,
                    anchor_randomness,
                )
            }
            None => {
                // Blocks are checked against this set, not the in-memory one,
                // whose scores change with every package block.
                let authority = match crate::validator_set_history::verification_set_at(
                    &state.config.data_dir,
                    next_height,
                    &state.validator_set_bootstrap,
                ) {
                    Ok(authority) => authority,
                    Err(error) => {
                        state.pending_pool.remove(&canonical);
                        return Err(AdmissionError::Storage(format!(
                            "Validator set for block {next_height} is unavailable: {error}"
                        )));
                    }
                };
                compute_analysis_committee_at_admission(
                    &authority,
                    &canonical,
                    &request.content_hash,
                    tip,
                    recent_vrf,
                )
            }
        };
        if crate::validator_set_history::certified_committees_required()
            && committee.validator_snapshot_certificate_hash.is_empty()
        {
            state.pending_pool.remove(&canonical);
            return Err(AdmissionError::CertifiedCommitteeRequired(
                "Certified, checkpoint-anchored validator snapshot is required for package admission".into(),
            ));
        }
        if let Err(error) = state
            .pending_pool
            .set_analysis_committee_durable(&canonical, committee)
        {
            state.pending_pool.remove(&canonical);
            return Err(AdmissionError::Storage(error.to_string()));
        }
        if !request.publisher_evm_signature.trim().is_empty() {
            let nonce_consumed = match state.chain.consume_publisher_admission_nonce(
                &request.publisher_address,
                &request.publisher_nonce,
                request.publisher_expires_at,
            ) {
                Ok(consumed) => consumed,
                Err(error) => {
                    state.pending_pool.remove(&canonical);
                    return Err(AdmissionError::Storage(error.to_string()));
                }
            };
            if !nonce_consumed {
                state.pending_pool.remove(&canonical);
                return Err(AdmissionError::InvalidPublisherSignature(
                    "Publisher proof nonce has already been used".into(),
                ));
            }
        }
        state
            .chain
            .emit_registry_event(crate::events::RegistryEvent::package_submitted(
                &canonical,
                &request.publisher_pubkey,
            ));
        state.pending_pool.len()
    };

    tracing::info!(
        surface = options.surface.label(),
        canonical = %canonical,
        pending_count,
        "Package admitted into pending pool"
    );

    Ok(AdmissionReceipt {
        canonical,
        pending_count,
    })
}

fn ensure_namespace_controller(
    namespace_prefix: &str,
    requested_pubkey: &str,
    chain_owner: Option<String>,
    pending_owner: Option<String>,
    delegated: bool,
) -> Result<(), AdmissionError> {
    if delegated {
        return Ok(());
    }
    let Some(owner) = chain_owner.or(pending_owner) else {
        return Ok(());
    };

    if owner.trim().eq_ignore_ascii_case(requested_pubkey.trim()) {
        return Ok(());
    }

    Err(AdmissionError::NamespaceOwned(format!(
        "{} is controlled by another publisher; use the signed namespace transfer or key-rotation flow",
        namespace_prefix.trim_end_matches('@')
    )))
}

fn active_publish_delegation(
    chain: &crate::chain_store::ChainStore,
    namespace: &str,
    request: &PublishRequest,
) -> anyhow::Result<bool> {
    let Some(root) = chain.publisher_for_prefix(namespace) else {
        return Ok(false);
    };
    let key = crate::namespace_consensus::delegation_key(namespace, &request.publisher_pubkey);
    Ok(chain.namespace_delegation(&key)?.is_some_and(|delegation| {
        delegation.root_ed25519_pubkey == root
            && delegation.delegate_evm_address == request.publisher_address
            && delegation.scopes.iter().any(|scope| scope == "publish")
            && chrono::Utc::now().timestamp() < delegation.expires_at
    }))
}

pub async fn verify_publish_auth(
    state: &SharedState,
    request: &PublishRequest,
) -> Result<(), AdmissionError> {
    validate_package_id(request)?;
    let policy = next_block_publisher_policy(state).await;
    verify_publish_sig_at(request, policy)
        .map_err(|error| AdmissionError::InvalidPublisherSignature(error.to_string()))?;

    // CR-01: dual identity binding is fail-closed. A deployment must opt in to
    // the legacy Ed25519-only compatibility mode explicitly, and production
    // mode never permits that override.
    let production = env_flag("CREG_PRODUCTION");
    let allow_legacy = !production && env_flag("CREG_ALLOW_LEGACY_PUBLISHER_PROOF");

    let has_dual_proof = !request.publisher_evm_signature.trim().is_empty();
    if !has_dual_proof {
        if !allow_legacy {
            return Err(AdmissionError::InvalidPublisherSignature(
                "Publisher EVM signature is required; set CREG_ALLOW_LEGACY_PUBLISHER_PROOF=true only for a non-production compatibility migration"
                    .into(),
            ));
        }
        tracing::warn!(
            canonical = %request.id.canonical(),
            "Accepting legacy publisher proof in non-production compatibility mode"
        );
    } else {
        verify_publisher_dual_proof(state, request)
            .await
            .map_err(|error| AdmissionError::InvalidPublisherSignature(error.to_string()))?;
    }

    ensure_publisher_staked(state, &request.publisher_address)
        .await
        .map_err(AdmissionError::Publisher)?;

    Ok(())
}

fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

fn validate_package_id(request: &PublishRequest) -> Result<(), AdmissionError> {
    if request.id.ecosystem.trim().is_empty()
        || request.id.name.trim().is_empty()
        || request.id.version.trim().is_empty()
    {
        return Err(AdmissionError::InvalidPackageId(
            "Package ecosystem, name, and version are required".to_string(),
        ));
    }
    common::validate_namespace_prefix(&common::package_namespace_prefix(&request.id)).map_err(
        |error| {
            AdmissionError::InvalidPackageId(format!(
                "Invalid package namespace for admission: {}",
                error
            ))
        },
    )?;
    crate::ipfs_fetch::validate_cid_for_node(&request.ipfs_cid).map_err(|error| {
        AdmissionError::InvalidPackageId(format!("Invalid ipfs_cid for admission: {error}"))
    })?;
    Ok(())
}

/// Fast synchronous-crypto + local-state validation executed for P2P
/// `creg/v1/submissions` BEFORE returning `MessageAcceptance::Accept` (`VNA-03`).
/// Never performs network I/O on the libp2p Swarm task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum P2pSubmissionPrecheck {
    Valid,
    DuplicateIgnore,
    Reject(String),
}

pub async fn precheck_p2p_submission(
    state: &SharedState,
    request: &PublishRequest,
) -> P2pSubmissionPrecheck {
    if let Err(err) = validate_package_id(request) {
        return P2pSubmissionPrecheck::Reject(err.to_string());
    }
    if request.content_hash.len() != 64
        || !request
            .content_hash
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return P2pSubmissionPrecheck::Reject(
            "content_hash must be a 64-character SHA-256 hex digest".into(),
        );
    }
    if request.shielded && !common::shielded_publish_enabled() {
        return P2pSubmissionPrecheck::Reject("shielded publish is disabled on this node".into());
    }
    let policy = next_block_publisher_policy(state).await;
    if let Err(err) = verify_publish_sig_at(request, policy) {
        return P2pSubmissionPrecheck::Reject(format!("invalid publisher signature: {err}"));
    }

    let production = env_flag("CREG_PRODUCTION");
    let allow_legacy = !production && env_flag("CREG_ALLOW_LEGACY_PUBLISHER_PROOF");
    if request.publisher_evm_signature.trim().is_empty() && !allow_legacy {
        return P2pSubmissionPrecheck::Reject(
            "publisher_evm_signature is required for P2P submission".into(),
        );
    }

    let canonical = request.id.canonical();
    let namespace_prefix = if request.publisher_authorization_version == 4 {
        match common::authoritative_package_namespace(&request.id) {
            Ok(ns) => ns,
            Err(err) => return P2pSubmissionPrecheck::Reject(err.to_string()),
        }
    } else {
        common::package_namespace_prefix(&request.id)
    };

    let s = state.read().await;
    if request.shielded {
        if s.config.threshold_encryption {
            return P2pSubmissionPrecheck::Reject(
                "shielded publish refused when threshold_encryption lacks share collection".into(),
            );
        }
        if request
            .key_bundle
            .as_deref()
            .is_none_or(|b| b.trim().is_empty())
        {
            return P2pSubmissionPrecheck::Reject(
                "shielded package submission requires a key_bundle".into(),
            );
        }
    }

    match s.chain.get_package(&canonical) {
        Ok(Some(record)) => {
            if matches!(record.status, PackageStatus::Verified) {
                return P2pSubmissionPrecheck::DuplicateIgnore;
            }
            if matches!(record.status, PackageStatus::Revoked { .. }) {
                return P2pSubmissionPrecheck::Reject(format!(
                    "{canonical} is revoked and cannot be resubmitted"
                ));
            }
        }
        Ok(None) => {}
        Err(err) => {
            return P2pSubmissionPrecheck::Reject(format!("storage error: {err}"));
        }
    }

    if s.pending_pool.is_duplicate(request) {
        return P2pSubmissionPrecheck::DuplicateIgnore;
    }

    let next_height = s.chain.tip_height().unwrap_or(0).saturating_add(1);
    let authority_active = s
        .config
        .namespace_authority_activation_height
        .is_some_and(|height| next_height >= height);
    if authority_active && request.publisher_authorization_version != 4 {
        return P2pSubmissionPrecheck::Reject(
            "Publisher authorization v4 is required after namespace-authority activation".into(),
        );
    }
    let hybrid_active = s
        .config
        .vote_v4_activation_height
        .is_some_and(|height| next_height >= height);
    if hybrid_active && request.publisher_authorization_version != 4 {
        return P2pSubmissionPrecheck::Reject(
            "Publisher authorization v4 is required after hybrid activation".into(),
        );
    }

    let chain_controller = s.chain.publisher_for_prefix(&namespace_prefix);
    let pending_controller = s.pending_pool.publisher_for_prefix(&namespace_prefix);
    let delegated = match active_publish_delegation(&s.chain, &namespace_prefix, request) {
        Ok(d) => d,
        Err(err) => {
            return P2pSubmissionPrecheck::Reject(format!("delegation lookup failed: {err}"))
        }
    };
    if let Err(err) = ensure_namespace_controller(
        &namespace_prefix,
        &request.publisher_pubkey,
        chain_controller,
        pending_controller,
        delegated,
    ) {
        return P2pSubmissionPrecheck::Reject(err.to_string());
    }

    P2pSubmissionPrecheck::Valid
}

/// [`verify_publish_sig_at`] without a height: Ed25519 or hybrid signers.
#[cfg(test)]
pub(crate) fn verify_publish_sig(req: &PublishRequest) -> anyhow::Result<()> {
    verify_publish_sig_at(
        req,
        common::publisher_signature::PublisherSignaturePolicy::Ed25519OrHybrid,
    )
}

/// The policy that applies to a request admitted for the next block.
async fn next_block_publisher_policy(
    state: &SharedState,
) -> common::publisher_signature::PublisherSignaturePolicy {
    let s = state.read().await;
    let next_height = s.chain.tip_height().unwrap_or(0).saturating_add(1);
    s.config.publisher_signature_policy_at(next_height)
}

/// Verify the publisher signatures of a request. Publisher authorization v4
/// signers may sign Ed25519 or hybrid as `policy` allows (ADR-017 §10.11);
/// older versions are Ed25519 only. Chain-state key bindings are checked
/// when the block is validated.
pub(crate) fn verify_publish_sig_at(
    req: &PublishRequest,
    policy: common::publisher_signature::PublisherSignaturePolicy,
) -> anyhow::Result<()> {
    use common::crypto::{PublicKey, Signature, SignatureScheme, VerifyMode};

    if req.publisher_address.trim().is_empty() {
        anyhow::bail!("Publisher EVM address is required for runtime admission");
    }

    let primary_pubkey = req.publisher_pubkey.trim();
    let primary_pubkey_bytes =
        hex::decode(primary_pubkey).context("Publisher Ed25519 public key must be valid hex")?;
    PublicKey::from_bytes(SignatureScheme::Ed25519, &primary_pubkey_bytes)
        .map_err(|_| anyhow::anyhow!("Invalid Ed25519 public key"))?;

    let msg = publisher_signature_message(req)?;

    if req.publisher_authorization_version == 4 {
        let authorization = common::PublisherAuthorizationV1::from_publish_request(req);
        if req.signatures.len() != req.publisher_pubkeys.len() {
            anyhow::bail!(
                "Signature count ({}) does not match pubkey count ({})",
                req.signatures.len(),
                req.publisher_pubkeys.len()
            );
        }
        authorization
            .validate_hybrid_signers()
            .map_err(anyhow::Error::msg)?;
        let (valid, primary_signed) = authorization.count_valid_signatures(&msg, policy);
        if valid < req.threshold {
            anyhow::bail!(
                "Multi-sig verification failed: only {}/{} valid signatures (need {})",
                valid,
                req.publisher_pubkeys.len(),
                req.threshold
            )
        }
        if !primary_signed {
            anyhow::bail!(
                "Multi-sig verification failed: the declared namespace controller key did not sign"
            )
        }
        return Ok(());
    }
    if !req.publisher_pq_pubkeys.is_empty() || !req.pq_signatures.is_empty() {
        anyhow::bail!("Hybrid publisher signatures require publisher authorization v4");
    }

    // Single-signature fallback.
    if req.publisher_pubkeys.is_empty() {
        let sig_bytes = hex::decode(&req.signature)?;
        let vk = PublicKey::from_bytes(SignatureScheme::Ed25519, &primary_pubkey_bytes)
            .map_err(|_| anyhow::anyhow!("Invalid Ed25519 public key"))?;
        let sig = Signature::from_bytes(SignatureScheme::Ed25519, &sig_bytes)
            .map_err(|_| anyhow::anyhow!("Invalid Ed25519 signature"))?;
        return vk
            .verify(msg.as_bytes(), &sig, VerifyMode::Strict)
            .map_err(|_| anyhow::anyhow!("Signature verification failed"));
    }

    // Multi-signature: require at least threshold-of-N valid signatures.
    let threshold = if req.threshold == 0 { 2 } else { req.threshold };

    if req.signatures.len() != req.publisher_pubkeys.len() {
        anyhow::bail!(
            "Signature count ({}) does not match pubkey count ({})",
            req.signatures.len(),
            req.publisher_pubkeys.len()
        );
    }

    let mut valid = 0usize;
    let mut primary_signed = false;
    let mut seen_pubkeys = std::collections::HashSet::new();
    for (pubkey_hex, sig_hex) in req.publisher_pubkeys.iter().zip(req.signatures.iter()) {
        let normalized_pubkey = pubkey_hex.trim().to_ascii_lowercase();
        let is_primary_pubkey = normalized_pubkey.eq_ignore_ascii_case(primary_pubkey);
        if !seen_pubkeys.insert(normalized_pubkey) {
            continue;
        }
        let pk_bytes = match hex::decode(pubkey_hex) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let sig_bytes = match hex::decode(sig_hex) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let vk = match PublicKey::from_bytes(SignatureScheme::Ed25519, &pk_bytes) {
            Ok(k) => k,
            Err(_) => continue,
        };
        let sig = match Signature::from_bytes(SignatureScheme::Ed25519, &sig_bytes) {
            Ok(s) => s,
            Err(_) => continue,
        };
        if vk.verify(msg.as_bytes(), &sig, VerifyMode::Strict).is_ok() {
            valid += 1;
            if is_primary_pubkey {
                primary_signed = true;
            }
        }
    }

    if valid < threshold {
        anyhow::bail!(
            "Multi-sig verification failed: only {}/{} valid signatures (need {})",
            valid,
            req.publisher_pubkeys.len(),
            threshold
        )
    }

    if !primary_signed {
        anyhow::bail!(
            "Multi-sig verification failed: the declared namespace controller key did not sign"
        )
    }

    Ok(())
}

fn publisher_signature_message(req: &PublishRequest) -> anyhow::Result<String> {
    if req.publisher_authorization_version == 4 {
        if req.submitted_at.timestamp_subsec_nanos() != 0 {
            anyhow::bail!("Publisher v4 submitted_at must use whole Unix seconds");
        }
        let namespace = common::authoritative_package_namespace(&req.id)
            .map_err(|error| anyhow::anyhow!("Invalid authoritative namespace: {}", error))?;
        if req.ownership_claim != namespace.trim_end_matches('@') {
            anyhow::bail!("Publisher ownership claim is not the canonical namespace");
        }
        let keyset =
            common::canonical_publisher_keyset(&req.publisher_pubkey, &req.publisher_pubkeys);
        if req.publisher_pubkeys.is_empty()
            || !req.signature.is_empty()
            || req.threshold == 0
            || req.threshold > keyset.len()
            || req.publisher_pubkeys != keyset
            || !keyset.contains(&req.publisher_pubkey)
        {
            anyhow::bail!("Publisher v4 multisig policy is not canonical");
        }
        if req.source_hash.len() != 64
            || req.source_hash != req.source_hash.to_ascii_lowercase()
            || !req.source_hash.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            anyhow::bail!("Publisher v4 source hash must be lowercase SHA-256");
        }
        let proof_digest = match &req.ownership_proof {
            Some(proof) => {
                proof
                    .validate_structure()
                    .map_err(|error| anyhow::anyhow!("Invalid ownership proof: {}", error))?;
                proof.digest()
            }
            None => String::new(),
        };
        let certificate_digest = req
            .namespace_authority_certificate
            .as_ref()
            .map(common::CertifiedNamespaceAuthority::digest)
            .unwrap_or_default();
        let key_bundle_sha256 = req
            .key_bundle
            .as_ref()
            .map(|bundle| common::sha256_hex(bundle.as_bytes()))
            .unwrap_or_default();
        let pgp_signature_sha256 = req
            .pgp_signature
            .as_ref()
            .map(|value| common::sha256_hex(value.as_bytes()))
            .unwrap_or_default();
        let pgp_public_key_sha256 = req
            .pgp_public_key
            .as_ref()
            .map(|value| common::sha256_hex(value.as_bytes()))
            .unwrap_or_default();
        let base = common::publish_signature_message_v4(
            &req.publisher_chain_id,
            &req.publisher_genesis_hash,
            &req.publisher_staking_contract,
            &req.id,
            &req.content_hash,
            &req.source_hash,
            &req.manifest_hash,
            &req.ipfs_cid,
            req.shielded,
            &key_bundle_sha256,
            &pgp_signature_sha256,
            &pgp_public_key_sha256,
            &req.publisher_pubkey,
            &req.publisher_address,
            &req.ownership_claim,
            &req.publisher_nonce,
            req.submitted_at.timestamp(),
            req.publisher_expires_at,
            req.threshold,
            &req.publisher_pubkeys,
            &proof_digest,
            &certificate_digest,
        );
        // ADR-017 §10.11: the same key-id lines as
        // `PublisherAuthorizationV1::signing_message`, so every signer and
        // the EVM signature cover the named ML-DSA-44 keys.
        return Ok(common::publisher_signature::bind_pq_keys(
            &base,
            req.publisher_pubkeys
                .iter()
                .zip(&req.publisher_pq_pubkeys)
                .filter(|(_, pq)| !pq.is_empty())
                .map(|(ed, pq)| (ed.as_str(), pq.as_str())),
        ));
    }
    if !req.publisher_nonce.trim().is_empty()
        && req.publisher_expires_at > 0
        && !req.manifest_hash.trim().is_empty()
        && !req.publisher_chain_id.trim().is_empty()
        && !req.publisher_staking_contract.trim().is_empty()
    {
        if let Some(proof) = &req.ownership_proof {
            proof
                .validate_structure()
                .map_err(|error| anyhow::anyhow!("Invalid ownership proof: {}", error))?;
            if proof.namespace != common::package_namespace_prefix(&req.id) {
                anyhow::bail!("Ownership proof namespace does not match the submitted package");
            }
            if !proof
                .controller_evm_address
                .eq_ignore_ascii_case(&req.publisher_address)
            {
                anyhow::bail!("Ownership proof EVM controller does not match the publisher");
            }
            if !proof
                .controller_ed25519_pubkey
                .eq_ignore_ascii_case(&req.publisher_pubkey)
            {
                anyhow::bail!("Ownership proof Ed25519 controller does not match the publisher");
            }
            return Ok(common::publish_signature_message_v3(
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
                &proof.digest(),
            ));
        }
        return Ok(common::publish_signature_message_v2(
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
        ));
    }

    Ok(common::publish_signature_message(
        &req.id,
        &req.content_hash,
        &req.publisher_address,
    ))
}

async fn verify_publisher_dual_proof(
    state: &SharedState,
    request: &PublishRequest,
) -> anyhow::Result<()> {
    let (chain_id, genesis_hash, staking_contract) = {
        let state = state.read().await;
        (
            state.config.chain_id.clone(),
            state.config.network_genesis_hash.clone(),
            state.config.staking_addr.clone(),
        )
    };
    if chain_id.trim().is_empty() || staking_contract.trim().is_empty() {
        anyhow::bail!(
            "Publisher dual-key proof cannot be verified without CREG_CHAIN_ID and CREG_STAKING_ADDR"
        );
    }
    if request.publisher_chain_id != chain_id {
        anyhow::bail!("Publisher proof chain ID does not match this node");
    }
    if request.publisher_authorization_version == 4
        && request.publisher_genesis_hash != genesis_hash
    {
        anyhow::bail!("Publisher proof genesis hash does not match this network");
    }
    if common::canonical_publisher_address(&request.publisher_staking_contract)
        != common::canonical_publisher_address(&staking_contract)
    {
        anyhow::bail!("Publisher proof staking contract does not match this node");
    }
    let nonce = request.publisher_nonce.trim();
    if nonce.is_empty() || nonce.len() > 128 {
        anyhow::bail!("Publisher proof nonce must contain 1 to 128 characters");
    }
    if !nonce
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        anyhow::bail!("Publisher proof nonce may contain only ASCII letters, digits, '-' and '_'");
    }
    let now = chrono::Utc::now().timestamp();
    let issued_at = request.submitted_at.timestamp();
    if issued_at > now.saturating_add(MAX_PUBLISHER_PROOF_CLOCK_SKEW_SECS) {
        anyhow::bail!("Publisher proof issued-at time is too far in the future");
    }
    if request.publisher_expires_at <= now as u64 {
        anyhow::bail!("Publisher proof has expired");
    }
    if request.publisher_expires_at > now.saturating_add(MAX_PUBLISHER_PROOF_LIFETIME_SECS) as u64 {
        anyhow::bail!("Publisher proof expiry exceeds the 24-hour maximum");
    }
    let expected_claim = format!("{}:{}", request.id.ecosystem, request.id.name);
    if request.ownership_claim != expected_claim {
        anyhow::bail!("Publisher ownership claim does not match the package namespace");
    }
    let expected_manifest_hash = common::sha256_hex(
        &serde_json::to_vec(&request.manifest).context("Failed to serialize package manifest")?,
    );
    if !request
        .manifest_hash
        .eq_ignore_ascii_case(&expected_manifest_hash)
    {
        anyhow::bail!("Publisher proof manifest digest does not match the submitted manifest");
    }
    let message = publisher_signature_message(request)?;
    let recovered = recover_evm_personal_signer(&message, &request.publisher_evm_signature)?;
    if recovered != common::canonical_publisher_address(&request.publisher_address) {
        anyhow::bail!(
            "EVM signature recovered {}, expected {}",
            recovered,
            common::canonical_publisher_address(&request.publisher_address)
        );
    }
    Ok(())
}

pub(crate) fn recover_evm_personal_signer(
    message: &str,
    signature_hex: &str,
) -> anyhow::Result<String> {
    use k256::ecdsa::{RecoveryId, Signature as K256Signature, VerifyingKey};

    let normalized = signature_hex.trim().trim_start_matches("0x");
    let bytes = hex::decode(normalized).context("EVM signature must be valid hex")?;
    if bytes.len() != 65 {
        anyhow::bail!("EVM signature must be 65 bytes");
    }
    let recovery = match bytes[64] {
        0 | 1 => bytes[64],
        27 | 28 => bytes[64] - 27,
        other => anyhow::bail!("Unsupported EVM signature recovery id {}", other),
    };
    let recovery_id = RecoveryId::from_byte(recovery)
        .ok_or_else(|| anyhow::anyhow!("Invalid EVM signature recovery id"))?;
    let signature =
        K256Signature::try_from(&bytes[..64]).context("Invalid EVM signature r/s values")?;
    let prefix = format!("\x19Ethereum Signed Message:\n{}", message.len());
    let mut payload = prefix.into_bytes();
    payload.extend_from_slice(message.as_bytes());
    let digest = keccak256(payload);
    let verifying_key =
        VerifyingKey::recover_from_prehash(digest.as_slice(), &signature, recovery_id)
            .context("Failed to recover EVM signer")?;
    let encoded = verifying_key.to_encoded_point(false);
    let hash = keccak256(&encoded.as_bytes()[1..]);
    Ok(Address::from_slice(&hash.as_slice()[12..])
        .to_string()
        .to_ascii_lowercase())
}

fn parse_publisher_address(publisher_address: &str) -> Result<Address, PublisherAdmissionError> {
    let normalized = common::canonical_publisher_address(publisher_address);
    if normalized.is_empty() {
        return Err(PublisherAdmissionError::InvalidAddress(
            "Publisher EVM address is required for runtime admission".into(),
        ));
    }

    normalized.parse::<Address>().map_err(|_| {
        PublisherAdmissionError::InvalidAddress(
            "Publisher EVM address must be a valid 0x-prefixed address".into(),
        )
    })
}

pub(crate) async fn ensure_publisher_staked(
    state: &SharedState,
    publisher_address: &str,
) -> Result<(), PublisherAdmissionError> {
    let publisher = parse_publisher_address(publisher_address)?;

    // 1. Check in-memory stake cache first (sub-millisecond RAM lookup)
    {
        let s = state.read().await;
        if let Some(staked) = s.get_cached_publisher_stake(&publisher) {
            if staked == alloy::primitives::U256::ZERO {
                return Err(PublisherAdmissionError::Unstaked(format!(
                    "Publisher {} has no on-chain stake and cannot publish",
                    common::canonical_publisher_address(publisher_address)
                )));
            }
            return Ok(());
        }
    }

    // 2. Cache miss or expired: query on-chain via L1 RPC
    let (rpc_url, staking_addr_s) = {
        let s = state.read().await;
        (s.config.eth_rpc_url.clone(), s.config.staking_addr.clone())
    };

    if rpc_url.trim().is_empty() {
        return Err(PublisherAdmissionError::Unavailable(
            "Publisher stake enforcement unavailable: CREG_ETH_RPC is not configured".into(),
        ));
    }
    if staking_addr_s.trim().is_empty()
        || staking_addr_s.eq_ignore_ascii_case("0x0000000000000000000000000000000000000000")
    {
        return Err(PublisherAdmissionError::Unavailable(
            "Publisher stake enforcement unavailable: CREG_STAKING_ADDR is not configured".into(),
        ));
    }

    let staking_addr = staking_addr_s.parse::<Address>().map_err(|_| {
        PublisherAdmissionError::Unavailable(
            "Publisher stake enforcement unavailable: CREG_STAKING_ADDR is invalid".into(),
        )
    })?;

    let provider = crate::rpc_failover::build_l1_provider(&rpc_url).map_err(|_| {
        PublisherAdmissionError::Unavailable(
            "Publisher stake enforcement unavailable: CREG_ETH_RPC is invalid".into(),
        )
    })?;
    let staking = IPublisherStakingRead::new(staking_addr, &provider);
    let staked = staking
        .stakedBalance(publisher)
        .call()
        .await
        .map_err(|error| {
            PublisherAdmissionError::Unavailable(format!(
                "Publisher stake lookup failed: {}",
                error
            ))
        })?
        ._0;

    // 3. Cache the verified on-chain balance
    {
        let mut s = state.write().await;
        s.set_cached_publisher_stake(publisher, staked);
    }

    if staked == alloy::primitives::U256::ZERO {
        return Err(PublisherAdmissionError::Unstaked(format!(
            "Publisher {} has no on-chain stake and cannot publish",
            common::canonical_publisher_address(publisher_address)
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        chain_store::ChainStore,
        config::NodeConfig,
        pending_pool::PendingPool,
        publisher_index::PublisherIndex,
        state::{
            BridgeStatus, NodeState, P2PStatus, ValidatorRegistrationStatus, ValidatorSetSyncStatus,
        },
    };
    use axum::{http::StatusCode, routing::post, Json, Router};
    use common::{PackageId, PackageManifest, PublishRequest};
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;
    use serde_json::Value;
    use std::{collections::HashMap, sync::Arc};
    use tempfile::TempDir;
    use tokio::{
        net::TcpListener,
        sync::{Mutex, RwLock},
    };

    fn env_lock() -> &'static Mutex<()> {
        crate::config::global_test_env_lock()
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

    fn make_tarball(path: &str, content: &str) -> anyhow::Result<Vec<u8>> {
        let mut tar_bytes = Vec::new();
        {
            let encoder =
                flate2::write::GzEncoder::new(&mut tar_bytes, flate2::Compression::default());
            let mut archive = tar::Builder::new(encoder);
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive.append_data(&mut header, path, content.as_bytes())?;
            archive.finish()?;
            archive.into_inner()?.finish()?;
        }
        Ok(tar_bytes)
    }

    fn write_rules(dir: &std::path::Path, threat_level: u8) -> anyhow::Result<()> {
        std::fs::create_dir_all(dir)?;
        std::fs::write(
            dir.join("test-malware.yar"),
            format!(
                r#"
rule TestMaliciousPayload {{
    meta:
        threat_level = {threat_level}
        description = "test malicious payload"
        category = "test"
    strings:
        $payload = "MALICIOUS_PAYLOAD"
    condition:
        $payload
}}
"#
            ),
        )?;
        Ok(())
    }

    /// The snapshots that `phase-c-real-fleet` builds need before they
    /// approve anything. They match no package.
    fn write_scanner_snapshots(dir: &std::path::Path) -> anyhow::Result<()> {
        let known_malicious: serde_json::Map<String, Value> = (0..1_000)
            .map(|index| {
                let entry = serde_json::json!({
                    "label": "test", "threat_level": 5, "source": "test"
                });
                (format!("{index:064x}"), entry)
            })
            .collect();
        let threats = serde_json::json!({
            "schema": "creg-threat-db-v1",
            "source": "https://mb-api.abuse.ch/api/v1/",
            "source_response_sha256": "0".repeat(64),
            "built_at": "test",
            "entries": known_malicious,
        });
        let advisories = serde_json::json!({
            "epoch": "test",
            "schema": "creg-osv-snapshot-v1",
            "source": "https://api.osv.dev/v1/query",
            "built_at": "test",
            "entries": { "npm:other@1.0.0": [] },
        });
        std::fs::write(dir.join("threats.json"), threats.to_string())?;
        std::fs::write(dir.join("osv.json"), advisories.to_string())?;
        Ok(())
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

    async fn spawn_mock_ipfs(payload: Vec<u8>, status: StatusCode) -> String {
        async fn handle_ipfs(
            payload: Vec<u8>,
            status: StatusCode,
        ) -> impl axum::response::IntoResponse {
            (status, payload)
        }

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/api/v0/cat",
            post({
                let payload = payload.clone();
                move || handle_ipfs(payload.clone(), status)
            }),
        );

        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        format!("http://{}", addr)
    }

    fn test_validator_set(staked_balance: u64) -> common::ValidatorSet {
        let mut vs = common::ValidatorSet::default();
        vs.validators.push(common::Validator {
            id: "v-test".into(),
            alias: "v-test".into(),
            pubkey: "p-test".into(),
            eth_address: "0x1111111111111111111111111111111111111111".into(),
            stake: staked_balance,
            reputation: 50,
            status: "active".into(),
            performance_score: 500,
            contribution_count: 0,
            pq_pubkey: None,
        });
        vs
    }

    async fn make_test_state(
        staked_balance: u64,
        ipfs_url: String,
    ) -> anyhow::Result<(SharedState, TempDir)> {
        let rpc_url = spawn_mock_staking_rpc(staked_balance).await;
        let tempdir = tempfile::tempdir()?;
        let chain = ChainStore::open(tempdir.path())?;
        let validator_set = test_validator_set(staked_balance);

        let state = Arc::new(RwLock::new(NodeState {
            chain,
            pending_pool: PendingPool::new(),
            publisher_index: PublisherIndex::new(),
            validator_set_bootstrap: validator_set.clone(),
            validator_set_snapshot: Arc::new(crate::state::ArcSwap::from_pointee(
                validator_set.clone(),
            )),
            validator_set,
            package_rounds: HashMap::new(),
            package_committees: HashMap::new(),
            config: NodeConfig {
                data_dir: tempdir.path().to_path_buf(),
                eth_rpc_url: rpc_url,
                staking_addr: "0x1000000000000000000000000000000000000001".into(),
                ipfs_url,
                ..Default::default()
            },
            p2p_status: P2PStatus::default(),
            bridge_status: BridgeStatus::default(),
            vrf_proofs: HashMap::new(),
            decryption_shares: HashMap::new(),
            validator_registrations: HashMap::<String, ValidatorRegistrationStatus>::new(),
            validator_set_sync: ValidatorSetSyncStatus::default(),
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

        Ok((state, tempdir))
    }

    fn signed_request(payload: &[u8], content_hash: String, cid: &str) -> PublishRequest {
        let (sk, pk) = make_keypair();
        let mut request = PublishRequest {
            id: PackageId::new("npm", "test", "1.0.0"),
            content_hash,
            ipfs_cid: cid.into(),
            publisher_address: "0x1111111111111111111111111111111111111111".into(),
            publisher_pubkey: pk,
            signature: String::new(),
            manifest: PackageManifest::default(),
            submitted_at: chrono::Utc::now(),
            shielded: false,
            key_bundle: None,
            pgp_signature: None,
            pgp_public_key: None,
            threshold: 0,
            publisher_pubkeys: Vec::new(),
            signatures: Vec::new(),
            ..Default::default()
        };
        let message = common::publish_signature_message(
            &request.id,
            &request.content_hash,
            &request.publisher_address,
        );
        request.signature = hex::encode(sk.sign(message.as_bytes()).to_bytes());
        assert_eq!(request.content_hash, common::sha256_hex(payload));
        request
    }

    async fn admit_for_test(
        state: &SharedState,
        request: PublishRequest,
    ) -> Result<AdmissionReceipt, AdmissionError> {
        // Existing package-admission fixtures exercise scanner and storage
        // behavior with a synthetic Ed25519-only publisher. Production code
        // rejects this path by default; tests opt in locally and explicitly.
        let _legacy = EnvRestore::set("CREG_ALLOW_LEGACY_PUBLISHER_PROOF", "true");
        admit_publish_request(
            state,
            request,
            AdmissionOptions {
                surface: AdmissionSurface::Rest,
                verify_publisher_auth: true,
            },
        )
        .await
    }

    #[tokio::test]
    async fn publisher_admission_rejects_legacy_proof_by_default() -> anyhow::Result<()> {
        let _guard = env_lock().lock().await;
        let _legacy = EnvRestore::remove("CREG_ALLOW_LEGACY_PUBLISHER_PROOF");
        let _production = EnvRestore::remove("CREG_PRODUCTION");
        let (state, _tempdir) = make_test_state(1, "http://127.0.0.1:65535".into()).await?;
        let request = signed_request(b"payload", common::sha256_hex(b"payload"), "bafylegacy");

        let error = verify_publish_auth(&state, &request).await.unwrap_err();
        assert!(matches!(
            error,
            AdmissionError::InvalidPublisherSignature(message)
                if message.contains("Publisher EVM signature is required")
        ));
        Ok(())
    }

    #[test]
    fn multisig_requires_the_declared_namespace_controller_to_sign() {
        let (_controller_signing_key, controller_pubkey) = make_keypair();
        let (first_signing_key, first_pubkey) = make_keypair();
        let (second_signing_key, second_pubkey) = make_keypair();
        let mut request = signed_request(
            b"payload",
            common::sha256_hex(b"payload"),
            "bafymultisig-controller",
        );
        request.publisher_pubkey = controller_pubkey;
        request.publisher_pubkeys = vec![first_pubkey, second_pubkey];
        request.threshold = 2;
        let message = common::publish_signature_message(
            &request.id,
            &request.content_hash,
            &request.publisher_address,
        );
        request.signatures = vec![
            hex::encode(first_signing_key.sign(message.as_bytes()).to_bytes()),
            hex::encode(second_signing_key.sign(message.as_bytes()).to_bytes()),
        ];

        let error = verify_publish_sig(&request).unwrap_err();
        assert!(error
            .to_string()
            .contains("declared namespace controller key did not sign"));
    }

    #[test]
    fn namespace_controller_check_rejects_a_different_key_and_accepts_key_casing() {
        let prefix = "npm:controlled-package@";
        assert!(
            ensure_namespace_controller(prefix, "AABB", Some("aabb".into()), None, false).is_ok()
        );
        assert!(matches!(
            ensure_namespace_controller(prefix, "ccdd", Some("aabb".into()), None, false),
            Err(AdmissionError::NamespaceOwned(_))
        ));
    }

    #[tokio::test]
    async fn admission_rejects_missing_yara_rules() -> anyhow::Result<()> {
        let _guard = env_lock().lock().await;
        let no_rules = tempfile::tempdir()?;
        let _rules = EnvRestore::set("CREG_YARA_RULES_DIR", no_rules.path().display().to_string());
        let payload = make_tarball("index.js", "console.log('safe');")?;
        let ipfs_url = spawn_mock_ipfs(payload.clone(), StatusCode::OK).await;
        let (state, _tempdir) = make_test_state(1, ipfs_url).await?;
        let request = signed_request(&payload, common::sha256_hex(&payload), "bafymissingrules");

        let error = admit_for_test(&state, request).await.unwrap_err();
        assert!(matches!(
            error,
            AdmissionError::Scanner(crate::admission_scan::AdmissionScanError::RulesUnavailable)
        ));
        assert!(!state.read().await.pending_pool.contains("npm:test@1.0.0"));
        Ok(())
    }

    #[tokio::test]
    async fn admission_rejects_ipfs_fetch_failure() -> anyhow::Result<()> {
        let _guard = env_lock().lock().await;
        let rules = tempfile::tempdir()?;
        write_rules(rules.path(), 5)?;
        let _rules = EnvRestore::set("CREG_YARA_RULES_DIR", rules.path().display().to_string());
        let payload = make_tarball("index.js", "console.log('safe');")?;
        let ipfs_url =
            spawn_mock_ipfs(b"missing".to_vec(), StatusCode::INTERNAL_SERVER_ERROR).await;
        let (state, _tempdir) = make_test_state(1, ipfs_url).await?;
        let request = signed_request(&payload, common::sha256_hex(&payload), "bafyipfsfail");

        let error = admit_for_test(&state, request).await.unwrap_err();
        assert!(matches!(
            error,
            AdmissionError::Scanner(crate::admission_scan::AdmissionScanError::IpfsFetch { .. })
        ));
        assert!(!state.read().await.pending_pool.contains("npm:test@1.0.0"));
        Ok(())
    }

    #[tokio::test]
    async fn admission_rejects_content_hash_mismatch() -> anyhow::Result<()> {
        let _guard = env_lock().lock().await;
        let rules = tempfile::tempdir()?;
        write_rules(rules.path(), 5)?;
        let _rules = EnvRestore::set("CREG_YARA_RULES_DIR", rules.path().display().to_string());
        let payload = make_tarball("index.js", "console.log('safe');")?;
        let ipfs_url = spawn_mock_ipfs(payload.clone(), StatusCode::OK).await;
        let (state, _tempdir) = make_test_state(1, ipfs_url).await?;
        let wrong_hash = common::sha256_hex(b"different payload");
        let request = signed_request(b"different payload", wrong_hash, "bafyhashmismatch");

        let error = admit_for_test(&state, request).await.unwrap_err();
        assert!(matches!(
            error,
            AdmissionError::Scanner(
                crate::admission_scan::AdmissionScanError::ContentHashMismatch { .. }
            )
        ));
        assert!(!state.read().await.pending_pool.contains("npm:test@1.0.0"));
        Ok(())
    }

    #[tokio::test]
    async fn admission_rejects_oversized_payload() -> anyhow::Result<()> {
        let _guard = env_lock().lock().await;
        let rules = tempfile::tempdir()?;
        write_rules(rules.path(), 5)?;
        let _rules = EnvRestore::set("CREG_YARA_RULES_DIR", rules.path().display().to_string());
        let _limit = EnvRestore::set("CREG_PRE_MEMPOOL_SCAN_MAX_BYTES", "8");
        let payload = make_tarball("index.js", "console.log('safe');")?;
        let ipfs_url = spawn_mock_ipfs(payload.clone(), StatusCode::OK).await;
        let (state, _tempdir) = make_test_state(1, ipfs_url).await?;
        let request = signed_request(&payload, common::sha256_hex(&payload), "bafytoolarge");

        let error = admit_for_test(&state, request).await.unwrap_err();
        assert!(matches!(
            error,
            AdmissionError::Scanner(
                crate::admission_scan::AdmissionScanError::PayloadTooLarge { .. }
            )
        ));
        assert!(!state.read().await.pending_pool.contains("npm:test@1.0.0"));
        Ok(())
    }

    #[tokio::test]
    async fn admission_rejects_malicious_yara_match() -> anyhow::Result<()> {
        let _guard = env_lock().lock().await;
        let rules = tempfile::tempdir()?;
        write_rules(rules.path(), 5)?;
        let _rules = EnvRestore::set("CREG_YARA_RULES_DIR", rules.path().display().to_string());
        let payload = make_tarball("index.js", "const marker = 'MALICIOUS_PAYLOAD';")?;
        let ipfs_url = spawn_mock_ipfs(payload.clone(), StatusCode::OK).await;
        let (state, _tempdir) = make_test_state(1, ipfs_url).await?;
        let request = signed_request(&payload, common::sha256_hex(&payload), "bafymalicious");

        let error = admit_for_test(&state, request).await.unwrap_err();
        assert!(matches!(
            error,
            AdmissionError::Scanner(crate::admission_scan::AdmissionScanError::Rejected { .. })
        ));
        assert!(!state.read().await.pending_pool.contains("npm:test@1.0.0"));
        Ok(())
    }

    #[tokio::test]
    async fn admission_accepts_benign_package_into_pending_pool() -> anyhow::Result<()> {
        let _guard = env_lock().lock().await;
        let rules = tempfile::tempdir()?;
        write_rules(rules.path(), 5)?;
        let _rules = EnvRestore::set("CREG_YARA_RULES_DIR", rules.path().display().to_string());
        let payload = make_tarball("index.js", "module.exports = () => 'safe';")?;
        let ipfs_url = spawn_mock_ipfs(payload.clone(), StatusCode::OK).await;
        let (state, _tempdir) = make_test_state(1, ipfs_url).await?;
        let request = signed_request(&payload, common::sha256_hex(&payload), "bafybenign");

        let receipt = admit_for_test(&state, request).await?;
        assert_eq!(receipt.canonical, "npm:test@1.0.0");
        assert_eq!(receipt.pending_count, 1);
        assert!(state.read().await.pending_pool.contains("npm:test@1.0.0"));
        // Small integration test for admission committee
        let guard = state.read().await;
        let committee = guard.pending_pool.get_committee("npm:test@1.0.0");
        assert!(
            committee.is_some(),
            "committee should be computed at admission time"
        );
        assert_eq!(
            committee.unwrap().size,
            1,
            "for 1 validator test, committee size should be 1"
        );
        Ok(())
    }

    /// Four active validators, as the shipped build needs for a block quorum.
    fn four_validators() -> (Vec<SigningKey>, common::ValidatorSet) {
        let keys: Vec<_> = (0..4).map(|_| SigningKey::generate(&mut OsRng)).collect();
        let validators = keys
            .iter()
            .enumerate()
            .map(|(index, key)| common::Validator {
                id: format!("v{index}"),
                alias: format!("v{index}"),
                pubkey: hex::encode(key.verifying_key().as_bytes()),
                eth_address: format!("0x{index:040x}"),
                stake: 100,
                reputation: 100,
                status: "active".into(),
                performance_score: 500,
                contribution_count: 0,
                pq_pubkey: None,
            })
            .collect();
        (keys, common::ValidatorSet::new(validators))
    }

    async fn use_validator_set(state: &SharedState, set: &common::ValidatorSet) {
        let mut s = state.write().await;
        s.validator_set_bootstrap = set.clone();
        s.set_validator_set(set.clone());
    }

    /// What `on_block_committed` does to the in-memory set when a block holds
    /// a package, until the next validator-set sync restores it.
    async fn change_scores_like_a_block(state: &SharedState) {
        let mut s = state.write().await;
        let before = common::canonical_validator_set_hash(&s.validator_set);
        let votes: Vec<_> = (0..3)
            .map(|index| common::ValidatorSignature {
                validator_id: format!("v{index}"),
                vote: common::ValidatorVote::Approve,
                ..Default::default()
            })
            .collect();
        update_performance_scores(
            &mut s.validator_set,
            &votes,
            &common::AnalysisCommittee::default(),
            true,
            0,
        );
        assert_ne!(
            common::canonical_validator_set_hash(&s.validator_set),
            before
        );
    }

    #[tokio::test]
    async fn admission_after_a_package_block_uses_the_set_blocks_are_checked_against(
    ) -> anyhow::Result<()> {
        let _guard = env_lock().lock().await;
        let rules = tempfile::tempdir()?;
        write_rules(rules.path(), 5)?;
        let _rules = EnvRestore::set("CREG_YARA_RULES_DIR", rules.path().display().to_string());
        let payload = make_tarball("index.js", "module.exports = () => 'safe';")?;
        let ipfs_url = spawn_mock_ipfs(payload.clone(), StatusCode::OK).await;
        let (state, _tempdir) = make_test_state(1, ipfs_url).await?;
        let (_keys, set) = four_validators();
        use_validator_set(&state, &set).await;
        change_scores_like_a_block(&state).await;

        let request = signed_request(&payload, common::sha256_hex(&payload), "bafyscores");
        admit_for_test(&state, request).await?;

        let s = state.read().await;
        let committee = s.pending_pool.get_committee("npm:test@1.0.0").unwrap();
        assert_eq!(
            committee.validator_snapshot_hash,
            common::canonical_validator_set_hash(&set),
            "a block holding this package would be refused"
        );
        Ok(())
    }

    #[tokio::test]
    async fn admission_after_a_package_block_keeps_the_certified_snapshot() -> anyhow::Result<()> {
        let _guard = env_lock().lock().await;
        let rules = tempfile::tempdir()?;
        write_rules(rules.path(), 5)?;
        let _rules = EnvRestore::set("CREG_YARA_RULES_DIR", rules.path().display().to_string());
        let _required = EnvRestore::set("CREG_REQUIRE_CERTIFIED_COMMITTEES", "true");
        let payload = make_tarball("index.js", "module.exports = () => 'safe';")?;
        let ipfs_url = spawn_mock_ipfs(payload.clone(), StatusCode::OK).await;
        let (state, tempdir) = make_test_state(1, ipfs_url).await?;
        let (keys, set) = four_validators();
        use_validator_set(&state, &set).await;
        let set_hash = common::canonical_validator_set_hash(&set);
        let mut snapshot = common::AuthenticatedValidatorSetSnapshot {
            schema_version: common::VALIDATOR_SNAPSHOT_SCHEMA_VERSION,
            effective_from_height: 1,
            previous_block_hash: state.read().await.chain.tip_hash()?,
            previous_validator_set_hash: set_hash.clone(),
            validators: set.clone(),
            validator_set_hash: set_hash.clone(),
            transition_signatures: vec![],
        };
        let message = common::validator_set_transition_message(&snapshot);
        for (index, key) in keys.iter().enumerate() {
            snapshot
                .transition_signatures
                .push(common::ValidatorSetTransitionSignature {
                    validator_id: format!("v{index}"),
                    validator_pubkey: hex::encode(key.verifying_key().as_bytes()),
                    signature: hex::encode(key.sign(message.as_bytes()).to_bytes()),
                    pq_signature: None,
                });
        }
        crate::validator_set_history::record_authenticated(tempdir.path(), snapshot, &set, None)
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        change_scores_like_a_block(&state).await;

        let request = signed_request(&payload, common::sha256_hex(&payload), "bafycertified");
        admit_for_test(&state, request).await?;

        let s = state.read().await;
        let committee = s.pending_pool.get_committee("npm:test@1.0.0").unwrap();
        assert!(!committee.validator_snapshot_certificate_hash.is_empty());
        assert_eq!(committee.validator_snapshot_hash, set_hash);
        Ok(())
    }

    /// Store block 1 with this package, signed by three of the four validators.
    async fn commit_in_block(
        state: &SharedState,
        request: &PublishRequest,
        keys: &[SigningKey],
        set: &common::ValidatorSet,
    ) -> anyhow::Result<()> {
        let mut s = state.write().await;
        let parent = s.chain.get_block_by_height(0)?.unwrap();
        let tx = common::Transaction::Publish(common::ChainRecord {
            id: request.id.clone(),
            content_hash: request.content_hash.clone(),
            ipfs_cid: request.ipfs_cid.clone(),
            publisher_pubkey: request.publisher_pubkey.clone(),
            status: PackageStatus::Verified,
            ..Default::default()
        });
        let active: Vec<_> = set
            .validators
            .iter()
            .map(|validator| consensus::vrf::VrfValidator {
                id: validator.id.clone(),
                pubkey: validator.pubkey.clone(),
                vrf_output: None,
                vrf_proof: None,
            })
            .collect();
        let mut block = common::Block {
            header: common::BlockHeader {
                height: 1,
                prev_hash: parent.hash(),
                merkle_root: common::merkle_root(std::slice::from_ref(&tx)),
                proposer_id: consensus::vrf::select_proposer_deterministic(&active, &parent.hash())
                    .unwrap(),
                timestamp: chrono::Utc::now(),
                validator_set_hash: common::canonical_validator_set_hash(set),
                vrf_output: None,
                vrf_proof: None,
                view_number: 0,
                view_change_certificate: vec![],
                status_root: None,
            },
            transactions: vec![tx],
            pbft_signatures: vec![],
        };
        let message = consensus::pbft::pbft_signature_message("commit", &block.hash());
        block.pbft_signatures = keys
            .iter()
            .take(3)
            .enumerate()
            .map(|(index, key)| common::BlockSignature {
                validator_id: format!("v{index}"),
                pubkey: hex::encode(key.verifying_key().as_bytes()),
                signature: hex::encode(key.sign(message.as_bytes()).to_bytes()),
                pq_signature: None,
            })
            .collect();
        s.chain.insert_block(&block)?;
        s.on_block_committed(&block);
        Ok(())
    }

    /// Validator `v0` of four. Nobody else votes, so each round stays open.
    struct LoneVoter {
        state: SharedState,
        keys: Vec<SigningKey>,
        set: common::ValidatorSet,
        payload: Vec<u8>,
        _env: Vec<EnvRestore>,
        _dirs: [TempDir; 2],
        // Last, so that the environment is restored under the lock.
        _guard: tokio::sync::MutexGuard<'static, ()>,
    }

    impl LoneVoter {
        async fn new() -> anyhow::Result<Self> {
            let guard = env_lock().lock().await;
            let rules = tempfile::tempdir()?;
            write_rules(rules.path(), 5)?;
            write_scanner_snapshots(rules.path())?;
            let snapshot = |name| rules.path().join(name).display().to_string();
            let mut env = vec![
                EnvRestore::set("CREG_YARA_RULES_DIR", rules.path().display().to_string()),
                EnvRestore::set("CREG_THREAT_DB_PATH", snapshot("threats.json")),
                EnvRestore::set("CREG_OSV_SNAPSHOT_PATH", snapshot("osv.json")),
                EnvRestore::set("CREG_OSV_SNAPSHOT_EPOCH", "test"),
                EnvRestore::set("CREG_OSV_CONSENSUS", "true"),
                EnvRestore::set("CREG_DEV_SANDBOX", "true"),
                EnvRestore::set("CREG_TESTNET", "true"),
                EnvRestore::set("CREG_OSV_LIVE_FALLBACK", "false"),
            ];
            let profile = ml_validator::scanner_profile::current().digest;
            env.push(EnvRestore::set("CREG_SCANNER_PROFILE_DIGEST", profile));
            let payload = make_tarball("index.js", "module.exports = () => 'safe';")?;
            let ipfs_url = spawn_mock_ipfs(payload.clone(), StatusCode::OK).await;
            let (state, data) = make_test_state(1, ipfs_url).await?;
            let (keys, set) = four_validators();
            use_validator_set(&state, &set).await;
            {
                let mut s = state.write().await;
                s.config.is_validator = true;
                s.config.node_id = "v0".into();
                s.config.validator_privkey = Some(hex::encode(keys[0].to_bytes()).into());
                s.config.vote_timeout_secs = 600;
            }
            Ok(Self {
                state,
                keys,
                set,
                payload,
                _env: env,
                _dirs: [rules, data],
                _guard: guard,
            })
        }

        async fn add_pending(&self, name: &str) {
            self.add_pending_for(name, 0).await;
        }

        /// The publisher's authorization expires `lifetime_secs` from now.
        async fn add_pending_for(&self, name: &str, lifetime_secs: i64) {
            let now = chrono::Utc::now();
            let mut s = self.state.write().await;
            assert!(s.pending_pool.insert(PublishRequest {
                id: PackageId::new("npm", name, "1.0.0"),
                content_hash: common::sha256_hex(&self.payload),
                ipfs_cid: "bafypending".into(),
                submitted_at: now,
                publisher_expires_at: (now.timestamp() + lifetime_secs) as u64,
                ..Default::default()
            }));
        }

        /// This validator's own vote, the only one so far.
        async fn own_vote(&self, canonical: &str) -> common::ValidatorSignature {
            let s = self.state.read().await;
            s.package_round(canonical).unwrap().signatures()[0].clone()
        }

        /// Another validator's vote that agrees with `own_vote`.
        fn peer_vote(
            &self,
            peer: usize,
            own_vote: &common::ValidatorSignature,
        ) -> common::ValidatorSignature {
            let peer = &self.set.validators[peer];
            common::ValidatorSignature {
                validator_id: peer.id.clone(),
                validator_pubkey: peer.pubkey.clone(),
                ..own_vote.clone()
            }
        }

        /// Wait until the vote round has passed its time limit.
        async fn overdue(&self, canonical: &str) {
            tokio::time::timeout(std::time::Duration::from_secs(20), async {
                loop {
                    let s = self.state.read().await;
                    if s.pending_pool.get(canonical).expect("dropped").overdue {
                        break;
                    }
                    drop(s);
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{canonical} never passed its time limit"));
        }

        /// Submit other content for a pending package.
        async fn correct(&mut self, name: &str) -> anyhow::Result<String> {
            self.payload = make_tarball("index.js", "module.exports = () => 'fixed';")?;
            let ipfs_url = spawn_mock_ipfs(self.payload.clone(), StatusCode::OK).await;
            self.state.write().await.config.ipfs_url = ipfs_url;
            self.add_pending(name).await;
            Ok(common::sha256_hex(&self.payload))
        }

        /// Wait until this validator checks the package and votes.
        async fn voted_on(&self, canonical: &str) {
            tokio::time::timeout(std::time::Duration::from_secs(40), async {
                while self.state.read().await.package_round(canonical).is_none() {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("no vote on {canonical}"));
        }

        /// Wait for another vote of this validator than `old_vote`.
        async fn voted_again(&self, canonical: &str, old_vote: &common::ValidatorSignature) {
            tokio::time::timeout(std::time::Duration::from_secs(40), async {
                loop {
                    let s = self.state.read().await;
                    let votes = s.package_round(canonical).map(|round| round.signatures());
                    if votes.into_iter().flatten().any(|vote| {
                        vote.validator_id == "v0" && vote.signature != old_vote.signature
                    }) {
                        break;
                    }
                    drop(s);
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("no other vote on {canonical}"));
        }

        /// The validators whose votes on the package are kept.
        async fn voters(&self, canonical: &str) -> Vec<String> {
            let s = self.state.read().await;
            let votes = s.package_round(canonical).unwrap().signatures();
            let mut voters: Vec<_> = votes.iter().map(|vote| vote.validator_id.clone()).collect();
            voters.sort();
            voters
        }

        /// Returns the finalized transactions and the P2P commands.
        fn start_pipeline(
            &self,
        ) -> (
            tokio::sync::mpsc::Receiver<common::Transaction>,
            tokio::sync::mpsc::Receiver<crate::p2p::P2PCommand>,
        ) {
            let (tx_out, finalized) = tokio::sync::mpsc::channel(4);
            let (sender, commands) = tokio::sync::mpsc::channel(64);
            tokio::spawn(crate::validator_pipeline::run(
                self.state.clone(),
                tx_out,
                crate::p2p::P2PHandle { sender },
            ));
            (finalized, commands)
        }
    }

    /// Other validators may be waiting for this one's vote on the new package,
    /// so a package that only waits must not hold a permit.
    #[tokio::test]
    async fn a_new_package_is_checked_while_another_waits_for_votes() -> anyhow::Result<()> {
        let node = LoneVoter::new().await?;
        let permits = &crate::validator_pipeline::PIPELINE_SEMAPHORE;
        // `LoneVoter` keeps other tests with a pipeline out.
        let all_but_one = permits.available_permits().saturating_sub(1) as u32;
        let _others = permits.acquire_many(all_but_one).await?;
        let _channels = node.start_pipeline();
        node.add_pending("first").await;
        node.voted_on("npm:first@1.0.0").await;

        node.add_pending("second").await;
        node.voted_on("npm:second@1.0.0").await;

        let s = node.state.read().await;
        assert!(s.pending_pool.contains("npm:first@1.0.0"));
        assert!(s.package_round("npm:first@1.0.0").is_some());
        Ok(())
    }

    #[tokio::test]
    async fn a_package_in_progress_is_not_started_twice() -> anyhow::Result<()> {
        const CANONICAL: &str = "npm:slow@1.0.0";
        let node = LoneVoter::new().await?;
        let _channels = node.start_pipeline();
        node.add_pending("slow").await;
        node.voted_on(CANONICAL).await;

        // Past the age at which the pool offers a stuck entry again.
        let age = chrono::Duration::minutes(10);
        node.state
            .write()
            .await
            .pending_pool
            .backdate(CANONICAL, age);
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;

        let s = node.state.read().await;
        assert_eq!(s.pending_pool.get(CANONICAL).unwrap().attempt_count, 1);
        Ok(())
    }

    #[tokio::test]
    async fn votes_that_arrive_after_the_time_limit_finish_the_package() -> anyhow::Result<()> {
        const CANONICAL: &str = "npm:late@1.0.0";
        let node = LoneVoter::new().await?;
        node.state.write().await.config.vote_timeout_secs = 1;
        let (mut finalized, _commands) = node.start_pipeline();
        node.add_pending_for("late", 3_600).await;
        node.voted_on(CANONICAL).await;
        let own_vote = node.own_vote(CANONICAL).await;
        node.overdue(CANONICAL).await;
        assert!(finalized.try_recv().is_err(), "one vote of four");

        let hash = common::sha256_hex(&node.payload);
        for peer in 1..3 {
            let vote = node.peer_vote(peer, &own_vote);
            let mut s = node.state.write().await;
            s.record_package_vote(CANONICAL, hash.as_str(), vote);
        }
        let tx = tokio::time::timeout(std::time::Duration::from_secs(10), finalized.recv())
            .await
            .expect("three of four validators approved")
            .unwrap();
        let record = tx.published_record().expect("a publication");
        assert_eq!(record.id.canonical(), CANONICAL);
        assert_eq!(record.validator_signatures.len(), 3);
        Ok(())
    }

    /// No block accepts the package from then on.
    #[tokio::test]
    async fn an_undecided_package_is_dropped_when_its_authorization_expires() -> anyhow::Result<()>
    {
        const CANONICAL: &str = "npm:undecided@1.0.0";
        let node = LoneVoter::new().await?;
        node.state.write().await.config.vote_timeout_secs = 1;
        let _channels = node.start_pipeline();
        node.add_pending_for("undecided", 15).await;
        let expiry = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        node.voted_on(CANONICAL).await;

        tokio::time::sleep_until(expiry - std::time::Duration::from_secs(3)).await;
        {
            let s = node.state.read().await;
            assert!(s.pending_pool.contains(CANONICAL), "dropped too early");
            assert!(s.package_round(CANONICAL).is_some(), "votes dropped");
        }
        tokio::time::sleep_until(expiry + std::time::Duration::from_secs(3)).await;
        let s = node.state.read().await;
        assert!(!s.pending_pool.contains(CANONICAL), "kept too long");
        assert!(s.package_round(CANONICAL).is_none(), "votes kept");
        Ok(())
    }

    /// The time limit can be far longer than what is left of an authorization.
    #[tokio::test]
    async fn an_authorization_can_expire_before_the_time_limit() -> anyhow::Result<()> {
        const CANONICAL: &str = "npm:short@1.0.0";
        let node = LoneVoter::new().await?;
        let _channels = node.start_pipeline();
        let now = chrono::Utc::now();
        node.state
            .write()
            .await
            .pending_pool
            .insert(PublishRequest {
                id: PackageId::new("npm", "short", "1.0.0"),
                content_hash: common::sha256_hex(&node.payload),
                ipfs_cid: "bafyshort".into(),
                submitted_at: now,
                publisher_authorization_version: 4,
                publisher_expires_at: (now.timestamp() + 15) as u64,
                ..Default::default()
            });
        node.voted_on(CANONICAL).await;
        tokio::time::sleep(std::time::Duration::from_secs(18)).await;

        let s = node.state.read().await;
        assert!(!s.pending_pool.contains(CANONICAL), "kept too long");
        assert!(s.package_round(CANONICAL).is_none(), "votes kept");
        Ok(())
    }

    #[tokio::test]
    async fn corrected_content_replaces_a_package_that_waits_for_votes() -> anyhow::Result<()> {
        const CANONICAL: &str = "npm:fixed@1.0.0";
        let mut node = LoneVoter::new().await?;
        let _channels = node.start_pipeline();
        node.add_pending("fixed").await;
        node.voted_on(CANONICAL).await;
        let old_vote = node.own_vote(CANONICAL).await;
        // v1 votes on the old content, v2 already on the new one.
        let old_hash = common::sha256_hex(&node.payload);
        let new_payload = make_tarball("index.js", "module.exports = () => 'fixed';")?;
        let new_hash = common::sha256_hex(&new_payload);
        for (peer, hash) in [(1, &old_hash), (2, &new_hash)] {
            let vote = node.peer_vote(peer, &old_vote);
            let mut s = node.state.write().await;
            s.record_package_vote(CANONICAL, hash.as_str(), vote);
        }

        assert_eq!(node.correct("fixed").await?, new_hash);
        node.voted_again(CANONICAL, &old_vote).await;

        assert_eq!(
            node.voters(CANONICAL).await,
            ["v0", "v2"],
            "the votes on the new content"
        );
        let s = node.state.read().await;
        let entry = s.pending_pool.get(CANONICAL).expect("still pending");
        assert_eq!(entry.request.content_hash, new_hash);
        Ok(())
    }

    /// Validators that dropped the package vote under the new authorization.
    /// Without the votes of those that still hold it, it would stay undecided.
    #[tokio::test]
    async fn an_overdue_package_can_be_submitted_again() -> anyhow::Result<()> {
        const CANONICAL: &str = "npm:again@1.0.0";
        let node = LoneVoter::new().await?;
        node.state.write().await.config.vote_timeout_secs = 1;
        let _channels = node.start_pipeline();
        let now = chrono::Utc::now();
        let request = |expires_at: i64| PublishRequest {
            id: PackageId::new("npm", "again", "1.0.0"),
            content_hash: common::sha256_hex(&node.payload),
            ipfs_cid: "bafyagain".into(),
            submitted_at: now,
            publisher_authorization_version: 4,
            publisher_expires_at: expires_at as u64,
            ..Default::default()
        };
        let old = request(now.timestamp() + 3_000);
        let new = request(now.timestamp() + 3_600);
        node.state.write().await.pending_pool.insert(old.clone());
        node.voted_on(CANONICAL).await;
        let old_vote = node.own_vote(CANONICAL).await;
        node.overdue(CANONICAL).await;
        // v1 votes on the old request, v2 already on the new one.
        for (peer, request) in [(1, &old), (2, &new)] {
            let digest = crate::validator_pipeline::authorization_digest(request);
            let voted_on = crate::state::VotedOn::new(&request.content_hash, &digest);
            let vote = node.peer_vote(peer, &old_vote);
            let mut s = node.state.write().await;
            s.record_package_vote(CANONICAL, voted_on, vote);
        }

        assert!(!node.state.write().await.pending_pool.insert(old), "replay");
        assert!(node.state.write().await.pending_pool.insert(new.clone()));
        node.voted_again(CANONICAL, &old_vote).await;

        assert_eq!(
            node.voters(CANONICAL).await,
            ["v0", "v2"],
            "the votes on the new request"
        );
        let s = node.state.read().await;
        let entry = s.pending_pool.get(CANONICAL).expect("still pending");
        assert_eq!(entry.request.publisher_expires_at, new.publisher_expires_at);
        Ok(())
    }

    #[tokio::test]
    async fn content_that_was_replaced_during_its_check_gets_no_vote() -> anyhow::Result<()> {
        const CANONICAL: &str = "npm:fixed@1.0.0";
        let node = LoneVoter::new().await?;
        let permits = &crate::validator_pipeline::PIPELINE_SEMAPHORE;
        let all = permits
            .acquire_many(permits.available_permits() as u32)
            .await?;
        let (_finalized, mut commands) = node.start_pipeline();
        node.add_pending("fixed").await;
        let started = |s: &NodeState| s.pending_pool.get(CANONICAL).unwrap().in_progress;
        while !started(&*node.state.read().await) {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        // The download does not match this hash, so it gets no vote either.
        node.state
            .write()
            .await
            .pending_pool
            .insert(PublishRequest {
                id: PackageId::new("npm", "fixed", "1.0.0"),
                content_hash: "other".into(),
                ipfs_cid: "bafyother".into(),
                submitted_at: chrono::Utc::now(),
                ..Default::default()
            });
        drop(all);
        tokio::time::timeout(std::time::Duration::from_secs(40), async {
            while node.state.read().await.pending_pool.contains(CANONICAL) {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("both contents are done");
        assert!(commands.try_recv().is_err(), "a vote on the old content");
        Ok(())
    }

    /// However the work on the old content ends.
    #[tokio::test]
    async fn the_end_of_the_old_content_leaves_the_corrected_one_pending() -> anyhow::Result<()> {
        const CANONICAL: &str = "npm:fixed@1.0.0";
        let mut node = LoneVoter::new().await?;
        node.add_pending("fixed").await;
        let request = |s: &NodeState| s.pending_pool.get(CANONICAL).unwrap().request.clone();
        let old = request(&*node.state.read().await);
        let new_hash = node.correct("fixed").await?;

        crate::validator_pipeline::cleanup(&node.state, &old).await;
        let new = request(&*node.state.read().await);
        assert_eq!(new.content_hash, new_hash);

        crate::validator_pipeline::cleanup(&node.state, &new).await;
        assert!(!node.state.read().await.pending_pool.contains(CANONICAL));
        Ok(())
    }

    /// There is room for more rounds than packages, and anyone's vote on any
    /// name opens one.
    #[tokio::test]
    async fn a_pending_package_keeps_its_votes_when_there_are_too_many_rounds() -> anyhow::Result<()>
    {
        const CANONICAL: &str = "npm:old@1.0.0";
        let node = LoneVoter::new().await?;
        node.add_pending("old").await;
        let vote = |signed_at| common::ValidatorSignature {
            signed_at,
            ..Default::default()
        };
        let now = chrono::Utc::now();
        let mut s = node.state.write().await;
        s.record_package_vote(CANONICAL, "", vote(now - chrono::Duration::minutes(30)));
        for i in 1..crate::state::MAX_PACKAGE_ROUNDS {
            let name = format!("npm:other{i}@1.0.0");
            let round = crate::state::PackageRound::from_vote(&name, "", vote(now));
            s.package_rounds.insert(name, round);
        }
        s.record_package_vote("npm:one-more@1.0.0", "", vote(now));

        assert_eq!(s.package_rounds.len(), crate::state::MAX_PACKAGE_ROUNDS);
        assert!(s.package_round("npm:one-more@1.0.0").is_some());
        assert!(s.package_round(CANONICAL).is_some(), "the oldest round");
        Ok(())
    }

    #[tokio::test]
    async fn pipeline_stops_waiting_for_votes_once_the_package_is_in_a_block() -> anyhow::Result<()>
    {
        const CANONICAL: &str = "npm:test@1.0.0";
        let node = LoneVoter::new().await?;
        let LoneVoter {
            state,
            keys,
            set,
            payload,
            ..
        } = &node;
        let request = signed_request(payload, common::sha256_hex(payload), "bafywaiting");
        admit_for_test(state, request.clone()).await?;

        let (tx_out, mut finalized) = tokio::sync::mpsc::channel(4);
        let (sender, _commands) = tokio::sync::mpsc::channel(64);
        let mut running = HashMap::new();
        let p2p = crate::p2p::P2PHandle { sender };
        crate::validator_pipeline::tick(state.clone(), &tx_out, p2p, None, &mut running).await?;
        // This validator has voted and now waits for the other three.
        node.voted_on(CANONICAL).await;
        commit_in_block(state, &request, keys, set).await?;
        assert!(
            state.read().await.package_round(CANONICAL).is_none(),
            "storing the block clears the votes"
        );

        let round = running.remove(CANONICAL).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), round)
            .await
            .expect("the validator must not wait for votes that no longer matter")?;
        assert!(finalized.try_recv().is_err(), "nothing left to publish");
        Ok(())
    }

    #[tokio::test]
    async fn votes_are_checked_again_only_when_something_changed() -> anyhow::Result<()> {
        use crate::validator_pipeline::has_news;
        const CANONICAL: &str = "npm:test@1.0.0";
        let (state, _tempdir) = make_test_state(1, "http://127.0.0.1:1".into()).await?;
        let (keys, set) = four_validators();
        use_validator_set(&state, &set).await;
        let vote = |id: &str| common::ValidatorSignature {
            validator_id: id.into(),
            validator_pubkey: id.into(),
            ..Default::default()
        };
        let mut checked = None;
        let mut news =
            |s: &NodeState| has_news(s, s.package_round(CANONICAL).unwrap(), &mut checked);

        {
            let mut s = state.write().await;
            s.record_package_vote(CANONICAL, "", vote("v0"));
            assert!(news(&s), "never checked");
            assert!(!news(&s));
            s.record_package_vote(CANONICAL, "", vote("v1"));
            assert!(news(&s), "a vote");
            s.record_package_vote(CANONICAL, "", vote("v1"));
            assert!(!news(&s), "the same vote again");
            let qc_signature = crate::committee_qc::QcVoteSignature {
                domain: common::QUARANTINE_QC_DOMAIN.into(),
                content_hash: String::new(),
                evidence_digest: String::new(),
                signature: common::QcSignatureV1 {
                    validator_id: "v0".into(),
                    voter_key_id: String::new(),
                    signature: String::new(),
                    pq_signature: None,
                },
            };
            s.record_package_qc_signature(CANONICAL, qc_signature.clone());
            assert!(news(&s), "a certificate signature");
            s.record_package_qc_signature(CANONICAL, qc_signature);
            assert!(!news(&s), "the same certificate signature again");
            s.clear_package_round(CANONICAL);
            s.record_package_vote(CANONICAL, "", vote("v0"));
            assert!(news(&s), "another round");
            s.set_validator_set(set.clone());
            assert!(news(&s), "a validator set");
            assert!(!news(&s));
        }
        let request = signed_request(b"other", common::sha256_hex(b"other"), "bafyother");
        commit_in_block(&state, &request, &keys, &set).await?;
        assert!(news(&*state.read().await), "a block");
        Ok(())
    }

    /// A quarantined package keeps its chain record when it is submitted
    /// again. Its new vote round must not end because of that record.
    #[tokio::test]
    async fn a_package_submitted_again_still_waits_for_votes() -> anyhow::Result<()> {
        use crate::validator_pipeline::retired_by_a_block;
        const CANONICAL: &str = "npm:test@1.0.0";
        let (state, _tempdir) = make_test_state(1, "http://127.0.0.1:1".into()).await?;
        let (keys, set) = four_validators();
        use_validator_set(&state, &set).await;
        let hash = common::sha256_hex(b"payload");
        let request = signed_request(b"payload", hash.clone(), "bafyagain");
        assert!(!retired_by_a_block(&*state.read().await, CANONICAL, &hash));

        commit_in_block(&state, &request, &keys, &set).await?;
        let mut s = state.write().await;
        assert!(retired_by_a_block(&s, CANONICAL, &hash));
        assert!(!retired_by_a_block(&s, CANONICAL, "other content"));
        s.pending_pool.insert_durable(request)?;
        assert!(!retired_by_a_block(&s, CANONICAL, &hash));
        Ok(())
    }

    #[tokio::test]
    async fn mandatory_certified_committee_mode_rejects_legacy_authority() -> anyhow::Result<()> {
        let _guard = env_lock().lock().await;
        let rules = tempfile::tempdir()?;
        write_rules(rules.path(), 5)?;
        let _rules = EnvRestore::set("CREG_YARA_RULES_DIR", rules.path().display().to_string());
        let _required = EnvRestore::set("CREG_REQUIRE_CERTIFIED_COMMITTEES", "true");
        let payload = make_tarball("index.js", "module.exports = () => 'safe';")?;
        let ipfs_url = spawn_mock_ipfs(payload.clone(), StatusCode::OK).await;
        let (state, _tempdir) = make_test_state(1, ipfs_url).await?;
        let request = signed_request(&payload, common::sha256_hex(&payload), "bafycertrequired");

        let error = admit_for_test(&state, request).await.unwrap_err();
        assert!(matches!(
            error,
            AdmissionError::CertifiedCommitteeRequired(_)
        ));
        assert!(!state.read().await.pending_pool.contains("npm:test@1.0.0"));
        Ok(())
    }

    #[test]
    fn committee_selection_uses_vrf_seed_when_provided() {
        let mut vs = common::ValidatorSet::default();
        vs.validators.push(common::Validator {
            id: "v1".into(),
            alias: "v1".into(),
            pubkey: "p1".into(),
            eth_address: "0x1".into(),
            stake: 100,
            reputation: 50,
            status: "active".into(),
            performance_score: 500,
            contribution_count: 0,
            pq_pubkey: None,
        });
        vs.validators.push(common::Validator {
            id: "v2".into(),
            alias: "v2".into(),
            pubkey: "p2".into(),
            eth_address: "0x2".into(),
            stake: 100,
            reputation: 50,
            status: "active".into(),
            performance_score: 500,
            contribution_count: 0,
            pq_pubkey: None,
        });
        let c1 = compute_analysis_committee_at_admission(&vs, "npm:t@1", "h1", "tip1".into(), None);
        let c2 = compute_analysis_committee_at_admission(
            &vs,
            "npm:t@1",
            "h1",
            "tip1".into(),
            Some("vrf123".into()),
        );
        assert_ne!(
            c1.seed, c2.seed,
            "VRF seed should change the selection seed"
        );
    }

    #[test]
    fn certified_committee_rejects_member_and_fork_anchor_tampering() {
        let keys: Vec<_> = (0..4).map(|_| SigningKey::generate(&mut OsRng)).collect();
        let previous = common::ValidatorSet::new(
            keys.iter()
                .enumerate()
                .map(|(index, key)| common::Validator {
                    id: format!("v{index}"),
                    alias: format!("v{index}"),
                    pubkey: hex::encode(key.verifying_key().as_bytes()),
                    eth_address: format!("0x{index:040x}"),
                    stake: 100,
                    reputation: 100,
                    status: "active".into(),
                    performance_score: 500,
                    contribution_count: 0,
                    pq_pubkey: None,
                })
                .collect(),
        );
        let mut snapshot = common::AuthenticatedValidatorSetSnapshot {
            schema_version: common::VALIDATOR_SNAPSHOT_SCHEMA_VERSION,
            effective_from_height: 9,
            previous_block_hash: "a".repeat(64),
            previous_validator_set_hash: common::canonical_validator_set_hash(&previous),
            validators: previous.clone(),
            validator_set_hash: common::canonical_validator_set_hash(&previous),
            transition_signatures: vec![],
        };
        let message = common::validator_set_transition_message(&snapshot);
        for (index, key) in keys.iter().take(3).enumerate() {
            snapshot
                .transition_signatures
                .push(common::ValidatorSetTransitionSignature {
                    validator_id: format!("v{index}"),
                    validator_pubkey: hex::encode(key.verifying_key().as_bytes()),
                    signature: hex::encode(key.sign(message.as_bytes()).to_bytes()),
                    pq_signature: None,
                });
        }
        snapshot
            .validate_against(&previous, None)
            .expect("prior quorum");
        let mut committee = compute_analysis_committee_for_authenticated_snapshot(
            &snapshot,
            "npm:certified@1.0.0",
            "content-hash",
            "vrf-output".into(),
        );
        assert!(verify_analysis_committee_assignment(
            &snapshot,
            "npm:certified@1.0.0",
            "content-hash",
            "vrf-output",
            &committee,
        )
        .is_ok());

        let mut alternate_witness = snapshot.clone();
        alternate_witness.transition_signatures.clear();
        for index in [1usize, 2, 3] {
            let key = &keys[index];
            alternate_witness
                .transition_signatures
                .push(common::ValidatorSetTransitionSignature {
                    validator_id: format!("v{index}"),
                    validator_pubkey: hex::encode(key.verifying_key().as_bytes()),
                    signature: hex::encode(key.sign(message.as_bytes()).to_bytes()),
                    pq_signature: None,
                });
        }
        alternate_witness
            .validate_against(&previous, None)
            .expect("alternate prior quorum");
        assert!(verify_analysis_committee_assignment(
            &alternate_witness,
            "npm:certified@1.0.0",
            "content-hash",
            "vrf-output",
            &committee,
        )
        .is_ok());

        let mut legacy_witness_bound = committee.clone();
        legacy_witness_bound.validator_snapshot_certificate_hash =
            common::validator_snapshot_witness_hash(&snapshot);
        legacy_witness_bound.assignment_proof = common::committee_assignment_proof(
            "npm:certified@1.0.0",
            "content-hash",
            &legacy_witness_bound,
        );
        assert!(verify_analysis_committee_assignment(
            &snapshot,
            "npm:certified@1.0.0",
            "content-hash",
            "vrf-output",
            &legacy_witness_bound,
        )
        .is_ok());

        committee.members.reverse();
        assert!(verify_analysis_committee_assignment(
            &snapshot,
            "npm:certified@1.0.0",
            "content-hash",
            "vrf-output",
            &committee,
        )
        .is_err());
        committee = compute_analysis_committee_for_authenticated_snapshot(
            &snapshot,
            "npm:certified@1.0.0",
            "content-hash",
            "vrf-output".into(),
        );
        committee.validator_snapshot_anchor_block_hash = "b".repeat(64);
        committee.assignment_proof =
            common::committee_assignment_proof("npm:certified@1.0.0", "content-hash", &committee);
        assert!(verify_analysis_committee_assignment(
            &snapshot,
            "npm:certified@1.0.0",
            "content-hash",
            "vrf-output",
            &committee,
        )
        .is_err());

        // Recomputing both the selected ordering and its self-consistent proof
        // cannot substitute attacker-chosen randomness for the anchor block's
        // authenticated VRF output.
        let attacker_committee = compute_analysis_committee_for_authenticated_snapshot(
            &snapshot,
            "npm:certified@1.0.0",
            "content-hash",
            "attacker-grinded-randomness".into(),
        );
        assert!(attacker_committee.assignment_proof_is_valid("npm:certified@1.0.0", "content-hash"));
        assert_ne!(attacker_committee.seed, committee.seed);
        assert_eq!(
            verify_analysis_committee_assignment(
                &snapshot,
                "npm:certified@1.0.0",
                "content-hash",
                "vrf-output",
                &attacker_committee,
            ),
            Err("committee selection randomness does not match its anchor block")
        );
    }

    #[test]
    fn committee_selection_has_reachable_primary_and_expansion_members_at_scale() {
        let validators = (0..10_000)
            .map(|index| common::Validator {
                id: format!("validator-{index}"),
                alias: format!("validator-{index}"),
                pubkey: format!("pubkey-{index}"),
                eth_address: format!("0x{:040x}", index + 1),
                stake: 100,
                reputation: 100,
                status: "active".into(),
                performance_score: 500,
                contribution_count: 0,
                pq_pubkey: None,
            })
            .collect();
        let validator_set = common::ValidatorSet::new(validators);
        let committee = compute_analysis_committee_at_admission(
            &validator_set,
            "npm:scale@1.0.0",
            "content-hash",
            "epoch-tip".into(),
            None,
        );
        assert_eq!(committee.size, 100);
        assert_eq!(committee.effective_size, 100);
        assert_eq!(committee.members.len(), 10_000);
        assert_eq!(
            committee.members[..100]
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            100
        );
    }

    #[test]
    fn committee_selection_vectors_are_deterministic_at_required_boundaries() {
        for validator_count in [1usize, 4, 7, 50, 51, 100, 1_000, 10_000] {
            let validators = (0..validator_count)
                .map(|index| common::Validator {
                    id: format!("validator-{index}"),
                    alias: format!("Validator {index}"),
                    pubkey: format!("pubkey-{index}"),
                    eth_address: format!("0x{:040x}", index + 1),
                    stake: 100,
                    reputation: 100,
                    status: "active".into(),
                    performance_score: 500,
                    contribution_count: 0,
                    pq_pubkey: None,
                })
                .collect();
            let validator_set = common::ValidatorSet::new(validators);

            let first = compute_analysis_committee_at_admission(
                &validator_set,
                "npm:selector-vector@1.0.0",
                "content-digest",
                "authenticated-snapshot-tip".into(),
                Some("randomness-epoch-7".into()),
            );
            let second = compute_analysis_committee_at_admission(
                &validator_set,
                "npm:selector-vector@1.0.0",
                "content-digest",
                "authenticated-snapshot-tip".into(),
                Some("randomness-epoch-7".into()),
            );

            assert_eq!(first.seed, second.seed, "vector {validator_count}");
            assert_eq!(first.members, second.members, "vector {validator_count}");
            assert_eq!(first.size, validator_count.min(100) as u32);
            assert_eq!(first.effective_size, first.size);
            assert_eq!(first.members.len(), validator_count);
            assert_eq!(
                first
                    .members
                    .iter()
                    .collect::<std::collections::HashSet<_>>()
                    .len(),
                validator_count,
                "vector {validator_count} must not duplicate members"
            );
        }
    }

    fn shielded_signed_request(
        plaintext: &[u8],
        wire: &[u8],
        bundle: &str,
        cid: &str,
    ) -> PublishRequest {
        let mut request = signed_request(plaintext, common::sha256_hex(plaintext), cid);
        request.shielded = true;
        request.key_bundle = Some(bundle.to_string());
        assert_ne!(wire, plaintext, "IPFS mock must serve encrypted wire bytes");
        request
    }

    #[tokio::test]
    async fn admission_accepts_shielded_when_enabled() -> anyhow::Result<()> {
        let _guard = env_lock().lock().await;
        let _enabled = EnvRestore::set("CREG_SHIELDED_PUBLISH_ENABLED", "true");
        let plaintext = make_tarball("index.js", "module.exports = () => 'shielded-safe';")?;
        let (wire, bundle) = common::encrypt_shielded_package(&plaintext, None)?;
        let ipfs_url = spawn_mock_ipfs(wire.clone(), StatusCode::OK).await;
        let (state, _tempdir) = make_test_state(1, ipfs_url).await?;
        let request = shielded_signed_request(&plaintext, &wire, &bundle, "bafyshieldedenabled");

        let receipt = admit_for_test(&state, request).await?;
        assert_eq!(receipt.canonical, "npm:test@1.0.0");
        assert_eq!(receipt.pending_count, 1);
        assert!(state.read().await.pending_pool.contains("npm:test@1.0.0"));
        Ok(())
    }

    #[tokio::test]
    async fn admission_rejects_shielded_when_disabled() -> anyhow::Result<()> {
        let _guard = env_lock().lock().await;
        let _enabled = EnvRestore::set("CREG_SHIELDED_PUBLISH_ENABLED", "false");
        let (state, _tempdir) = make_test_state(1, "http://127.0.0.1:65535".into()).await?;
        let mut request = signed_request(b"payload", common::sha256_hex(b"payload"), "bafyshield");
        request.shielded = true;

        let error = admit_publish_request(
            &state,
            request,
            AdmissionOptions {
                surface: AdmissionSurface::Rest,
                verify_publisher_auth: false,
            },
        )
        .await
        .unwrap_err();

        assert!(matches!(error, AdmissionError::ShieldedPublishDisabled(_)));
        assert!(!state.read().await.pending_pool.contains("npm:test@1.0.0"));
        Ok(())
    }

    #[tokio::test]
    async fn admission_rejects_shielded_when_threshold_flag_on_without_shares() -> anyhow::Result<()>
    {
        let _guard = env_lock().lock().await;
        let _enabled = EnvRestore::set("CREG_SHIELDED_PUBLISH_ENABLED", "true");
        let plaintext = make_tarball("index.js", "module.exports = () => 'threshold-flag';")?;
        let (wire, bundle) = common::encrypt_shielded_package(&plaintext, None)?;
        let (state, _tempdir) = make_test_state(1, "http://127.0.0.1:65535".into()).await?;
        state.write().await.config.threshold_encryption = true;
        let request = shielded_signed_request(&plaintext, &wire, &bundle, "bafythresholdflag");

        let error = admit_publish_request(
            &state,
            request,
            AdmissionOptions {
                surface: AdmissionSurface::Rest,
                verify_publisher_auth: false,
            },
        )
        .await
        .unwrap_err();

        assert!(matches!(error, AdmissionError::ShieldedPublishDisabled(_)));
        assert!(error.to_string().contains("threshold_encryption"));
        assert!(!state.read().await.pending_pool.contains("npm:test@1.0.0"));
        Ok(())
    }

    #[tokio::test]
    async fn publisher_stake_cache_hits_and_eviction() -> anyhow::Result<()> {
        let (state, _tempdir) = make_test_state(100, "http://127.0.0.1:65535".into()).await?;
        let test_addr = "0x2222222222222222222222222222222222222222";
        let parsed_addr: Address = test_addr.parse().unwrap();

        // 1. Initial call populates the cache from the mock RPC
        ensure_publisher_staked(&state, test_addr).await.unwrap();
        {
            let s = state.read().await;
            let cached = s.get_cached_publisher_stake(&parsed_addr);
            assert_eq!(cached, Some(alloy::primitives::U256::from(100)));
        }

        // 2. Break the RPC configuration in state to prove subsequent call is served entirely from cache
        {
            let mut s = state.write().await;
            s.config.eth_rpc_url = String::new(); // would fail if RPC called
        }
        ensure_publisher_staked(&state, test_addr).await.unwrap();

        // 3. Invalidate cache: now the broken RPC config must trigger Unavailable error
        {
            let mut s = state.write().await;
            s.invalidate_publisher_stake(&parsed_addr);
        }
        let err = ensure_publisher_staked(&state, test_addr)
            .await
            .unwrap_err();
        assert!(matches!(err, PublisherAdmissionError::Unavailable(_)));

        // 4. Manually cache zero balance: must return Unstaked error without RPC call
        {
            let mut s = state.write().await;
            s.set_cached_publisher_stake(parsed_addr, alloy::primitives::U256::ZERO);
        }
        let err = ensure_publisher_staked(&state, test_addr)
            .await
            .unwrap_err();
        assert!(matches!(err, PublisherAdmissionError::Unstaked(_)));

        Ok(())
    }

    #[tokio::test]
    async fn p2p_precheck_rejects_unauthenticated_cid_injected_and_shieldless_submissions(
    ) -> anyhow::Result<()> {
        let _guard = env_lock().lock().await;
        let _legacy = EnvRestore::set("CREG_ALLOW_LEGACY_PUBLISHER_PROOF", "true");
        let _shielded = EnvRestore::set("CREG_SHIELDED_PUBLISH_ENABLED", "true");
        let (state, _tempdir) = make_test_state(10, "http://127.0.0.1:65535".into()).await?;

        let valid = signed_request(
            b"valid-payload",
            common::sha256_hex(b"valid-payload"),
            "bafyp2pvalid",
        );
        assert_eq!(
            precheck_p2p_submission(&state, &valid).await,
            P2pSubmissionPrecheck::Valid
        );

        let mut injected_cid = valid.clone();
        injected_cid.ipfs_cid = "bafyevil&offline=true".into();
        assert!(matches!(
            precheck_p2p_submission(&state, &injected_cid).await,
            P2pSubmissionPrecheck::Reject(_)
        ));

        let mut forged_sig = valid.clone();
        forged_sig.signature = "00".repeat(64);
        assert!(matches!(
            precheck_p2p_submission(&state, &forged_sig).await,
            P2pSubmissionPrecheck::Reject(_)
        ));

        let mut shielded_missing_bundle = signed_request(
            b"shield-payload",
            common::sha256_hex(b"shield-payload"),
            "bafyshieldnobundle",
        );
        shielded_missing_bundle.shielded = true;
        shielded_missing_bundle.key_bundle = None;
        assert!(matches!(
            precheck_p2p_submission(&state, &shielded_missing_bundle).await,
            P2pSubmissionPrecheck::Reject(_)
        ));

        Ok(())
    }

    // The struct field name is set here; the helper keeps the tests readable.
    fn allowlist_options(surface: AdmissionSurface) -> AdmissionOptions {
        AdmissionOptions {
            surface,
            verify_publisher_auth: false,
        }
    }

    #[tokio::test]
    async fn publisher_allowlist_rejects_unlisted_key_on_every_surface() -> anyhow::Result<()> {
        let (state, _tempdir) = make_test_state(1, "http://127.0.0.1:1".into()).await?;
        let request = signed_request(b"payload", common::sha256_hex(b"payload"), "bafytestdeny");
        {
            let mut s = state.write().await;
            s.config.publisher_allowlist = Some(vec!["ab".repeat(32)]);
        }
        for surface in [
            AdmissionSurface::Rest,
            AdmissionSurface::Grpc,
            AdmissionSurface::P2p,
        ] {
            let error = admit_publish_request(&state, request.clone(), allowlist_options(surface))
                .await
                .expect_err("must reject");
            assert!(
                matches!(error, AdmissionError::PublisherNotAllowlisted(_)),
                "{surface:?} got {error}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn publisher_allowlist_admits_listed_key_on_every_surface() -> anyhow::Result<()> {
        let (state, _tempdir) = make_test_state(1, "http://127.0.0.1:1".into()).await?;
        let request = signed_request(b"payload", common::sha256_hex(b"payload"), "bafytestpass");
        let listed = request.publisher_pubkey.clone();
        {
            let mut s = state.write().await;
            s.config.publisher_allowlist = Some(vec![listed]);
        }
        for surface in [
            AdmissionSurface::Rest,
            AdmissionSurface::Grpc,
            AdmissionSurface::P2p,
        ] {
            let outcome =
                admit_publish_request(&state, request.clone(), allowlist_options(surface)).await;
            if let Err(error) = outcome {
                assert!(
                    !matches!(error, AdmissionError::PublisherNotAllowlisted(_)),
                    "{surface:?} rejected a listed publisher: {error}"
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn publisher_allowlist_unset_keeps_publishing_open() -> anyhow::Result<()> {
        let (state, _tempdir) = make_test_state(1, "http://127.0.0.1:1".into()).await?;
        let request = signed_request(b"payload", common::sha256_hex(b"payload"), "bafytestopen");
        {
            let s = state.read().await;
            assert!(s.config.publisher_allowlist.is_none());
        }
        for surface in [
            AdmissionSurface::Rest,
            AdmissionSurface::Grpc,
            AdmissionSurface::P2p,
        ] {
            let outcome =
                admit_publish_request(&state, request.clone(), allowlist_options(surface)).await;
            if let Err(error) = outcome {
                assert!(
                    !matches!(error, AdmissionError::PublisherNotAllowlisted(_)),
                    "{surface:?} applied an unconfigured allowlist: {error}"
                );
            }
        }
        Ok(())
    }
}
