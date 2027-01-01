// publisher handlers, moved verbatim from api.rs (WP-5.1).

use super::*;

pub(crate) async fn submit_package(
    State(state): State<SharedState>,
    Extension(p2p_handle): Extension<crate::p2p::P2PHandle>,
    Extension(_event_bus): Extension<events::EventBus>,
    Json(request): Json<PublishRequest>,
) -> Response {
    let canonical = request.id.canonical();
    tracing::info!("Publish request: {}", canonical);

    let gossip_req = common::GossipMessage::PublishRequest(request.clone());
    let receipt = match crate::package_admission::admit_publish_request(
        &state,
        request.clone(),
        crate::package_admission::AdmissionOptions {
            surface: crate::package_admission::AdmissionSurface::Rest,
            verify_publisher_auth: true,
        },
    )
    .await
    {
        Ok(receipt) => receipt,
        Err(error) => return rest_admission_error(error),
    };

    // ── 3. Broadcast to P2P network ───────────────────────────────────────────
    let _ = p2p_handle
        .sender
        .send(crate::p2p::P2PCommand::Broadcast {
            topic: "creg/v1/submissions".into(),
            data: serde_json::to_vec(&gossip_req).unwrap_or_default(),
        })
        .await;
    tracing::info!(
        "{} added to pending pool ({} pending)",
        receipt.canonical,
        receipt.pending_count
    );

    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "status":    "accepted",
            "canonical": receipt.canonical,
            "message":   "Package submitted. Validator pipeline will pick it up shortly."
        })),
    )
        .into_response()
}

pub(crate) fn rest_admission_error(error: crate::package_admission::AdmissionError) -> Response {
    use crate::package_admission::{AdmissionError, PublisherAdmissionError};
    tracing::error!("E2E DEBUG: Admission rejected: {:?}", error);

    let status = match &error {
        AdmissionError::InvalidPackageId(_)
        | AdmissionError::InvalidPublisherSignature(_)
        | AdmissionError::ShieldedPublishDisabled(_)
        | AdmissionError::Scanner(
            crate::admission_scan::AdmissionScanError::Rejected { .. }
            | crate::admission_scan::AdmissionScanError::ContentHashMismatch { .. },
        )
        | AdmissionError::Publisher(PublisherAdmissionError::InvalidAddress(_)) => {
            StatusCode::BAD_REQUEST
        }
        AdmissionError::Publisher(PublisherAdmissionError::Unstaked(_))
        | AdmissionError::PublisherNotAllowlisted(_)
        | AdmissionError::Revoked(_) => StatusCode::FORBIDDEN,
        AdmissionError::Publisher(PublisherAdmissionError::Unavailable(_))
        | AdmissionError::CertifiedCommitteeRequired(_)
        | AdmissionError::Scanner(
            crate::admission_scan::AdmissionScanError::RulesUnavailable
            | crate::admission_scan::AdmissionScanError::IpfsFetch { .. }
            | crate::admission_scan::AdmissionScanError::ExtractionFailed { .. },
        ) => StatusCode::SERVICE_UNAVAILABLE,
        AdmissionError::Scanner(crate::admission_scan::AdmissionScanError::PayloadTooLarge {
            ..
        })
        | AdmissionError::RequestTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
        AdmissionError::AlreadyVerified(_)
        | AdmissionError::AlreadyPending(_)
        | AdmissionError::NamespaceOwned(_) => StatusCode::CONFLICT,
        AdmissionError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };

    (
        status,
        Json(ErrorResponse {
            error: error.to_string(),
        }),
    )
        .into_response()
}

#[derive(Deserialize)]
pub(crate) struct RevokeReq {
    reason: String,
    /// Hex-encoded Ed25519 public key of the revoker.
    revoker_pubkey: String,
    /// Hex-encoded Ed25519 signature of `"{canonical}:revoke:{reason}"`.
    signature: String,
    #[serde(default)]
    signature_version: u8,
    #[serde(default)]
    chain_id: Option<String>,
    #[serde(default)]
    genesis_hash: Option<String>,
    /// ADR-017 §10.11: the revoker's ML-DSA-44 key and signature half, for
    /// a hybrid revocation (signature version 1).
    #[serde(default)]
    revoker_pq_pubkey: Option<String>,
    #[serde(default)]
    pq_signature: Option<String>,
}

pub(crate) async fn revoke_package(
    State(state): State<SharedState>,
    Extension(_event_bus): Extension<EventBus>,
    Extension(tx_sender): Extension<FinalizedTxSender>,
    Extension(p2p_handle): Extension<crate::p2p::P2PHandle>,
    Path(canonical): Path<String>,
    Json(req): Json<RevokeReq>,
) -> Response {
    let canonical = urlencoding::decode(&canonical)
        .unwrap_or_default()
        .to_string();

    // ── 1. Verify the Ed25519 or hybrid signature ─────────────────────────────
    if req.signature_version > 1
        || (req.signature_version == 1 && (req.chain_id.is_none() || req.genesis_hash.is_none()))
    {
        return bad_request("Chain-bound revocation requires its chain ID and genesis hash");
    }
    let (chain_id, genesis_hash, is_validator_node, policy) = {
        let s = state.read().await;
        let genesis = match s.chain.get_block_by_height(0) {
            Ok(Some(block)) => block.hash(),
            _ => return server_err("Canonical genesis is unavailable".to_owned()),
        };
        let next_height = s.chain.tip_height().unwrap_or(0).saturating_add(1);
        (
            s.config.chain_id.clone(),
            genesis,
            s.config.is_validator,
            s.config.publisher_signature_policy_at(next_height),
        )
    };
    let proof = common::SignedRevocationRequest {
        chain_id: req.chain_id.clone().unwrap_or(chain_id),
        genesis_hash: req.genesis_hash.clone().unwrap_or(genesis_hash),
        package_canonical: canonical.clone(),
        reason: req.reason.clone(),
        revoker_pubkey: req.revoker_pubkey.clone(),
        signature: req.signature.clone(),
        signature_version: req.signature_version,
        revoker_pq_pubkey: req.revoker_pq_pubkey.clone(),
        pq_signature: req.pq_signature.clone(),
    };
    // Chain state may also bind the revoker to an ML-DSA-44 key; block
    // validation checks that binding.
    let sig_valid = proof.verify_signature_with_policy(policy, None);

    if let Err(e) = sig_valid {
        return (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: format!("Invalid revocation signature: {}", e),
            }),
        )
            .into_response();
    }

    let (is_authorised, package_record) = {
        let s = state.read().await;

        let is_validator = s.validator_set.validators.iter().any(|v| {
            v.pubkey == req.revoker_pubkey && common::validator_status_is_active(&v.status)
        });
        let package_record = match s.chain.get_package(&canonical) {
            Ok(record) => record,
            Err(e) => return server_err(e.to_string()),
        };
        let is_publisher = package_record
            .as_ref()
            .map(|r| r.publisher_pubkey == req.revoker_pubkey)
            .unwrap_or(false);

        (is_validator || is_publisher, package_record)
    };

    if !is_authorised {
        return (
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: format!(
                    "Revoker pubkey {} is not a registered validator or the original publisher of {}",
                    &req.revoker_pubkey[..req.revoker_pubkey.len().min(16)],
                    canonical
                ),
            }),
        )
            .into_response();
    }

    // ── 3. Queue the revocation transaction ───────────────────────────────────
    match package_record {
        Some(record) => {
            let tx = crate::revocation_gossip::transaction(&proof, &record.content_hash);
            match crate::revocation_gossip::admit(&state, &proof).await {
                Ok(false) => {
                    return Json(serde_json::json!({ "status": "already_committed",
                    "message": "Package is already revoked on the canonical chain" }))
                    .into_response()
                }
                Ok(true) => {}
                Err(error) => return bad_request(format!("Revocation was not admitted: {error}")),
            }
            if is_validator_node && tx_sender.send(tx).await.is_err() {
                tracing::warn!(
                    "Revocation notification unavailable; durable producer queue retained"
                );
            }
            if let Err(error) = crate::revocation_gossip::broadcast(&p2p_handle, proof).await {
                tracing::warn!(%error, "Revocation delivery deferred; durable signed proof retained");
            }
            tracing::info!(
                canonical = %canonical,
                revoker = %&req.revoker_pubkey[..req.revoker_pubkey.len().min(16)],
                reason = %req.reason,
                "Package revocation queued"
            );
            Json(serde_json::json!({
                "status": "queued",
                "message": "Revocation will be included in the next block",
                "revoked_by": req.revoker_pubkey,
            }))
            .into_response()
        }
        None => not_found(format!("Package not found: {}", canonical)),
    }
}

#[derive(Deserialize)]
pub struct RotateKeyRequest {
    pub canonical_prefix: String,
    pub old_pubkey: String,
    pub new_pubkey: String,
    pub sig_from_old: String,
    pub sig_from_new: String,
    /// Monotonic nonce — must be strictly greater than the publisher's last
    /// rotation nonce.  Prevents replay of old rotation requests.
    #[serde(default)]
    pub nonce: u64,
}

pub(crate) async fn rotate_publisher_key(
    State(state): State<SharedState>,
    Extension(tx_sender): Extension<FinalizedTxSender>,
    Json(req): Json<RotateKeyRequest>,
) -> Response {
    use common::crypto::{PublicKey, Signature, SignatureScheme, VerifyMode};

    if let Err(error) = common::validate_namespace_prefix(&req.canonical_prefix) {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!("Invalid canonical namespace prefix: {}", error),
            }),
        )
            .into_response();
    }

    // 1. Both keys authorize this exact namespace, successor key, and nonce.
    // Signing only the other key would permit replaying a legitimate rotation
    // across every namespace owned by the same publisher.
    let verify_sig = |pubkey_hex: &str, msg: &str, sig_hex: &str| -> anyhow::Result<()> {
        let pk_bytes = hex::decode(pubkey_hex)?;
        let sig_bytes = hex::decode(sig_hex)?;
        let vk = PublicKey::from_bytes(SignatureScheme::Ed25519, &pk_bytes)
            .map_err(|_| anyhow::anyhow!("bad pubkey"))?;
        let sig = Signature::from_bytes(SignatureScheme::Ed25519, &sig_bytes)
            .map_err(|_| anyhow::anyhow!("bad signature"))?;
        vk.verify(msg.as_bytes(), &sig, VerifyMode::Strict)
            .map_err(|_| anyhow::anyhow!("signature verification failed"))
    };

    let rotation_message = common::publisher_rotation_message(
        &req.canonical_prefix,
        &req.old_pubkey,
        &req.new_pubkey,
        req.nonce,
    );
    if let Err(e) = verify_sig(&req.old_pubkey, &rotation_message, &req.sig_from_old) {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!("Invalid sig_from_old: {}", e),
            }),
        )
            .into_response();
    }
    if let Err(e) = verify_sig(&req.new_pubkey, &rotation_message, &req.sig_from_new) {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!("Invalid sig_from_new: {}", e),
            }),
        )
            .into_response();
    }

    // 2. Replay protection: nonce must be strictly greater than the
    //    publisher's last rotation nonce, and timestamp must be recent.
    let now = chrono::Utc::now();
    {
        let s = state.read().await;
        let last_nonce = s
            .chain
            .publisher_rotation_nonce(&req.old_pubkey)
            .unwrap_or(0);
        if req.nonce <= last_nonce {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: format!(
                        "Rotation nonce {} must be > last nonce {}. Replay rejected.",
                        req.nonce, last_nonce
                    ),
                }),
            )
                .into_response();
        }

        // 2b. Time-lock: enforce a minimum cooldown between rotations to
        //     prevent rapid unauthorized rotation attacks.
        const ROTATION_COOLDOWN_SECS: i64 = 3600; // 1 hour
        if let Some(last_time) = s.chain.publisher_last_rotation_time(&req.old_pubkey) {
            let elapsed = now.signed_duration_since(last_time).num_seconds();
            if elapsed < ROTATION_COOLDOWN_SECS {
                let remaining = ROTATION_COOLDOWN_SECS - elapsed;
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(ErrorResponse {
                        error: format!(
                            "Key rotation cooldown: {} seconds remaining. Last rotation was {}s ago (minimum {}s).",
                            remaining, elapsed, ROTATION_COOLDOWN_SECS
                        ),
                    }),
                )
                    .into_response();
            }
        }
    }

    // 3. Verify old_pubkey owns at least one package matching the prefix.
    let has_match = state
        .read()
        .await
        .chain
        .has_publisher_for_prefix(&req.canonical_prefix, &req.old_pubkey);
    if !has_match {
        return (
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: format!(
                    "old_pubkey does not own any package matching {}",
                    req.canonical_prefix
                ),
            }),
        )
            .into_response();
    }

    // 4. Queue the rotation transaction.
    let tx = common::Transaction::RotatePublisherKey {
        canonical_prefix: req.canonical_prefix.clone(),
        old_pubkey: req.old_pubkey.clone(),
        new_pubkey: req.new_pubkey.clone(),
        sig_from_old: req.sig_from_old.clone(),
        sig_from_new: req.sig_from_new.clone(),
        timestamp: now,
        nonce: req.nonce,
    };

    if let Err(error) = crate::finalized_tx::persist_and_notify(&state, &tx_sender, tx).await {
        return server_err(format!("Failed to persist key-rotation work: {}", error));
    }

    Json(serde_json::json!({
        "status": "queued",
        "message": "Key rotation will be included in the next block"
    }))
    .into_response()
}

#[allow(clippy::large_enum_variant)]
#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum NamespaceLifecycleSubmission {
    V2(common::NamespaceLifecycleEventV2),
    V1(common::NamespaceLifecycleEvent),
}

impl NamespaceLifecycleSubmission {
    fn action(&self) -> common::NamespaceLifecycleAction {
        match self {
            Self::V2(event) => event.action,
            Self::V1(event) => event.action,
        }
    }
}

pub(crate) async fn submit_namespace_lifecycle(
    State(state): State<SharedState>,
    Extension(tx_sender): Extension<FinalizedTxSender>,
    Json(submission): Json<NamespaceLifecycleSubmission>,
) -> Response {
    submit_namespace_lifecycle_inner(state, tx_sender, submission, None).await
}

pub(crate) async fn submit_namespace_delegate(
    State(state): State<SharedState>,
    Extension(tx_sender): Extension<FinalizedTxSender>,
    Json(submission): Json<NamespaceLifecycleSubmission>,
) -> Response {
    submit_namespace_lifecycle_inner(
        state,
        tx_sender,
        submission,
        Some(common::NamespaceLifecycleAction::Delegate),
    )
    .await
}

pub(crate) async fn submit_namespace_transfer(
    State(state): State<SharedState>,
    Extension(tx_sender): Extension<FinalizedTxSender>,
    Json(submission): Json<NamespaceLifecycleSubmission>,
) -> Response {
    submit_namespace_lifecycle_inner(
        state,
        tx_sender,
        submission,
        Some(common::NamespaceLifecycleAction::Transfer),
    )
    .await
}

pub(crate) async fn submit_namespace_recovery(
    State(state): State<SharedState>,
    Extension(tx_sender): Extension<FinalizedTxSender>,
    Json(submission): Json<NamespaceLifecycleSubmission>,
) -> Response {
    submit_namespace_lifecycle_inner(
        state,
        tx_sender,
        submission,
        Some(common::NamespaceLifecycleAction::Recover),
    )
    .await
}

pub(crate) async fn submit_namespace_lifecycle_inner(
    state: SharedState,
    tx_sender: FinalizedTxSender,
    submission: NamespaceLifecycleSubmission,
    required_action: Option<common::NamespaceLifecycleAction>,
) -> Response {
    if required_action.is_some_and(|required| submission.action() != required) {
        return bad_request("Namespace lifecycle action does not match the requested endpoint");
    }
    let now = chrono::Utc::now();
    let (tx, namespace, current_controller, nonce) = match submission {
        NamespaceLifecycleSubmission::V1(event) => {
            if let Err(error) = event.verify_controller_signatures() {
                return bad_request(format!("Invalid namespace lifecycle signatures: {error}"));
            }
            if event.issued_at > now + chrono::Duration::minutes(5)
                || event.expires_at <= now
                || event.expires_at > now + chrono::Duration::hours(24)
            {
                return bad_request(
                    "Namespace lifecycle event is outside the permitted validity window",
                );
            }
            if matches!(event.action, common::NamespaceLifecycleAction::Recover) {
                return (
                    StatusCode::CONFLICT,
                    Json(ErrorResponse {
                        error: "Legacy recovery has no replay-verifiable certificate and remains disabled".into(),
                    }),
                )
                    .into_response();
            }
            (
                common::Transaction::NamespaceLifecycle(event.clone()),
                event.namespace,
                event.current_controller_ed25519_pubkey,
                event.nonce,
            )
        }
        NamespaceLifecycleSubmission::V2(event) => {
            if let Err(error) = event.verify_controller_signatures() {
                return bad_request(format!(
                    "Invalid namespace lifecycle v2 signatures: {error}"
                ));
            }
            let now_seconds = now.timestamp();
            if event.issued_at > now_seconds.saturating_add(300)
                || event.expires_at <= now_seconds
                || event.expires_at > now_seconds.saturating_add(86_400)
            {
                return bad_request(
                    "Namespace lifecycle v2 event is outside the permitted validity window",
                );
            }
            let tx = common::Transaction::NamespaceLifecycleV2(event.clone());
            (
                tx,
                event.namespace,
                event.current_controller_ed25519_pubkey,
                event.nonce,
            )
        }
    };

    let queued = {
        let state = state.read().await;
        let tip_height = match state.chain.tip_height() {
            Ok(height) => height,
            Err(error) => {
                return server_err(format!(
                    "Canonical chain height unavailable for namespace lifecycle admission: {error}"
                ))
            }
        };
        let tip_hash = match state.chain.tip_hash() {
            Ok(hash) => hash,
            Err(error) => {
                return server_err(format!(
                    "Canonical chain tip unavailable for namespace lifecycle admission: {error}"
                ))
            }
        };
        let next_height = tip_height.saturating_add(1);

        match &tx {
            common::Transaction::NamespaceLifecycle(_) => {
                if state
                    .config
                    .namespace_authority_activation_height
                    .is_some_and(|height| next_height >= height)
                {
                    return (
                        StatusCode::CONFLICT,
                        Json(ErrorResponse {
                            error: "Legacy lifecycle v1 is retired after namespace-authority activation; submit the chain-bound v2 event".into(),
                        }),
                    )
                        .into_response();
                }
            }
            common::Transaction::NamespaceLifecycleV2(_) => {
                let parent = match state.chain.get_block_by_height(tip_height) {
                    Ok(Some(parent)) => parent,
                    Ok(None) => {
                        return server_err(format!(
                            "Canonical parent block {tip_height} is unavailable for namespace lifecycle admission"
                        ))
                    }
                    Err(error) => {
                        return server_err(format!(
                            "Canonical parent block {tip_height} is unavailable for namespace lifecycle admission: {error}"
                        ))
                    }
                };
                if parent.hash() != tip_hash {
                    return server_err(
                        "Canonical chain tip changed while preparing namespace lifecycle admission",
                    );
                }
                let timestamp =
                    match crate::block_time::next_live_timestamp(parent.header.timestamp, now) {
                        Ok(timestamp) => timestamp,
                        Err(error) => {
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(ErrorResponse {
                                    error: format!(
                                        "Namespace lifecycle admission cannot derive a live block timestamp: {error}"
                                    ),
                                }),
                            )
                                .into_response()
                        }
                    };
                let block = common::Block {
                    header: common::BlockHeader {
                        height: next_height,
                        prev_hash: tip_hash,
                        merkle_root: common::merkle_root(std::slice::from_ref(&tx)),
                        proposer_id: "namespace-lifecycle-api-preflight".into(),
                        timestamp,
                        validator_set_hash: common::canonical_validator_set_hash(
                            &state.validator_set,
                        ),
                        vrf_output: None,
                        vrf_proof: None,
                        view_number: 0,
                        view_change_certificate: vec![],
                        status_root: None,
                    },
                    transactions: vec![tx.clone()],
                    pbft_signatures: vec![],
                };
                let config = crate::namespace_consensus::NamespaceConsensusConfig::from_node_config(
                    &state.config,
                );
                if let Err(error) = crate::namespace_consensus::validate_block_transitions(
                    &state.chain,
                    &block,
                    &config,
                ) {
                    return (
                        StatusCode::CONFLICT,
                        Json(ErrorResponse {
                            error: format!("Namespace lifecycle v2 rejected: {error}"),
                        }),
                    )
                        .into_response();
                }
            }
            _ => unreachable!("lifecycle submission always creates a lifecycle transaction"),
        }

        #[cfg(test)]
        pause_namespace_lifecycle_after_preflight(&namespace);

        let Some(controller) = state.chain.publisher_for_prefix(&namespace) else {
            return not_found(format!(
                "Namespace {namespace} has no established controller"
            ));
        };
        if !controller.eq_ignore_ascii_case(&current_controller) {
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Namespace lifecycle current controller does not own this namespace"
                        .into(),
                }),
            )
                .into_response();
        }
        state
            .chain
            .enqueue_namespace_lifecycle_work(&tx, &namespace, &current_controller, nonce)
    };
    match queued {
        Ok(true) => {}
        Ok(false) => {
            return (
                StatusCode::CONFLICT,
                Json(ErrorResponse {
                    error: "Namespace lifecycle nonce has already been used".into(),
                }),
            )
                .into_response()
        }
        Err(error) => {
            return server_err(format!(
                "Failed to persist namespace lifecycle event: {error}"
            ))
        }
    }
    if tx_sender.send(tx).await.is_err() {
        tracing::warn!(
            namespace = %namespace,
            nonce,
            "Namespace lifecycle event is durable but its in-memory notification was deferred"
        );
    }

    Json(serde_json::json!({
        "status": "queued",
        "message": "Namespace lifecycle event will be included in the next block"
    }))
    .into_response()
}

pub(crate) static AUTHORITY_VERIFIER_SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();

#[derive(Debug, Deserialize)]
pub struct NamespaceAuthorityAttestationRequest {
    pub adapter_id: String,
    pub adapter_version: String,
    pub authority: common::OwnershipAuthority,
    pub evidence_url: String,
    pub artifact_url: String,
    pub expected_issuer: String,
    pub expected_subject: String,
    pub challenge: AuthorityChallengeV1,
    pub anchor_height: u64,
    pub anchor_block_hash: String,
    pub validator_set_hash: String,
}

#[derive(Debug, Serialize)]
pub struct NamespaceAuthorityAttestationResponse {
    pub statement: common::NamespaceAuthorityStatement,
    pub validators: common::ValidatorSet,
    pub signature: common::NamespaceAuthoritySignature,
}

pub(crate) fn authority_env_usize(
    name: &str,
    default: usize,
    maximum: usize,
) -> Result<usize, String> {
    let value = match std::env::var(name) {
        Ok(value) => value
            .parse::<usize>()
            .map_err(|_| format!("{name} must be an unsigned integer"))?,
        Err(std::env::VarError::NotPresent) => default,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(format!("{name} is not valid Unicode"))
        }
    };
    if value == 0 || value > maximum {
        return Err(format!("{name} must be between 1 and {maximum}"));
    }
    Ok(value)
}

pub(crate) fn authority_env_u64(name: &str, default: u64, maximum: u64) -> Result<u64, String> {
    let value = match std::env::var(name) {
        Ok(value) => value
            .parse::<u64>()
            .map_err(|_| format!("{name} must be an unsigned integer"))?,
        Err(std::env::VarError::NotPresent) => default,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(format!("{name} is not valid Unicode"))
        }
    };
    if value == 0 || value > maximum {
        return Err(format!("{name} must be between 1 and {maximum}"));
    }
    Ok(value)
}

pub(crate) fn authority_adapter_config(
    policy: &common::NamespaceAuthorityPolicySpec,
    data_dir: &std::path::Path,
) -> Result<AuthorityAdapterConfig, String> {
    let path_env = match policy.authority {
        common::OwnershipAuthority::NpmTrustedPublisher => {
            "CREG_NAMESPACE_AUTHORITY_NPM_VERIFIER_PATH"
        }
        common::OwnershipAuthority::PypiTrustedPublisher => {
            "CREG_NAMESPACE_AUTHORITY_PYPI_VERIFIER_PATH"
        }
    };
    let verifier_path = std::env::var(path_env)
        .map(PathBuf::from)
        .map_err(|_| format!("{path_env} is required on authority-attesting validators"))?;
    let timeout_seconds =
        authority_env_usize("CREG_NAMESPACE_AUTHORITY_VERIFIER_TIMEOUT_SECS", 30, 120)?;
    let max_evidence_bytes = authority_env_usize(
        "CREG_NAMESPACE_AUTHORITY_MAX_EVIDENCE_BYTES",
        DEFAULT_MAX_EVIDENCE_BYTES,
        HARD_MAX_EVIDENCE_BYTES,
    )?;
    let max_artifact_bytes = authority_env_usize(
        "CREG_NAMESPACE_AUTHORITY_MAX_ARTIFACT_BYTES",
        DEFAULT_MAX_ARTIFACT_BYTES,
        HARD_MAX_ARTIFACT_BYTES,
    )?;
    let max_result_bytes = authority_env_usize(
        "CREG_NAMESPACE_AUTHORITY_MAX_RESULT_BYTES",
        DEFAULT_MAX_RESULT_BYTES,
        HARD_MAX_RESULT_BYTES,
    )?;
    let canonical_data_dir = std::fs::canonicalize(data_dir).map_err(|error| {
        format!("cannot resolve node data directory for verifier scratch: {error}")
    })?;
    Ok(AuthorityAdapterConfig {
        verifier_path,
        scratch_root: canonical_data_dir.join("authority-verifier-scratch"),
        verifier_sha256: policy.verifier_sha256.clone(),
        adapter_id: policy.adapter_id.clone(),
        adapter_version: policy.adapter_version.clone(),
        policy_sha256: policy.policy_sha256.clone(),
        trust_root_sha256: policy.trust_root_sha256.clone(),
        timeout: StdDuration::from_secs(timeout_seconds as u64),
        max_evidence_bytes,
        max_artifact_bytes,
        max_result_bytes,
    })
}

pub(crate) fn authority_archive_policy(
    adapter: &AuthorityAdapterConfig,
) -> Result<AuthorityArchivePolicy, String> {
    let policy = AuthorityArchivePolicy {
        max_bytes: authority_env_u64(
            "CREG_NAMESPACE_AUTHORITY_ARCHIVE_MAX_BYTES",
            DEFAULT_ARCHIVE_MAX_BYTES,
            HARD_MAX_ARCHIVE_BYTES,
        )?,
        max_entries: authority_env_usize(
            "CREG_NAMESPACE_AUTHORITY_ARCHIVE_MAX_ENTRIES",
            DEFAULT_ARCHIVE_MAX_ENTRIES,
            HARD_MAX_ARCHIVE_ENTRIES,
        )?,
        minimum_retention: StdDuration::from_secs(authority_env_u64(
            "CREG_NAMESPACE_AUTHORITY_ARCHIVE_MIN_RETENTION_SECS",
            DEFAULT_ARCHIVE_MIN_RETENTION_SECS,
            HARD_MAX_ARCHIVE_MIN_RETENTION_SECS,
        )?),
    };
    policy.validate()?;
    let maximum_observation_bytes = (adapter.max_evidence_bytes as u64)
        .checked_add(adapter.max_artifact_bytes as u64)
        .ok_or_else(|| "authority archive observation limit overflowed".to_owned())?;
    if policy.max_bytes < maximum_observation_bytes {
        return Err(format!(
            "CREG_NAMESPACE_AUTHORITY_ARCHIVE_MAX_BYTES must be at least \
             {maximum_observation_bytes} for the configured evidence and artifact limits"
        ));
    }
    if policy.max_entries < 2 {
        return Err("CREG_NAMESPACE_AUTHORITY_ARCHIVE_MAX_ENTRIES must be at least 2".to_owned());
    }
    Ok(policy)
}

pub(crate) fn authority_adapter_error_response(error: AuthorityAdapterError) -> Response {
    let message = format!("Authority evidence rejected: {error}");
    match error {
        AuthorityAdapterError::InvalidRequest(_)
        | AuthorityAdapterError::EvidenceTooLarge
        | AuthorityAdapterError::EvidenceEncoding
        | AuthorityAdapterError::EvidenceDigestMismatch
        | AuthorityAdapterError::ArtifactTooLarge
        | AuthorityAdapterError::ArtifactEncoding
        | AuthorityAdapterError::ArtifactDigestMismatch
        | AuthorityAdapterError::VerifierRejected
        | AuthorityAdapterError::InvalidResultJson(_)
        | AuthorityAdapterError::NonCanonicalResult
        | AuthorityAdapterError::ResultMismatch(_) => bad_request(message),
        AuthorityAdapterError::InvalidConfig(_)
        | AuthorityAdapterError::VerifierUnavailable
        | AuthorityAdapterError::VerifierDigestMismatch
        | AuthorityAdapterError::ProcessContainmentUnavailable
        | AuthorityAdapterError::Spawn(_)
        | AuthorityAdapterError::Timeout
        | AuthorityAdapterError::UnexpectedDiagnostics
        | AuthorityAdapterError::ResultTooLarge => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse { error: message }),
        )
            .into_response(),
        AuthorityAdapterError::Io(_) => server_err(message),
    }
}

pub(crate) async fn fetch_authority_resource(
    authority: common::OwnershipAuthority,
    url: &str,
    maximum: usize,
    artifact: bool,
) -> Result<Vec<u8>, String> {
    if artifact {
        crate::authority_adapter::validate_artifact_url(url, authority)
            .map_err(|error| error.to_string())?;
    } else {
        crate::authority_adapter::validate_evidence_url(url, authority)
            .map_err(|error| error.to_string())?;
    }
    let resource = if artifact { "artifact" } else { "evidence" };
    let accept = if artifact {
        "application/octet-stream"
    } else {
        "application/json"
    };
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(StdDuration::from_secs(10))
        .timeout(StdDuration::from_secs(30))
        .build()
        .map_err(|error| format!("cannot construct authority evidence client: {error}"))?;
    let response = client
        .get(url)
        .header("accept", accept)
        .header("accept-encoding", "identity")
        .send()
        .await
        .map_err(|error| format!("authority {resource} fetch failed: {error}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "authority {resource} endpoint returned HTTP {}",
            response.status()
        ));
    }
    if response
        .content_length()
        .is_some_and(|length| length > maximum as u64)
    {
        return Err(format!(
            "authority {resource} exceeds the configured size limit"
        ));
    }
    let mut bytes = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk =
            chunk.map_err(|error| format!("authority {resource} stream failed: {error}"))?;
        if bytes.len().saturating_add(chunk.len()) > maximum {
            return Err(format!(
                "authority {resource} exceeds the configured size limit"
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.is_empty() {
        return Err(format!(
            "authority {resource} endpoint returned an empty body"
        ));
    }
    Ok(bytes)
}

pub(crate) async fn attest_namespace_authority(
    State(state): State<SharedState>,
    Json(request): Json<NamespaceAuthorityAttestationRequest>,
) -> Response {
    let now = chrono::Utc::now().timestamp();
    if let Err(error) = request.challenge.validate_at(now) {
        return bad_request(format!("Invalid namespace authority challenge: {error}"));
    }
    if request.challenge.authority_ecosystem() != request.authority.ecosystem() {
        return bad_request("Authority ecosystem does not match the challenge namespace");
    }

    let (
        policy,
        validators,
        validator_id,
        validator_pubkey,
        signing_keys,
        hybrid_activation_height,
        data_dir,
    ) = {
        let node = state.read().await;
        if !node.config.is_validator {
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Only validator nodes may issue namespace authority attestations".into(),
                }),
            )
                .into_response();
        }
        let namespace_config =
            crate::namespace_consensus::NamespaceConsensusConfig::from_node_config(&node.config);
        if namespace_config.activation_height.is_none()
            || !namespace_config.policy_source_verified
            || namespace_config.validate().is_err()
        {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "Namespace authority attestation requires a complete signature-verified chain-spec policy".into(),
                }),
            )
                .into_response();
        }
        if request.challenge.chain_id != node.config.chain_id
            || request.challenge.genesis_hash != node.config.network_genesis_hash
        {
            return bad_request("Authority challenge targets a different chain or genesis");
        }
        let matching: Vec<_> = node
            .config
            .namespace_authority_policies
            .iter()
            .filter(|policy| {
                policy.authority == request.authority
                    && policy.adapter_id == request.adapter_id
                    && policy.adapter_version == request.adapter_version
            })
            .cloned()
            .collect();
        if matching.len() != 1 {
            return bad_request(
                "Authority adapter selection is absent or ambiguous in the signed chain spec",
            );
        }
        let Some(anchor) = node
            .chain
            .get_block_by_height(request.anchor_height)
            .map_err(|error| error.to_string())
            .unwrap_or(None)
        else {
            return bad_request("Authority certificate anchor block is not canonical");
        };
        if anchor.hash() != request.anchor_block_hash
            || anchor.header.validator_set_hash != request.validator_set_hash
        {
            return bad_request("Authority certificate anchor identity does not match chain state");
        }
        let tip = node.chain.tip_height().unwrap_or(0);
        if tip.saturating_sub(request.anchor_height)
            > common::MAX_NAMESPACE_AUTHORITY_ANCHOR_LAG_BLOCKS
        {
            return bad_request("Authority certificate anchor is too old");
        }
        let mut validators = match crate::validator_set_history::verification_set_at(
            &node.config.data_dir,
            request.anchor_height,
            &node.validator_set_bootstrap,
        ) {
            Ok(validators) => validators,
            Err(error) => {
                return bad_request(format!("Authority anchor has no trusted set: {error}"))
            }
        };
        validators.validators.sort_by(|left, right| {
            left.id
                .cmp(&right.id)
                .then_with(|| left.pubkey.cmp(&right.pubkey))
        });
        if common::canonical_validator_set_hash(&validators) != request.validator_set_hash {
            return bad_request("Authority anchor validator set does not match its block header");
        }
        let signing_keys = match node.config.validator_signing_keys() {
            Ok(Some(keys)) => keys,
            Ok(None) => return server_err("Validator authority signer key is unavailable"),
            Err(error) => return server_err(format!("Validator authority signer key: {error}")),
        };
        let validator_pubkey =
            common::validator_signature::validator_ed25519_pubkey_hex(&signing_keys.ed25519);
        let Some(validator) = validators
            .validators
            .iter()
            .find(|validator| validator.pubkey == validator_pubkey)
        else {
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "This node is not a member of the authority anchor validator set".into(),
                }),
            )
                .into_response();
        };
        // ADR-017: from the hybrid activation height the anchor set must
        // certify the ML-DSA-44 key this node signs with, or the signature
        // would never verify. A rotation that took effect after the anchor
        // needs a fresher anchor.
        let hybrid_activation_height = node.config.vote_v4_activation_height;
        if common::validator_signature::hybrid_signatures_required(
            hybrid_activation_height,
            request.anchor_height,
        ) {
            let signer_pq_pubkey = signing_keys
                .hybrid
                .as_ref()
                .and_then(common::validator_signature::validator_mldsa44_pubkey_hex);
            let certified_matches =
                match (signer_pq_pubkey.as_deref(), validator.pq_pubkey.as_deref()) {
                    (Some(signer), Some(certified)) => {
                        certified.trim().eq_ignore_ascii_case(signer)
                    }
                    _ => false,
                };
            if !certified_matches {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(ErrorResponse {
                        error: "This node's ML-DSA-44 key is not the one the authority anchor validator set certifies".into(),
                    }),
                )
                    .into_response();
            }
        }
        let validator_id = validator.id.clone();
        (
            matching.into_iter().next().expect("one matching policy"),
            validators,
            validator_id,
            validator_pubkey,
            signing_keys,
            hybrid_activation_height,
            node.config.data_dir.clone(),
        )
    };

    let adapter_config = match authority_adapter_config(&policy, &data_dir) {
        Ok(config) => config,
        Err(error) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse { error }),
            )
                .into_response()
        }
    };
    let archive_policy = match authority_archive_policy(&adapter_config) {
        Ok(policy) => policy,
        Err(error) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse { error }),
            )
                .into_response()
        }
    };
    let concurrent = match authority_env_usize(
        "CREG_NAMESPACE_AUTHORITY_MAX_CONCURRENT_VERIFICATIONS",
        2,
        4,
    ) {
        Ok(value) => value,
        Err(error) => return server_err(error),
    };
    let semaphore = AUTHORITY_VERIFIER_SLOTS
        .get_or_init(|| Arc::new(Semaphore::new(concurrent)))
        .clone();
    let _permit = match semaphore.try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(ErrorResponse {
                    error: "All namespace authority verifier slots are busy".into(),
                }),
            )
                .into_response()
        }
    };

    let (evidence, artifact) = tokio::join!(
        fetch_authority_resource(
            request.authority,
            &request.evidence_url,
            adapter_config.max_evidence_bytes,
            false,
        ),
        fetch_authority_resource(
            request.authority,
            &request.artifact_url,
            adapter_config.max_artifact_bytes,
            true,
        )
    );
    let evidence = match evidence {
        Ok(evidence) => evidence,
        Err(error) => return bad_request(error),
    };
    let artifact = match artifact {
        Ok(artifact) => artifact,
        Err(error) => return bad_request(error),
    };
    let evidence_digest = common::sha256_hex(&evidence);
    let artifact_digest_algorithm = ArtifactDigestAlgorithm::for_authority(request.authority);
    let artifact_digest = artifact_digest_algorithm.digest(&artifact);
    let adapter_request = AuthorityAdapterRequestV2 {
        schema_version: crate::authority_adapter::AUTHORITY_ADAPTER_PROTOCOL_VERSION,
        authority: request.authority,
        evidence_url: request.evidence_url,
        evidence_sha256: evidence_digest.clone(),
        evidence_hex: hex::encode(&evidence),
        artifact_url: request.artifact_url,
        artifact_digest_algorithm,
        artifact_digest: artifact_digest.clone(),
        artifact_hex: hex::encode(&artifact),
        expected_issuer: request.expected_issuer,
        expected_subject: request.expected_subject,
        expected_audience: request.authority.expected_audience().to_owned(),
        challenge: request.challenge,
    };
    let observation = match crate::authority_adapter::verify_with_sidecar(
        &adapter_config,
        &adapter_request,
    )
    .await
    {
        Ok(observation) => observation,
        Err(error) => return authority_adapter_error_response(error),
    };
    let archive_outcome = match crate::authority_archive::archive_authority_observation(
        &data_dir,
        archive_policy,
        &evidence_digest,
        &evidence,
        artifact_digest_algorithm,
        &artifact_digest,
        &artifact,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(error) => return server_err(error),
    };
    if archive_outcome.reclaimed_entries > 0 {
        tracing::info!(
            reclaimed_entries = archive_outcome.reclaimed_entries,
            reclaimed_bytes = archive_outcome.reclaimed_bytes,
            "garbage-collected retention-eligible namespace authority archive entries"
        );
    }
    let statement = match observation.into_statement(
        request.anchor_height,
        request.anchor_block_hash,
        request.validator_set_hash,
    ) {
        Ok(statement) => statement,
        Err(error) => return server_err(error.to_string()),
    };
    let (ed25519_signature, pq_signature) = match signing_keys.sign_at(
        hybrid_activation_height,
        statement.anchor_height,
        statement.signing_message().as_bytes(),
    ) {
        Ok(signature) => signature,
        Err(error) => return server_err(error.to_string()),
    };
    let signature = common::NamespaceAuthoritySignature {
        validator_id,
        validator_pubkey,
        signature: ed25519_signature,
        pq_signature,
    };
    Json(NamespaceAuthorityAttestationResponse {
        statement,
        validators,
        signature,
    })
    .into_response()
}

pub(crate) async fn assemble_namespace_authority_certificate(
    State(state): State<SharedState>,
    Json(certificate): Json<common::CertifiedNamespaceAuthority>,
) -> Response {
    let node = state.read().await;
    let target_height = node.chain.tip_height().unwrap_or(0).saturating_add(1);
    let config =
        crate::namespace_consensus::NamespaceConsensusConfig::from_node_config(&node.config);
    if config.activation_height.is_none()
        || !config.policy_source_verified
        || config.validate().is_err()
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "Namespace authority certificate validation requires a complete signature-verified chain-spec policy".into(),
            }),
        )
            .into_response();
    }
    if let Err(error) = crate::namespace_consensus::validate_authority_certificate(
        &node.chain,
        target_height,
        &config,
        &certificate,
        certificate.statement.purpose,
        chrono::Utc::now().timestamp(),
    ) {
        return bad_request(format!("Authority certificate rejected: {error}"));
    }
    Json(serde_json::json!({
        "certificate_digest": certificate.digest(),
        "certificate": certificate,
    }))
    .into_response()
}
