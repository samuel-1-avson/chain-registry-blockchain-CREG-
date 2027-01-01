// validator_api handlers, moved verbatim from api.rs (WP-5.1).

use super::*;

pub(crate) async fn receive_admission_attestation(
    State(state): State<SharedState>,
    axum::extract::Extension(store): axum::extract::Extension<Arc<AttestationStore>>,
    Json(att): Json<AdmissionAttestation>,
) -> Response {
    // Look up chain_id + staking_addr fresh so config changes are picked up.
    let (rpc_url, staking_addr_s) = {
        let s = state.read().await;
        (s.config.eth_rpc_url.clone(), s.config.staking_addr.clone())
    };
    if staking_addr_s.trim().is_empty()
        || staking_addr_s.eq_ignore_ascii_case("0x0000000000000000000000000000000000000000")
    {
        return bad_request("admission path disabled: staking address unconfigured");
    }

    let staking_addr = match staking_addr_s.parse::<alloy::primitives::Address>() {
        Ok(a) => a,
        Err(e) => return bad_request(format!("invalid staking address: {e}")),
    };

    match accept_peer_attestation(&store, &rpc_url, staking_addr, att).await {
        Ok(fresh) => Json(serde_json::json!({ "accepted": true, "new": fresh })).into_response(),
        Err(e) => bad_request(format!("rejected: {e}")),
    }
}

#[derive(Deserialize)]
pub(crate) struct RegisterValidatorIdentityRequest {
    evm_address: String,
    node_id: String,
    ed25519_pubkey: String,
    nonce: String,
    evm_signature: String,
    ed25519_signature: String,
    alias: Option<String>,
    /// ADR-017 ML-DSA-44 public key (2,624 lowercase hex chars), sent with
    /// `pq_binding_signature` or not at all.
    #[serde(default)]
    pq_pubkey: Option<String>,
    /// Compact `creg-pq-binding-v1` hybrid signature (4,968 lowercase hex chars).
    #[serde(default)]
    pq_binding_signature: Option<String>,
    /// ADR-017 key rotation: the certified ML-DSA-44 key `pq_pubkey`
    /// replaces, sent with `pq_rotation_signature` or not at all.
    #[serde(default)]
    pq_previous_pubkey: Option<String>,
    /// Compact `creg-pq-rotation-v1` hybrid signature by the Ed25519 key and
    /// the previous ML-DSA-44 key (4,968 lowercase hex chars).
    #[serde(default)]
    pq_rotation_signature: Option<String>,
}

pub(crate) fn validate_evm_address(value: &str) -> Result<String, String> {
    value
        .trim()
        .parse::<alloy::primitives::Address>()
        .map(|address| address.to_string().to_ascii_lowercase())
        .map_err(|_| "EVM address must be a valid 0x-prefixed address".to_string())
}

pub(crate) fn validate_node_id(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        Err("node_id is required".to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

pub(crate) fn validate_ed25519_pubkey(value: &str) -> Result<String, String> {
    let trimmed = value.trim().trim_start_matches("0x").to_ascii_lowercase();
    match hex::decode(&trimmed) {
        Ok(bytes) if bytes.len() == 32 => Ok(trimmed),
        Ok(bytes) => Err(format!(
            "Ed25519 pubkey must be 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        )),
        Err(_) => Err("Ed25519 pubkey must be valid hex".to_string()),
    }
}

pub(crate) fn validate_registration_nonce(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        Err("nonce is required".to_string())
    } else if trimmed.len() > 128 {
        Err("nonce must be 128 characters or fewer".to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

pub(crate) fn node_chain_id(config: &crate::config::NodeConfig) -> String {
    if !config.chain_id.trim().is_empty() {
        config.chain_id.clone()
    } else if config.is_testnet {
        "creg-testnet-1".to_string()
    } else {
        "creg-mainnet-1".to_string()
    }
}

pub(crate) fn parse_ecdsa_signature_bytes(signature_hex: &str) -> Result<[u8; 65], String> {
    let normalized = signature_hex.trim().trim_start_matches("0x");
    let decoded =
        hex::decode(normalized).map_err(|_| "EVM signature must be valid hex".to_string())?;
    if decoded.len() != 65 {
        return Err(format!(
            "EVM signature must be 65 bytes (130 hex chars), got {} bytes",
            decoded.len()
        ));
    }
    let mut bytes = [0u8; 65];
    bytes.copy_from_slice(&decoded);
    Ok(bytes)
}

pub(crate) fn normalize_recovery_id(v: u8) -> Result<RecoveryId, String> {
    let normalized = match v {
        0 | 1 => v,
        27 | 28 => v - 27,
        _ => return Err(format!("Unsupported EVM signature recovery id: {v}")),
    };
    RecoveryId::from_byte(normalized)
        .ok_or_else(|| format!("Invalid EVM signature recovery id: {normalized}"))
}

pub(crate) fn ethereum_personal_message_digest(message: &str) -> alloy::primitives::B256 {
    let prefix = format!("\x19Ethereum Signed Message:\n{}", message.len());
    let mut bytes = Vec::with_capacity(prefix.len() + message.len());
    bytes.extend_from_slice(prefix.as_bytes());
    bytes.extend_from_slice(message.as_bytes());
    keccak256(bytes)
}

pub(crate) fn recover_evm_personal_signer(
    message: &str,
    signature_hex: &str,
) -> Result<String, String> {
    let digest = ethereum_personal_message_digest(message);
    let bytes = parse_ecdsa_signature_bytes(signature_hex)?;
    let recovery_id = normalize_recovery_id(bytes[64])?;
    let signature = K256Signature::try_from(&bytes[..64])
        .map_err(|error| format!("Invalid EVM signature: {error}"))?;
    let verifying_key =
        K256VerifyingKey::recover_from_prehash(digest.as_slice(), &signature, recovery_id)
            .map_err(|error| format!("Failed to recover EVM signer: {error}"))?;
    let uncompressed = verifying_key.to_encoded_point(false);
    let pubkey = uncompressed.as_bytes();
    let hashed = keccak256(&pubkey[1..]);
    Ok(Address::from_slice(&hashed.as_slice()[12..])
        .to_string()
        .to_ascii_lowercase())
}

pub(crate) fn verify_ed25519_identity_signature(
    message: &str,
    ed25519_pubkey: &str,
    signature_hex: &str,
) -> Result<(), String> {
    use common::crypto::{PublicKey, Signature, SignatureScheme, VerifyMode};

    let pubkey_bytes =
        hex::decode(ed25519_pubkey).map_err(|_| "Ed25519 pubkey must be valid hex".to_string())?;
    let verifying_key = PublicKey::from_bytes(SignatureScheme::Ed25519, &pubkey_bytes)
        .map_err(|error| format!("Invalid Ed25519 pubkey: {error}"))?;

    let signature_bytes = hex::decode(signature_hex.trim().trim_start_matches("0x"))
        .map_err(|_| "Ed25519 identity signature must be valid hex".to_string())?;
    let signature = Signature::from_bytes(SignatureScheme::Ed25519, &signature_bytes)
        .map_err(|error| format!("Invalid Ed25519 identity signature: {error}"))?;

    verifying_key
        .verify(message.as_bytes(), &signature, VerifyMode::Strict)
        .map_err(|error| format!("Invalid Ed25519 identity signature: {error}"))
}

pub(crate) fn verify_validator_identity_proofs(
    chain_id: &str,
    evm_address: &str,
    node_id: &str,
    ed25519_pubkey: &str,
    nonce: &str,
    evm_signature: &str,
    ed25519_signature: &str,
) -> Result<(), String> {
    let message = validator_identity_registration_message(
        chain_id,
        evm_address,
        node_id,
        ed25519_pubkey,
        nonce,
    );

    let recovered = recover_evm_personal_signer(&message, evm_signature)?;
    if recovered != evm_address {
        return Err(format!(
            "EVM signature recovered {recovered}, expected {evm_address}"
        ));
    }

    verify_ed25519_identity_signature(&message, ed25519_pubkey, ed25519_signature)
}

/// ADR-017 §4: a registration may bind an ML-DSA-44 key with a compact
/// `creg-pq-binding-v1` proof signed by both of the validator's keys over its
/// node ID, Ed25519 key and this chain's ID. Returns the verified key, or
/// `None` for a classical registration.
pub(crate) fn verify_registration_pq_binding(
    chain_id: &str,
    node_id: &str,
    ed25519_pubkey: &str,
    pq_pubkey: Option<&str>,
    pq_binding_signature: Option<&str>,
) -> Result<Option<String>, (StatusCode, String)> {
    match (pq_pubkey, pq_binding_signature) {
        (None, None) => Ok(None),
        (Some(pq_pubkey), Some(signature)) => {
            common::verify_pq_key_binding(node_id, ed25519_pubkey, pq_pubkey, chain_id, signature)
                .map_err(|error| {
                    (
                        StatusCode::UNAUTHORIZED,
                        format!("Invalid ML-DSA-44 key binding: {error:#}"),
                    )
                })?;
            Ok(Some(pq_pubkey.to_string()))
        }
        _ => Err((
            StatusCode::BAD_REQUEST,
            "pq_pubkey and pq_binding_signature must be sent together".to_string(),
        )),
    }
}

/// ADR-017 §10.7: a registration that rotates the validator's ML-DSA-44 key
/// carries a `creg-pq-rotation-v1` statement signed by the Ed25519 key and
/// the PREVIOUS ML-DSA-44 key, next to the new key's own binding. Returns
/// the verified previous key, or `None` when the registration rotates
/// nothing. Whether that key is the one certified for the validator is
/// decided by the key-update transition, not here.
pub(crate) fn verify_registration_pq_rotation(
    chain_id: &str,
    node_id: &str,
    ed25519_pubkey: &str,
    new_pq_pubkey: Option<&str>,
    pq_previous_pubkey: Option<&str>,
    pq_rotation_signature: Option<&str>,
) -> Result<Option<String>, (StatusCode, String)> {
    match (pq_previous_pubkey, pq_rotation_signature) {
        (None, None) => Ok(None),
        (Some(previous), Some(signature)) => {
            let new_pq_pubkey = new_pq_pubkey.ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "a key rotation needs the new pq_pubkey and its pq_binding_signature"
                        .to_string(),
                )
            })?;
            common::verify_pq_key_rotation(
                node_id,
                ed25519_pubkey,
                previous,
                new_pq_pubkey,
                chain_id,
                signature,
            )
            .map_err(|error| {
                (
                    StatusCode::UNAUTHORIZED,
                    format!("Invalid ML-DSA-44 key rotation: {error:#}"),
                )
            })?;
            Ok(Some(previous.to_string()))
        }
        _ => Err((
            StatusCode::BAD_REQUEST,
            "pq_previous_pubkey and pq_rotation_signature must be sent together".to_string(),
        )),
    }
}

/// Validate, verify ownership proofs, and apply a validator identity
/// registration to local state (insert + reconcile). Shared by the HTTP
/// handler and the gossip-receive path so a registration is processed
/// identically no matter how it arrives, and every node re-verifies the
/// proofs itself (trustless propagation).
pub(crate) async fn apply_validator_registration(
    state: &SharedState,
    proof: &crate::validator_registry_gossip::RegistrationProof,
) -> Result<ValidatorRegistrationStatus, (StatusCode, String)> {
    let evm_address =
        validate_evm_address(&proof.evm_address).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let node_id = validate_node_id(&proof.node_id).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let ed25519_pubkey =
        validate_ed25519_pubkey(&proof.ed25519_pubkey).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let nonce =
        validate_registration_nonce(&proof.nonce).map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    let chain_id = {
        let s = state.read().await;
        node_chain_id(&s.config)
    };

    verify_validator_identity_proofs(
        &chain_id,
        &evm_address,
        &node_id,
        &ed25519_pubkey,
        &nonce,
        &proof.evm_signature,
        &proof.ed25519_signature,
    )
    .map_err(|e| (StatusCode::UNAUTHORIZED, e))?;
    let pq_pubkey = verify_registration_pq_binding(
        &chain_id,
        &node_id,
        &ed25519_pubkey,
        proof.pq_pubkey.as_deref(),
        proof.pq_binding_signature.as_deref(),
    )?;
    let pq_rotation_from = verify_registration_pq_rotation(
        &chain_id,
        &node_id,
        &ed25519_pubkey,
        pq_pubkey.as_deref(),
        proof.pq_previous_pubkey.as_deref(),
        proof.pq_rotation_signature.as_deref(),
    )?;

    let normalized_key = normalized_validator_key(&evm_address);
    let alias = proof
        .alias
        .clone()
        .unwrap_or_else(|| node_id.clone())
        .trim()
        .to_string();

    {
        let mut s = state.write().await;

        let next_height = s
            .chain
            .tip_height()
            .map_err(|_| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Validator authority is unavailable".to_string(),
                )
            })?
            .saturating_add(1);
        let authority = crate::validator_set_history::verification_set_at(
            &s.config.data_dir,
            next_height,
            &s.validator_set_bootstrap,
        )
        .map_err(|error| {
            tracing::warn!(%error, "Could not verify validator authority for registration");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Validator authority is unavailable".to_string(),
            )
        })?;
        let matches_authority =
            check_certified_registration(&authority, &evm_address, &node_id, &ed25519_pubkey)?;

        // Accept repairs to a certified identity even if stale metadata from
        // another wallet incorrectly claimed its ID or public key.
        if !matches_authority
            && s.validator_registrations.iter().any(|(key, registration)| {
                *key != normalized_key
                    && (registration.identity.node_id == node_id
                        || registration.identity.ed25519_pubkey == ed25519_pubkey)
            })
        {
            return Err((
                StatusCode::CONFLICT,
                "node_id or Ed25519 pubkey is already registered to another wallet".to_string(),
            ));
        }
        if let Some(pq) = &pq_pubkey {
            if s.validator_registrations.iter().any(|(key, registration)| {
                *key != normalized_key && registration.pq_pubkey.as_ref() == Some(pq)
            }) {
                return Err((
                    StatusCode::CONFLICT,
                    "ML-DSA-44 pubkey is already registered to another wallet".to_string(),
                ));
            }
        }

        let identity = ValidatorIdentity {
            evm_address,
            node_id,
            ed25519_pubkey,
        }
        .normalized();

        let mut registration = s
            .validator_registrations
            .remove(&normalized_key)
            .unwrap_or_else(|| ValidatorRegistrationStatus {
                reputation: 100,
                ..ValidatorRegistrationStatus::default()
            });

        // A classical proof (for example an older one replayed over gossip)
        // keeps the ML-DSA-44 key already bound to this same identity; a new
        // binding replaces it, and a changed identity drops it. A plain
        // binding for either key of a pending rotation keeps that rotation
        // (ADR-017 §10.7): the identity proofs do not cover the ML-DSA-44
        // fields, so anyone could replay the old key's binding, or strip the
        // rotation from the gossiped proof, to cancel it.
        let same_identity = registration.identity == identity;
        let replays_pending_rotation = same_identity
            && pq_rotation_from.is_none()
            && registration.pq_rotation_from.is_some()
            && (pq_pubkey == registration.pq_rotation_from || pq_pubkey == registration.pq_pubkey);
        match pq_pubkey {
            Some(_) if replays_pending_rotation => {}
            Some(pq) => {
                registration.pq_pubkey = Some(pq);
                registration.pq_rotation_from = pq_rotation_from;
            }
            None if same_identity => {}
            None => {
                registration.pq_pubkey = None;
                registration.pq_rotation_from = None;
            }
        }
        registration.alias = alias;
        registration.identity = identity;
        registration.registered_with_node = true;
        registration.status = validator_registration_status_text(&registration);

        let response = registration.clone();
        s.validator_registrations
            .insert(normalized_key, registration);
        drop(s);

        if let Err(error) =
            crate::validator_set_sync::reconcile_after_identity_registration(state.clone()).await
        {
            tracing::warn!(
                target: "validator_set_sync",
                "reconcile after identity registration failed: {error}"
            );
        }

        Ok(response)
    }
}

pub(crate) fn check_certified_registration(
    authority: &common::ValidatorSet,
    wallet: &str,
    node_id: &str,
    public_key: &str,
) -> Result<bool, (StatusCode, String)> {
    let mut exact = false;
    for validator in authority
        .validators
        .iter()
        .filter(|validator| common::validator_status_is_active(&validator.status))
    {
        let same_wallet = validator.eth_address.eq_ignore_ascii_case(wallet);
        let same_node = validator.id.eq_ignore_ascii_case(node_id);
        let same_key = validator.pubkey.eq_ignore_ascii_case(public_key);
        if same_wallet && same_node && same_key {
            exact = true;
        } else if same_wallet || same_node || same_key {
            return Err((
                StatusCode::CONFLICT,
                format!(
                    "Registration conflicts with certified validator {}",
                    validator.id
                ),
            ));
        }
    }
    Ok(exact)
}

pub(crate) async fn register_validator_identity(
    State(state): State<SharedState>,
    Extension(p2p_handle): Extension<crate::p2p::P2PHandle>,
    Json(request): Json<RegisterValidatorIdentityRequest>,
) -> Response {
    let proof = crate::validator_registry_gossip::RegistrationProof {
        evm_address: request.evm_address,
        node_id: request.node_id,
        ed25519_pubkey: request.ed25519_pubkey,
        alias: request.alias,
        nonce: request.nonce,
        evm_signature: request.evm_signature,
        ed25519_signature: request.ed25519_signature,
        pq_pubkey: request.pq_pubkey,
        pq_binding_signature: request.pq_binding_signature,
        pq_previous_pubkey: request.pq_previous_pubkey,
        pq_rotation_signature: request.pq_rotation_signature,
    };

    match apply_validator_registration(&state, &proof).await {
        Ok(response) => {
            // Persist so the registration survives a restart, then gossip it so
            // the rest of the fleet converges from this single POST.
            let data_dir = {
                let s = state.read().await;
                s.config.data_dir.clone()
            };
            if let Err(e) = crate::validator_registry_gossip::persist(&data_dir, &proof) {
                tracing::warn!("Failed to persist validator registration: {}", e);
            }
            if let Ok(data) = serde_json::to_vec(&proof.into_gossip()) {
                let _ = p2p_handle
                    .sender
                    .send(crate::p2p::P2PCommand::Broadcast {
                        topic: crate::validator_registry_gossip::REGISTRATION_TOPIC.to_string(),
                        data,
                    })
                    .await;
            }
            (StatusCode::ACCEPTED, Json(response)).into_response()
        }
        Err((code, error)) => (code, Json(ErrorResponse { error })).into_response(),
    }
}

/// DELETE /v1/validators/registrations/:evm_address
///
/// Removes a stale validator-identity registration from this node's in-memory
/// table so the bound (node_id, ed25519_pubkey) pair is free to be reclaimed.
/// Useful when a different wallet previously claimed the same node_id and the
/// registration loop has not yet re-synced from on-chain state.
pub(crate) async fn delete_validator_registration(
    State(state): State<SharedState>,
    Path(evm_address): Path<String>,
) -> Response {
    let address = match validate_evm_address(&evm_address) {
        Ok(v) => v,
        Err(error) => {
            return (StatusCode::BAD_REQUEST, Json(ErrorResponse { error })).into_response();
        }
    };
    let key = normalized_validator_key(&address);

    let mut s = state.write().await;
    match s.validator_registrations.remove(&key) {
        Some(removed) => Json(serde_json::json!({
            "removed": true,
            "evm_address": address,
            "node_id": removed.identity.node_id,
        }))
        .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("no registration found for {address}"),
            }),
        )
            .into_response(),
    }
}

pub(crate) async fn list_validator_registrations(
    State(state): State<SharedState>,
) -> impl IntoResponse {
    let s = state.read().await;
    let mut registrations: Vec<ValidatorRegistrationStatus> =
        s.validator_registrations.values().cloned().collect();
    if cfg!(feature = "phase-c-real-fleet")
        && registrations
            .iter()
            .any(|record| record.active || record.admitted_to_consensus)
    {
        let authority = s
            .chain
            .tip_height()
            .ok()
            .and_then(|height| height.checked_add(1))
            .and_then(|height| {
                crate::validator_set_history::verification_set_at(
                    &s.config.data_dir,
                    height,
                    &s.validator_set_bootstrap,
                )
                .ok()
            });
        for record in &mut registrations {
            let identity = record.identity.normalized();
            let certified = authority.as_ref().is_some_and(|set| {
                set.validators.iter().any(|validator| {
                    validator.id == identity.node_id
                        && validator
                            .pubkey
                            .eq_ignore_ascii_case(&identity.ed25519_pubkey)
                        && validator
                            .eth_address
                            .eq_ignore_ascii_case(&identity.evm_address)
                        && common::validator_status_is_active(&validator.status)
                })
            });
            record.active &= certified;
            record.admitted_to_consensus &= certified;
            record.status = validator_registration_status_text(record);
        }
    }
    registrations.sort_by(|left, right| {
        left.alias
            .cmp(&right.alias)
            .then(left.identity.node_id.cmp(&right.identity.node_id))
    });
    Json(registrations)
}

#[derive(Deserialize)]
pub(crate) struct AdmissionStatusParams {
    applicant: Option<String>,
    node_id: Option<String>,
}

pub(crate) async fn get_validator_admission_status(
    State(state): State<SharedState>,
    axum::extract::Extension(store): axum::extract::Extension<Arc<AttestationStore>>,
    Query(params): Query<AdmissionStatusParams>,
) -> Response {
    let report = crate::consensus_admission::build_admission_status_report(
        &state,
        &store,
        params.applicant.as_deref(),
        params.node_id.as_deref(),
    )
    .await;
    if let Some(error) = &report.network.authority_error {
        // The rows would call every certified validator a non-member.
        tracing::warn!(%error, "admission status cannot load membership authority");
        return membership_authority_unavailable();
    }
    Json(report).into_response()
}

pub(crate) async fn public_validator_set_transitions(state: State<SharedState>) -> Response {
    let response = list_validator_set_transitions(state).await;
    if response.status().is_server_error() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "validator-set history unavailable".to_string(),
            }),
        )
            .into_response();
    }
    response
}

/// GET /v1/validator/set-transitions
///
/// Returns the persisted quorum-certified transition history in ascending
/// effective-height order. Compatibility entries have no certificate and are
/// deliberately omitted: rebuilding nodes must never promote an unsigned
/// local observation into validator authority.
pub(crate) async fn list_validator_set_transitions(State(state): State<SharedState>) -> Response {
    let data_dir = state.read().await.config.data_dir.clone();
    let transitions: Vec<common::AuthenticatedValidatorSetSnapshot> =
        match crate::validator_set_history::load_checked(&data_dir) {
            Ok(history) => history,
            Err(error) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: format!("validator-set history unavailable: {error}"),
                    }),
                )
                    .into_response();
            }
        }
        .into_iter()
        .filter_map(|entry| entry.certificate)
        .collect();
    Json(transitions).into_response()
}

pub(crate) fn validator_transition_record_status(
    error: &crate::validator_set_history::RecordAuthenticatedError,
) -> StatusCode {
    match error {
        crate::validator_set_history::RecordAuthenticatedError::InvalidCertificate(_) => {
            StatusCode::UNAUTHORIZED
        }
        crate::validator_set_history::RecordAuthenticatedError::Conflict(_) => StatusCode::CONFLICT,
        crate::validator_set_history::RecordAuthenticatedError::Persistence { .. } => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

/// POST /v1/validator/set-transitions
///
/// Stores a validator-set transition only after an Ed25519 quorum from the
/// previous active set verifies it. The signatures themselves are the
/// authorization: no individual operator can rotate the committee source.
/// A configured genesis set remains a local trust anchor and cannot be sent
/// through this endpoint as an unsigned "height zero" transition.
pub(crate) async fn submit_validator_set_transition(
    State(state): State<SharedState>,
    Json(snapshot): Json<common::AuthenticatedValidatorSetSnapshot>,
) -> Response {
    let chain_context = {
        let s = state.read().await;
        s.chain
            .tip_height()
            .and_then(|tip_height| s.chain.tip_hash().map(|tip_hash| (tip_height, tip_hash)))
            .map(|(tip_height, tip_hash)| (s.config.data_dir.clone(), tip_height, tip_hash))
    };
    let (data_dir, tip_height, tip_hash) = match chain_context {
        Ok(context) => context,
        Err(error) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("canonical chain state unavailable: {error}"),
                }),
            )
                .into_response();
        }
    };
    let configured_checkpoint = match crate::validator_set_history::checkpoint_from_env() {
        Ok(checkpoint) => checkpoint,
        Err(error) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse { error }),
            )
                .into_response();
        }
    };
    let is_configured_checkpoint = configured_checkpoint.as_ref().is_some_and(|checkpoint| {
        common::validator_snapshot_certificate_hash(&snapshot)
            == common::validator_snapshot_certificate_hash(checkpoint)
    });
    let checkpoint_allows = match configured_checkpoint.as_ref() {
        Some(_) if is_configured_checkpoint => true,
        Some(checkpoint) => {
            match crate::validator_set_history::authenticated_at_from_checkpoint_checked(
                &data_dir,
                snapshot.effective_from_height.saturating_sub(1),
                checkpoint,
            ) {
                Ok(authority) => authority.is_some(),
                Err(error) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: format!("validator-set history unavailable: {error}"),
                        }),
                    )
                        .into_response();
                }
            }
        }
        None => true,
    };
    if !checkpoint_allows {
        return (
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "validator-set transition is outside the configured checkpoint history"
                    .into(),
            }),
        )
            .into_response();
    }
    if let Err(error) =
        crate::validator_set_history::validate_transition_at_tip(&snapshot, tip_height, &tip_hash)
    {
        return (
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: error.to_string(),
            }),
        )
            .into_response();
    }
    let effective_from_height = snapshot.effective_from_height;
    let validator_set_hash = snapshot.validator_set_hash.clone();
    let gossip_snapshot = configured_checkpoint
        .as_ref()
        .filter(|_| is_configured_checkpoint)
        .cloned()
        .unwrap_or_else(|| snapshot.clone());
    let persistence = {
        // Keep the state write guard through the synchronous history
        // replacement and the runtime refresh. A reorg writer therefore cannot
        // journal/truncate/import/commit around a transition that was
        // validated against a different canonical tip, and this validator
        // cannot sign COMMIT under the superseded set in between.
        let mut s = state.write().await;
        let recorded = (|| -> Result<(), (StatusCode, String)> {
            let locked_tip_height = s.chain.tip_height().map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("canonical chain height unavailable: {error}"),
                )
            })?;
            let locked_tip_hash = s.chain.tip_hash().map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("canonical chain tip unavailable: {error}"),
                )
            })?;
            crate::validator_set_history::validate_transition_at_tip(
                &snapshot,
                locked_tip_height,
                &locked_tip_hash,
            )
            .map_err(|error| (StatusCode::CONFLICT, error.to_string()))?;
            if let Some(reason) = s.transition_conflict(&snapshot, false).map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("local PBFT state unavailable: {error}"),
                )
            })? {
                return Err((
                    StatusCode::CONFLICT,
                    format!("{reason}; rebuild the transition on the next chain tip"),
                ));
            }
            let record_result = if is_configured_checkpoint {
                // A rebuilding node may intentionally lack the checkpoint's
                // historical prior set. Install only the exact, independently
                // configured certificate as its local trust root.
                crate::validator_set_history::record_configured_checkpoint(
                    &s.config.data_dir,
                    &snapshot,
                )
            } else {
                let previous_height = snapshot.effective_from_height.saturating_sub(1);
                let previous = match configured_checkpoint.as_ref() {
                    Some(checkpoint) => {
                        crate::validator_set_history::authenticated_at_from_checkpoint_checked(
                            &s.config.data_dir,
                            previous_height,
                            checkpoint,
                        )
                        .map_err(|error| {
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                format!("validator-set history unavailable: {error}"),
                            )
                        })?
                        .map(|certificate| certificate.validators)
                        .ok_or_else(|| {
                            (
                                StatusCode::CONFLICT,
                                "validator-set transition has no configured-checkpoint-descended prior authority"
                                    .into(),
                            )
                        })?
                    }
                    None => crate::validator_set_history::authenticated_at_checked(
                        &s.config.data_dir,
                        previous_height,
                        &s.validator_set_bootstrap,
                    )
                    .map_err(|error| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("validator-set history unavailable: {error}"),
                        )
                    })?
                    .map(|certificate| certificate.validators)
                    // No authenticated certificate means this is the first
                    // transition, so the provisioned bootstrap set remains
                    // the only admissible signing authority.
                    .unwrap_or_else(|| s.validator_set_bootstrap.clone()),
                };
                crate::validator_set_history::record_authenticated(
                    &s.config.data_dir,
                    snapshot,
                    &previous,
                    s.config.vote_v4_activation_height,
                )
            };
            record_result.map_err(|error| {
                (
                    validator_transition_record_status(&error),
                    format!("validator-set transition rejected: {error}"),
                )
            })?;
            Ok(())
        })();
        // Peers hear of the transition only from a node that follows it.
        recorded.and_then(|()| {
            s.follow_recorded_transition(&gossip_snapshot)
                .map_err(|error| {
                    tracing::error!("{error:#}");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("{error:#}; submit the same certificate again"),
                    )
                })
        })
    };
    match persistence {
        Ok(()) => {
            if let Err(error) =
                crate::consensus_admission::try_activate_candidate_validator(&state).await
            {
                tracing::warn!(%error, "Candidate auto-activation check failed after transition POST");
            }
            crate::validator_registry_gossip::broadcast_validator_set_transition(gossip_snapshot)
                .await;
            (
                StatusCode::ACCEPTED,
                Json(serde_json::json!({
                    "accepted": true,
                    "effective_from_height": effective_from_height,
                    "validator_set_hash": validator_set_hash,
                })),
            )
                .into_response()
        }
        Err((status, error)) => (status, Json(ErrorResponse { error })).into_response(),
    }
}

pub(crate) async fn consensus_state(State(state): State<SharedState>) -> impl IntoResponse {
    let s = state.read().await;

    let total_validators = s.validator_set.validators.len();
    // Standard BFT quorum: ⌊2n/3⌋ + 1
    let quorum = if total_validators == 0 {
        1
    } else {
        (2 * total_validators / 3) + 1
    };

    #[derive(Serialize)]
    struct VoteSummary {
        validator_id: String,
        decision: &'static str,
        reject_reason: Option<String>,
        ml_model_version: String,
        analysis_bundles: common::AnalysisBundleRefs,
        evidence_digest: String,
        deterministic_risk: common::DeterministicRiskSummary,
    }

    #[derive(Serialize)]
    struct RoundSummary {
        consensus_subject: String,
        vote_count: usize,
        approvals: usize,
        rejections: usize,
        phase: &'static str,
        /// Validator IDs that have cast a vote in this round.
        voters: Vec<String>,
        /// Subset of voters that cast Approve.
        approvers: Vec<String>,
        /// Subset of voters that cast Reject (with reason attached).
        rejecters: Vec<String>,
        votes: Vec<VoteSummary>,
        /// Milliseconds since the earliest vote in this round (round age).
        age_ms: i64,
    }

    let now = chrono::Utc::now();
    let mut active_rounds: Vec<RoundSummary> = s
        .package_rounds
        .iter()
        .map(|(consensus_subject, round)| {
            let mut approvers = Vec::new();
            let mut rejecters = Vec::new();
            let mut voters = Vec::with_capacity(round.vote_count());
            let mut votes = Vec::with_capacity(round.vote_count());
            for sig in round.signatures() {
                voters.push(sig.validator_id.clone());
                let (decision, reject_reason) = match &sig.vote {
                    common::ValidatorVote::Approve => {
                        approvers.push(sig.validator_id.clone());
                        ("approve", None)
                    }
                    common::ValidatorVote::Reject { reason } => {
                        rejecters.push(sig.validator_id.clone());
                        ("reject", Some(reason.clone()))
                    }
                };
                votes.push(VoteSummary {
                    validator_id: sig.validator_id.clone(),
                    decision,
                    reject_reason,
                    ml_model_version: sig.ml_model_version.clone(),
                    analysis_bundles: sig.analysis_bundles.clone(),
                    evidence_digest: sig.evidence_digest.clone(),
                    deterministic_risk: sig.deterministic_risk.clone(),
                });
            }
            let approvals = approvers.len();
            let rejections = rejecters.len();
            let phase = if approvals >= quorum {
                "quorum-reached"
            } else if rejections > 0 {
                "contested"
            } else {
                "collecting-votes"
            };
            let age_ms = now
                .signed_duration_since(round.first_vote_at)
                .num_milliseconds();
            votes.sort_by(|left, right| left.validator_id.cmp(&right.validator_id));

            RoundSummary {
                consensus_subject: consensus_subject.clone(),
                vote_count: round.vote_count(),
                approvals,
                rejections,
                phase,
                voters,
                approvers,
                rejecters,
                votes,
                age_ms,
            }
        })
        .collect();

    // Sort descending by vote count so the most active round is first.
    active_rounds.sort_by_key(|r| std::cmp::Reverse(r.vote_count));

    // Cap to the 10 most active rounds to keep the response bounded.
    active_rounds.truncate(10);

    #[derive(Serialize)]
    struct ValidatorSnapshot {
        id: String,
        alias: String,
        stake: u64,
        reputation: u32,
        status: String,
    }
    let validators: Vec<ValidatorSnapshot> = s
        .validator_set
        .validators
        .iter()
        .map(|v| ValidatorSnapshot {
            id: v.id.clone(),
            alias: v.alias.clone(),
            stake: v.stake,
            reputation: v.reputation,
            status: v.status.clone(),
        })
        .collect();

    Json(serde_json::json!({
        "total_validators": total_validators,
        "quorum": quorum,
        "active_rounds": active_rounds,
        "pending_count": s.pending_pool.len(),
        "validators": validators,
    }))
}

pub(crate) async fn consensus_pbft(State(state): State<SharedState>) -> impl IntoResponse {
    let s = state.read().await;
    let rounds = s.pbft_engine.observability_snapshot();
    Json(serde_json::json!({
        "active_round_count": rounds.len(),
        "max_non_terminal_phase_age_seconds": s.pbft_engine.max_non_terminal_phase_age_seconds(),
        "rounds": rounds,
    }))
}

#[derive(Deserialize, Serialize)]
pub struct VoteMessage {
    /// Package-consensus subject identifier.
    ///
    /// Deserializes legacy `block_hash` payloads during the field rename.
    #[serde(alias = "block_hash")]
    pub consensus_subject: String,
    /// SHA-256 of the tarball bytes — bound into the signed message to prevent
    /// cross-version replay. Defaults to empty for backwards compatibility.
    #[serde(default)]
    pub content_hash: String,
    #[serde(default)]
    pub publisher_authorization_digest: String,
    pub validator_id: String,
    pub phase: String,
    /// Hex-encoded Ed25519 signature of `gossip::canonical_vote_message(...)`.
    pub signature: String,
    /// Hex-encoded Ed25519 public key of the voting validator.
    pub validator_pubkey: String,
    /// ML model version used by this validator during deep scan.
    #[serde(default)]
    pub ml_model_version: String,
    /// Versioned analysis bundles active for this vote.
    #[serde(default)]
    pub analysis_bundles: common::AnalysisBundleRefs,
    /// Digest over deterministic evidence considered by the voting validator.
    #[serde(default)]
    pub evidence_digest: String,
    /// Compact deterministic risk summary captured when the vote was formed.
    #[serde(default)]
    pub deterministic_risk: common::DeterministicRiskSummary,
    pub approved: bool,
    pub reject_reason: Option<String>,
    #[serde(default)]
    pub is_mandatory: bool,
}

pub(crate) async fn receive_vote(
    State(state): State<SharedState>,
    Extension(_event_bus): Extension<EventBus>,
    Json(vote): Json<VoteMessage>,
) -> Response {
    // ── Authenticate: verify the vote is from a known validator ──────────────
    {
        use common::crypto::{PublicKey, Signature, SignatureScheme, VerifyMode};

        let s = state.read().await;

        // 1. Check the claimed validator is in the active validator set
        //    AND that the supplied pubkey matches the registered pubkey.
        let validator = s
            .validator_set
            .validators
            .iter()
            .find(|v| v.id == vote.validator_id);
        let Some(validator) = validator else {
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: format!("Unknown validator: {}", vote.validator_id),
                }),
            )
                .into_response();
        };
        // Every validator must have a registered pubkey — reject if missing,
        // because an empty pubkey would allow unauthenticated vote submission.
        if validator.pubkey.is_empty() {
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: format!(
                        "Validator {} has no registered public key; \
                         vote authentication impossible",
                        vote.validator_id
                    ),
                }),
            )
                .into_response();
        }
        if vote.validator_pubkey != validator.pubkey {
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: format!(
                        "Validator pubkey mismatch for {}: expected {}, got {}",
                        vote.validator_id, validator.pubkey, vote.validator_pubkey
                    ),
                }),
            )
                .into_response();
        }

        if !common::is_consensus_grade_vote(
            &vote.ml_model_version,
            &vote.analysis_bundles,
            &vote.evidence_digest,
        ) {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "Vote is missing consensus-grade scanner profile or evidence digest"
                        .into(),
                }),
            )
                .into_response();
        }

        // 2. Verify the Ed25519 signature.
        let pubkey_bytes = match hex::decode(&vote.validator_pubkey) {
            Ok(b) => b,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "Invalid validator_pubkey hex".into(),
                    }),
                )
                    .into_response()
            }
        };
        let vk = match PublicKey::from_bytes(SignatureScheme::Ed25519, &pubkey_bytes) {
            Ok(k) => k,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "Invalid Ed25519 public key".into(),
                    }),
                )
                    .into_response()
            }
        };
        let sig_bytes = match hex::decode(&vote.signature) {
            Ok(b) => b,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "Invalid signature hex".into(),
                    }),
                )
                    .into_response()
            }
        };
        let sig = match Signature::from_bytes(SignatureScheme::Ed25519, &sig_bytes) {
            Ok(s) => s,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "Invalid Ed25519 signature format".into(),
                    }),
                )
                    .into_response()
            }
        };

        // Canonical domain-separated vote message — must match exactly what
        // validator_pipeline.rs::gossip_sig produces via
        // gossip::canonical_vote_message.
        let scanner_profile =
            common::scanner_profile_digest(&vote.ml_model_version, &vote.analysis_bundles);
        let vote_metadata = crate::gossip::vote_metadata_digest(
            vote.is_mandatory,
            &vote.deterministic_risk,
            vote.reject_reason.as_deref(),
        );
        let msg = if vote.publisher_authorization_digest.is_empty() {
            crate::gossip::canonical_vote_message(
                &vote.consensus_subject,
                &vote.content_hash,
                vote.approved,
                &vote.validator_pubkey,
                &scanner_profile,
                &vote.evidence_digest,
            )
        } else {
            crate::gossip::canonical_authorized_vote_message(
                &vote.consensus_subject,
                &vote.content_hash,
                vote.approved,
                &vote.validator_pubkey,
                &scanner_profile,
                &vote.evidence_digest,
                &vote.publisher_authorization_digest,
                &vote_metadata,
            )
        };
        if vk.verify(msg.as_bytes(), &sig, VerifyMode::Strict).is_err() {
            return (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Vote signature verification failed".into(),
                }),
            )
                .into_response();
        }
    }

    let mut s = state.write().await;

    let sig = common::ValidatorSignature {
        validator_id: vote.validator_id.clone(),
        validator_pubkey: vote.validator_pubkey.clone(),
        signature: vote.signature.clone(),
        vote: if vote.approved {
            common::ValidatorVote::Approve
        } else {
            common::ValidatorVote::Reject {
                reason: vote.reject_reason.clone().unwrap_or_default(),
            }
        },
        signed_at: chrono::Utc::now(),
        ml_model_version: vote.ml_model_version.clone(),
        analysis_bundles: vote.analysis_bundles.clone(),
        evidence_digest: vote.evidence_digest.clone(),
        deterministic_risk: vote.deterministic_risk.clone(),
        is_mandatory: vote.is_mandatory,
        ..Default::default()
    };

    s.record_package_vote(vote.consensus_subject.clone(), sig);
    // Accepted signed consensus message over REST (WP-3.2).
    crate::liveness::record(&vote.validator_id);

    Json(serde_json::json!({ "status": "accepted" })).into_response()
}
