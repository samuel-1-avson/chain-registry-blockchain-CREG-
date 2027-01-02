use super::*;

#[tokio::test]
async fn equivocation_evidence_is_served_and_verifiable_by_clients() -> anyhow::Result<()> {
    let (state, tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    {
        let mut s = state.write().await;
        s.equivocation = crate::equivocation_monitor::EquivocationMonitor::new(
            true,
            Some(
                tempdir
                    .path()
                    .join(crate::equivocation_monitor::EVIDENCE_DIR),
            ),
        );
        // Two different proposals for the next height, and one validator
        // PREPARE-signing both of them.
        let mut first = common::Block::genesis().header;
        first.height = s.chain.tip_height()? + 1;
        first.prev_hash = s.chain.tip_hash()?;
        first.merkle_root = common::sha256_hex(b"first");
        let mut second = first.clone();
        second.merkle_root = common::sha256_hex(b"second");
        s.observe_proposal_for_equivocation(&first);
        s.observe_proposal_for_equivocation(&second);

        let key = SigningKey::from_bytes(&[7u8; 32]);
        for header in [&first, &second] {
            let block_hash = consensus::slashing_relay::header_hash(header);
            let message = consensus::pbft::pbft_signature_message("prepare", &block_hash);
            let signature = common::BlockSignature {
                validator_id: "validator-1".into(),
                pubkey: hex::encode(key.verifying_key().as_bytes()),
                signature: hex::encode(key.sign(message.as_bytes()).to_bytes()),
                pq_signature: None,
            };
            s.observe_vote_for_equivocation(
                consensus::slashing_relay::VotePhase::Prepare,
                &block_hash,
                &signature,
            );
        }
        assert_eq!(s.equivocation.evidence_count(), 1);
    }

    let app = router(
        state,
        new_event_bus(),
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );
    let response = app
        .clone()
        .oneshot(Request::get("/v1/public/evidence/equivocation").body(Body::empty())?)
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await?)?;
    assert_eq!(body["detection_enabled"], true);
    assert_eq!(body["count"], 1);

    // A client verifies the served evidence without trusting this node.
    let served: consensus::slashing_relay::EquivocationEvidence =
        serde_json::from_value(body["evidence"][0].clone())?;
    served.verify()?;

    let one = app
        .clone()
        .oneshot(
            Request::get(format!(
                "/v1/public/evidence/equivocation/{}",
                served.evidence_id
            ))
            .body(Body::empty())?,
        )
        .await?;
    assert_eq!(one.status(), StatusCode::OK);
    let missing = app
        .oneshot(Request::get("/v1/public/evidence/equivocation/00").body(Body::empty())?)
        .await?;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn exact_configured_checkpoint_bootstraps_pruned_node_and_returns_accepted(
) -> anyhow::Result<()> {
    let (state, tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let tip_hash = state.read().await.chain.tip_hash()?;
    let checkpoint = signed_checkpoint_for_tip(1, tip_hash);
    let mut received_without_configured_witness = checkpoint.clone();
    received_without_configured_witness
        .transition_signatures
        .clear();

    // Model a rebuilt node whose pre-checkpoint authority history was
    // intentionally pruned. The prior validator set must not be required
    // to install the exact independently configured trust root.
    let history_path = tempdir.path().join("validator-set-history.json");
    if history_path.exists() {
        std::fs::remove_file(&history_path)?;
    }
    let app = router(
        state,
        new_event_bus(),
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );
    let response = crate::validator_set_history::with_checkpoint_env_override(
        Some(serde_json::to_string(&checkpoint)?),
        app.oneshot(
            Request::post("/v1/validator/set-transitions")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(
                    &received_without_configured_witness,
                )?))?,
        ),
    )
    .await?;

    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let persisted = crate::validator_set_history::load_checked(tempdir.path())?;
    assert_eq!(persisted.len(), 1);
    let persisted_checkpoint = persisted[0]
        .certificate
        .as_ref()
        .expect("checkpoint certificate is persisted");
    assert_eq!(
        common::validator_snapshot_certificate_hash(persisted_checkpoint),
        common::validator_snapshot_certificate_hash(&checkpoint)
    );
    assert_eq!(
        common::validator_snapshot_witness_hash(persisted_checkpoint),
        common::validator_snapshot_witness_hash(&checkpoint),
        "API ingress must retain and gossip the configured witness, never received alternate bytes"
    );
    Ok(())
}

#[tokio::test]
async fn transition_routes_distinguish_local_corruption_stale_and_bad_checkpoint(
) -> anyhow::Result<()> {
    let (state, tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let app = router(
        state.clone(),
        new_event_bus(),
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );
    let tip_hash = state.read().await.chain.tip_hash()?;
    let history_path = tempdir.path().join("validator-set-history.json");
    std::fs::write(&history_path, b"{malformed-history")?;

    let get_response = app
        .clone()
        .oneshot(Request::get("/v1/validator/set-transitions").body(Body::empty())?)
        .await?;
    assert_eq!(get_response.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let next = transition_request_for_tip(1, tip_hash.clone());
    let post_response = crate::validator_set_history::with_checkpoint_env_override(
        None,
        app.clone().oneshot(
            Request::post("/v1/validator/set-transitions")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&next)?))?,
        ),
    )
    .await?;
    assert_eq!(post_response.status(), StatusCode::INTERNAL_SERVER_ERROR);

    std::fs::remove_file(&history_path)?;
    let stale = transition_request_for_tip(2, tip_hash);
    let stale_response = crate::validator_set_history::with_checkpoint_env_override(
        None,
        app.clone().oneshot(
            Request::post("/v1/validator/set-transitions")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&stale)?))?,
        ),
    )
    .await?;
    assert_eq!(stale_response.status(), StatusCode::CONFLICT);

    let checkpoint_response = crate::validator_set_history::with_checkpoint_env_override(
        Some("{not-json".into()),
        app.oneshot(
            Request::post("/v1/validator/set-transitions")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&stale)?))?,
        ),
    )
    .await?;
    assert_eq!(
        checkpoint_response.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    Ok(())
}

#[tokio::test]
async fn quorum_increase_waits_for_operator_readiness_before_recording() -> anyhow::Result<()> {
    let (state, tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let keys: Vec<_> = (1..=5)
        .map(|seed| SigningKey::from_bytes(&[seed; 32]))
        .collect();
    let next = common::ValidatorSet::new(
        keys.iter()
            .enumerate()
            .map(|(index, key)| common::Validator {
                id: format!("member-{index}"),
                pubkey: hex::encode(key.verifying_key().as_bytes()),
                stake: 100,
                status: "active".into(),
                ..Default::default()
            })
            .collect(),
    );
    let previous = common::ValidatorSet::new(next.validators[..4].to_vec());
    let tip_hash = {
        let mut s = state.write().await;
        // A hybrid-configured chain at a height immediately before activation.
        s.config.vote_v4_activation_height = Some(2);
        s.validator_set_bootstrap = previous.clone();
        s.set_validator_set(previous.clone());
        s.chain.tip_hash()?
    };
    let mut proposal = transition_request_for_tip(1, tip_hash);
    proposal.previous_validator_set_hash = common::canonical_validator_set_hash(&previous);
    proposal.validator_set_hash = common::canonical_validator_set_hash(&next);
    proposal.validators = next;
    let message = common::validator_set_transition_message(&proposal);
    proposal.transition_signatures = previous
        .validators
        .iter()
        .zip(&keys)
        .take(3)
        .map(|(validator, key)| common::ValidatorSetTransitionSignature {
            validator_id: validator.id.clone(),
            validator_pubkey: validator.pubkey.clone(),
            signature: hex::encode(key.sign(message.as_bytes()).to_bytes()),
            pq_signature: None,
        })
        .collect();
    proposal
        .validate_against(&previous, None)
        .map_err(anyhow::Error::msg)?;

    let app = router(
        state.clone(),
        new_event_bus(),
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );
    let response = crate::validator_set_history::with_checkpoint_env_override(
        None,
        app.oneshot(
            Request::post("/v1/validator/set-transitions")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&proposal)?))?,
        ),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(crate::validator_set_history::load_checked(tempdir.path())?.is_empty());
    assert_eq!(state.read().await.validator_set.validators.len(), 4);
    Ok(())
}

#[tokio::test]
async fn transition_post_has_a_one_mibibyte_route_cap() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let app = router(
        state,
        new_event_bus(),
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );
    let response = app
        .oneshot(
            Request::post("/v1/validator/set-transitions")
                .header("content-type", "application/json")
                .body(Body::from(vec![
                    b' ';
                    VALIDATOR_TRANSITION_MAX_BODY_BYTES + 1
                ]))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    Ok(())
}
#[test]
fn single_sig_verifies() {
    let (sk, pk) = make_keypair();
    let req = make_request_with_sigs(vec![], vec![], 0);
    let msg = common::publish_signature_message(&req.id, &req.content_hash, &req.publisher_address);
    let sig = sk.sign(msg.as_bytes());

    let req = PublishRequest {
        publisher_pubkey: pk,
        signature: hex::encode(sig.to_bytes()),
        ..req
    };
    assert!(verify_publish_sig(&req).is_ok());
}

#[test]
fn single_sig_rejects_bad_signature() {
    let (_sk, pk) = make_keypair();
    let req = PublishRequest {
        publisher_pubkey: pk,
        signature: "deadbeef".repeat(8),
        ..make_request_with_sigs(vec![], vec![], 0)
    };
    assert!(verify_publish_sig(&req).is_err());
}

#[test]
fn multisig_2_of_3_verifies() {
    let (sk1, pk1) = make_keypair();
    let (sk2, pk2) = make_keypair();
    let (_sk3, pk3) = make_keypair();

    let publisher_address = "0x1111111111111111111111111111111111111111";

    let msg = common::publish_signature_message(
        &PackageId::new("npm", "test", "1.0.0"),
        &common::sha256_hex(b"test"),
        publisher_address,
    );
    let sig1 = sk1.sign(msg.as_bytes());
    let sig2 = sk2.sign(msg.as_bytes());

    let mut req = make_request_with_sigs(
        vec![pk1.clone(), pk2.clone(), pk3.clone()],
        vec![
            hex::encode(sig1.to_bytes()),
            hex::encode(sig2.to_bytes()),
            String::new(),
        ],
        2,
    );
    req.publisher_address = publisher_address.into();
    assert!(verify_publish_sig(&req).is_ok());
}

#[test]
fn multisig_rejects_insufficient_sigs() {
    let (sk1, pk1) = make_keypair();
    let (_sk2, pk2) = make_keypair();
    let (_sk3, pk3) = make_keypair();

    let publisher_address = "0x1111111111111111111111111111111111111111";

    let msg = common::publish_signature_message(
        &PackageId::new("npm", "test", "1.0.0"),
        &common::sha256_hex(b"test"),
        publisher_address,
    );
    let sig1 = sk1.sign(msg.as_bytes());

    let mut req = make_request_with_sigs(
        vec![pk1.clone(), pk2.clone(), pk3.clone()],
        vec![hex::encode(sig1.to_bytes()), String::new(), String::new()],
        2,
    );
    req.publisher_address = publisher_address.into();
    assert!(verify_publish_sig(&req).is_err());
}

#[test]
fn multisig_3_of_3_verifies() {
    let (sk1, pk1) = make_keypair();
    let (sk2, pk2) = make_keypair();
    let (sk3, pk3) = make_keypair();

    let publisher_address = "0x1111111111111111111111111111111111111111";

    let msg = common::publish_signature_message(
        &PackageId::new("npm", "test", "1.0.0"),
        &common::sha256_hex(b"test"),
        publisher_address,
    );
    let sig1 = sk1.sign(msg.as_bytes());
    let sig2 = sk2.sign(msg.as_bytes());
    let sig3 = sk3.sign(msg.as_bytes());

    let mut req = make_request_with_sigs(
        vec![pk1.clone(), pk2.clone(), pk3.clone()],
        vec![
            hex::encode(sig1.to_bytes()),
            hex::encode(sig2.to_bytes()),
            hex::encode(sig3.to_bytes()),
        ],
        3,
    );
    req.publisher_address = publisher_address.into();
    assert!(verify_publish_sig(&req).is_ok());
}

#[test]
fn multisig_rejects_mismatched_counts() {
    let req = make_request_with_sigs(vec!["aa".into(), "bb".into()], vec!["cc".into()], 2);
    assert!(verify_publish_sig(&req).is_err());
}

#[test]
fn multisig_rejects_duplicate_pubkeys_even_with_duplicate_signatures() {
    let (sk, pk) = make_keypair();
    let req_base = make_request_with_sigs(vec![], vec![], 0);
    let msg = common::publish_signature_message(
        &req_base.id,
        &req_base.content_hash,
        &req_base.publisher_address,
    );
    let sig = hex::encode(sk.sign(msg.as_bytes()).to_bytes());
    let req = PublishRequest {
        publisher_pubkeys: vec![pk.clone(), pk],
        signatures: vec![sig.clone(), sig],
        threshold: 2,
        ..req_base
    };
    assert!(verify_publish_sig(&req).is_err());
}

#[test]
fn validator_identity_registration_accepts_dual_ownership_proofs() {
    let (evm_key, evm_address) = make_evm_keypair();
    let (ed_key, ed_pubkey) = make_keypair();
    let message = validator_identity_registration_message(
        "creg-testnet-1",
        &evm_address,
        "node-1",
        &ed_pubkey,
        "nonce-1",
    );
    let evm_signature = sign_evm_personal_message(&evm_key, &message);
    let ed25519_signature = hex::encode(ed_key.sign(message.as_bytes()).to_bytes());

    assert!(verify_validator_identity_proofs(
        "creg-testnet-1",
        &evm_address,
        "node-1",
        &ed_pubkey,
        "nonce-1",
        &evm_signature,
        &ed25519_signature,
    )
    .is_ok());
}

#[test]
fn validator_identity_registration_rejects_wrong_evm_signer() {
    let (_evm_key, evm_address) = make_evm_keypair();
    let (attacker_key, _) = make_evm_keypair();
    let (ed_key, ed_pubkey) = make_keypair();
    let message = validator_identity_registration_message(
        "creg-testnet-1",
        &evm_address,
        "node-1",
        &ed_pubkey,
        "nonce-1",
    );
    let evm_signature = sign_evm_personal_message(&attacker_key, &message);
    let ed25519_signature = hex::encode(ed_key.sign(message.as_bytes()).to_bytes());

    assert!(verify_validator_identity_proofs(
        "creg-testnet-1",
        &evm_address,
        "node-1",
        &ed_pubkey,
        "nonce-1",
        &evm_signature,
        &ed25519_signature,
    )
    .is_err());
}

#[test]
fn validator_identity_registration_rejects_wrong_ed25519_signer() {
    let (evm_key, evm_address) = make_evm_keypair();
    let (_ed_key, ed_pubkey) = make_keypair();
    let (attacker_ed_key, _) = make_keypair();
    let message = validator_identity_registration_message(
        "creg-testnet-1",
        &evm_address,
        "node-1",
        &ed_pubkey,
        "nonce-1",
    );
    let evm_signature = sign_evm_personal_message(&evm_key, &message);
    let ed25519_signature = hex::encode(attacker_ed_key.sign(message.as_bytes()).to_bytes());

    assert!(verify_validator_identity_proofs(
        "creg-testnet-1",
        &evm_address,
        "node-1",
        &ed_pubkey,
        "nonce-1",
        &evm_signature,
        &ed25519_signature,
    )
    .is_err());
}

#[tokio::test]
async fn rest_register_validator_identity_requires_ownership_proofs() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let chain_id = {
        let s = state.read().await;
        node_chain_id(&s.config)
    };
    let (evm_key, evm_address) = make_evm_keypair();
    let (ed_key, ed_pubkey) = make_keypair();
    let event_bus = new_event_bus();
    let app = router(
        state.clone(),
        event_bus,
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );

    let valid_request =
        identity_proof_request(&chain_id, &evm_key, &evm_address, &ed_key, &ed_pubkey);
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/validators/register")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&valid_request)?))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert!(state
        .read()
        .await
        .validator_registrations
        .contains_key(&evm_address));

    let (attacker_key, _) = make_evm_keypair();
    let invalid_request =
        identity_proof_request(&chain_id, &attacker_key, &evm_address, &ed_key, &ed_pubkey);
    let response = app
        .oneshot(
            Request::post("/v1/validators/register")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&invalid_request)?))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    Ok(())
}

#[tokio::test]
async fn rest_register_validator_identity_binds_a_verified_pq_key() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let chain_id = {
        let s = state.read().await;
        node_chain_id(&s.config)
    };
    let (evm_key, evm_address) = make_evm_keypair();
    let (ed_key, ed_pubkey) = make_keypair();
    let hybrid = common::crypto::SigningKey::hybrid_from_seeds(&ed_key.to_bytes(), &[42; 32]);
    let binding = common::PqKeyBindingV1::sign_with("node-1", chain_id.clone(), &hybrid)?;
    let app = router(
        state.clone(),
        new_event_bus(),
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );
    let post = |body: serde_json::Value| {
        let app = app.clone();
        async move {
            let response = app
                .oneshot(
                    Request::post("/v1/validators/register")
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&body)?))?,
                )
                .await?;
            anyhow::Ok(response.status())
        }
    };
    let stored_pq = || async {
        state
            .read()
            .await
            .validator_registrations
            .get(&evm_address)
            .and_then(|registration| registration.pq_pubkey.clone())
    };
    let classical = identity_proof_request(&chain_id, &evm_key, &evm_address, &ed_key, &ed_pubkey);

    // Half a binding is malformed.
    let mut half = classical.clone();
    half["pq_pubkey"] = serde_json::json!(binding.pq_pubkey);
    assert_eq!(post(half).await?, StatusCode::BAD_REQUEST);

    // A binding signed for another chain is not proof for this one.
    let foreign = common::PqKeyBindingV1::sign_with("node-1", "creg-other-1", &hybrid)?;
    let mut wrong_chain = classical.clone();
    wrong_chain["pq_pubkey"] = serde_json::json!(foreign.pq_pubkey);
    wrong_chain["pq_binding_signature"] = serde_json::json!(foreign.compact_signature());
    assert_eq!(post(wrong_chain).await?, StatusCode::UNAUTHORIZED);
    assert_eq!(stored_pq().await, None);

    let mut bound = classical.clone();
    bound["pq_pubkey"] = serde_json::json!(binding.pq_pubkey);
    bound["pq_binding_signature"] = serde_json::json!(binding.compact_signature());
    assert_eq!(post(bound).await?, StatusCode::ACCEPTED);
    assert_eq!(stored_pq().await, Some(binding.pq_pubkey.clone()));

    // Replaying the classical proof keeps the bound key.
    assert_eq!(post(classical).await?, StatusCode::ACCEPTED);
    assert_eq!(stored_pq().await, Some(binding.pq_pubkey.clone()));

    // Another wallet cannot claim the same ML-DSA-44 key.
    let (other_evm_key, other_evm_address) = make_evm_keypair();
    let (other_ed_key, other_ed_pubkey) = make_keypair();
    let other_hybrid =
        common::crypto::SigningKey::hybrid_from_seeds(&other_ed_key.to_bytes(), &[42; 32]);
    let mut other = identity_proof_request(
        &chain_id,
        &other_evm_key,
        &other_evm_address,
        &other_ed_key,
        &other_ed_pubkey,
    );
    // A distinct node ID, so only the ML-DSA-44 key collides.
    let message = validator_identity_registration_message(
        &chain_id,
        &other_evm_address,
        "node-2",
        &other_ed_pubkey,
        "registration-test-nonce",
    );
    other["node_id"] = serde_json::json!("node-2");
    other["evm_signature"] = serde_json::json!(sign_evm_personal_message(&other_evm_key, &message));
    other["ed25519_signature"] = serde_json::json!(hex::encode(
        other_ed_key.sign(message.as_bytes()).to_bytes()
    ));
    let other_binding = common::PqKeyBindingV1::sign_with("node-2", chain_id, &other_hybrid)?;
    assert_eq!(other_binding.pq_pubkey, binding.pq_pubkey);
    other["pq_pubkey"] = serde_json::json!(other_binding.pq_pubkey);
    other["pq_binding_signature"] = serde_json::json!(other_binding.compact_signature());
    assert_eq!(post(other).await?, StatusCode::CONFLICT);

    Ok(())
}

#[tokio::test]
async fn rest_register_validator_identity_records_a_verified_pq_rotation() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let chain_id = {
        let s = state.read().await;
        node_chain_id(&s.config)
    };
    let (evm_key, evm_address) = make_evm_keypair();
    let (ed_key, ed_pubkey) = make_keypair();
    let current = common::crypto::SigningKey::hybrid_from_seeds(&ed_key.to_bytes(), &[42; 32]);
    let next = common::crypto::SigningKey::hybrid_from_seeds(&ed_key.to_bytes(), &[43; 32]);
    let old_binding = common::PqKeyBindingV1::sign_with("node-1", chain_id.clone(), &current)?;
    let new_binding = common::PqKeyBindingV1::sign_with("node-1", chain_id.clone(), &next)?;
    let rotation =
        common::sign_pq_key_rotation("node-1", &chain_id, &current, &new_binding.pq_pubkey)?;
    let app = router(
        state.clone(),
        new_event_bus(),
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );
    let post = |body: serde_json::Value| {
        let app = app.clone();
        async move {
            let response = app
                .oneshot(
                    Request::post("/v1/validators/register")
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&body)?))?,
                )
                .await?;
            anyhow::Ok(response.status())
        }
    };
    let stored = || async {
        state
            .read()
            .await
            .validator_registrations
            .get(&evm_address)
            .map(|registration| {
                (
                    registration.pq_pubkey.clone(),
                    registration.pq_rotation_from.clone(),
                )
            })
    };
    let classical = identity_proof_request(&chain_id, &evm_key, &evm_address, &ed_key, &ed_pubkey);
    let bound = |binding: &common::PqKeyBindingV1| {
        let mut request = classical.clone();
        request["pq_pubkey"] = serde_json::json!(binding.pq_pubkey);
        request["pq_binding_signature"] = serde_json::json!(binding.compact_signature());
        request
    };
    let rotating = |previous: &str, signature: &str| {
        let mut request = bound(&new_binding);
        request["pq_previous_pubkey"] = serde_json::json!(previous);
        request["pq_rotation_signature"] = serde_json::json!(signature);
        request
    };

    assert_eq!(post(bound(&old_binding)).await?, StatusCode::ACCEPTED);
    assert_eq!(
        stored().await,
        Some((Some(old_binding.pq_pubkey.clone()), None))
    );

    // Half a rotation, or one without the new key's binding, is malformed.
    let mut half = bound(&new_binding);
    half["pq_previous_pubkey"] = serde_json::json!(old_binding.pq_pubkey);
    assert_eq!(post(half).await?, StatusCode::BAD_REQUEST);
    let mut unbound = classical.clone();
    unbound["pq_previous_pubkey"] = serde_json::json!(old_binding.pq_pubkey);
    unbound["pq_rotation_signature"] = serde_json::json!(rotation);
    assert_eq!(post(unbound).await?, StatusCode::BAD_REQUEST);
    // Only the previous key can authorise it: the new key cannot.
    let by_new = common::sign_pq_key_rotation("node-1", &chain_id, &next, &old_binding.pq_pubkey)?;
    assert_eq!(
        post(rotating(&old_binding.pq_pubkey, &by_new)).await?,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        stored().await,
        Some((Some(old_binding.pq_pubkey.clone()), None))
    );

    assert_eq!(
        post(rotating(&old_binding.pq_pubkey, &rotation)).await?,
        StatusCode::ACCEPTED
    );
    let pending = Some((
        Some(new_binding.pq_pubkey.clone()),
        Some(old_binding.pq_pubkey.clone()),
    ));
    assert_eq!(stored().await, pending);

    // Replaying the old key's binding or the classical proof keeps it.
    assert_eq!(post(bound(&old_binding)).await?, StatusCode::ACCEPTED);
    assert_eq!(stored().await, pending);
    assert_eq!(post(classical.clone()).await?, StatusCode::ACCEPTED);
    assert_eq!(stored().await, pending);

    // Stripping the rotation from the gossiped proof does not cancel it.
    assert_eq!(post(bound(&new_binding)).await?, StatusCode::ACCEPTED);
    assert_eq!(stored().await, pending);

    // Binding a third key (which needs that key) replaces the rotation.
    let third = common::crypto::SigningKey::hybrid_from_seeds(&ed_key.to_bytes(), &[44; 32]);
    let third_binding = common::PqKeyBindingV1::sign_with("node-1", chain_id, &third)?;
    assert_eq!(post(bound(&third_binding)).await?, StatusCode::ACCEPTED);
    assert_eq!(stored().await, Some((Some(third_binding.pq_pubkey), None)));
    Ok(())
}

#[tokio::test]
async fn certified_identity_survives_conflicting_registration_and_can_repair_it(
) -> anyhow::Result<()> {
    let (state, _tempdir, _, _, _) = make_test_state(0).await?;
    let (wallet_key, wallet) = make_evm_keypair();
    let (node_key, pubkey) = make_keypair();
    let (wrong_key, wrong_pubkey) = make_keypair();
    let chain_id = {
        let mut state = state.write().await;
        state
            .validator_set_bootstrap
            .validators
            .push(common::Validator {
                id: "node-1".into(),
                eth_address: wallet.clone(),
                pubkey: pubkey.clone(),
                stake: 100,
                status: "active".into(),
                ..Default::default()
            });
        state.validator_registrations.insert(
            wallet.clone(),
            ValidatorRegistrationStatus {
                identity: ValidatorIdentity {
                    evm_address: wallet.clone(),
                    node_id: "another-node".into(),
                    ed25519_pubkey: wrong_pubkey.clone(),
                },
                registered_with_node: true,
                ..Default::default()
            },
        );
        node_chain_id(&state.config)
    };
    let store = AttestationStore::new();
    let report = crate::consensus_admission::build_admission_status_report(
        &state,
        &store,
        Some(&wallet),
        Some("node-1"),
    )
    .await;
    assert_eq!(report.applicants.len(), 1);
    let applicant = &report.applicants[0];
    assert_eq!(applicant.ed25519_pubkey, pubkey);
    assert_eq!(applicant.stake_creg, 100);
    assert!(applicant.certified_member && applicant.registration_conflict);
    assert_eq!(applicant.stage, "activated_awaiting_first_vote");

    let proof = |key, pubkey: &str| {
        serde_json::from_value(identity_proof_request(
            &chain_id,
            &wallet_key,
            &wallet,
            key,
            pubkey,
        ))
    };
    let rejection = apply_validator_registration(&state, &proof(&wrong_key, &wrong_pubkey)?)
        .await
        .expect_err("wrong key must be rejected");
    assert_eq!(rejection.0, StatusCode::CONFLICT);
    assert_eq!(
        state.read().await.validator_registrations[&wallet]
            .identity
            .node_id,
        "another-node"
    );
    let repaired = apply_validator_registration(&state, &proof(&node_key, &pubkey)?)
        .await
        .map_err(|(_, error)| anyhow::anyhow!(error))?;
    assert_eq!(repaired.identity.node_id, "node-1");
    assert_eq!(repaired.identity.ed25519_pubkey, pubkey);
    Ok(())
}

#[tokio::test]
async fn grouped_validator_register_alias_requires_ownership_proofs() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let chain_id = {
        let s = state.read().await;
        node_chain_id(&s.config)
    };
    let (evm_key, evm_address) = make_evm_keypair();
    let (ed_key, ed_pubkey) = make_keypair();
    let event_bus = new_event_bus();
    let app = router(
        state.clone(),
        event_bus,
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );

    let (attacker_key, _) = make_evm_keypair();
    let invalid_request =
        identity_proof_request(&chain_id, &attacker_key, &evm_address, &ed_key, &ed_pubkey);
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/validator/register")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&invalid_request)?))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(!state
        .read()
        .await
        .validator_registrations
        .contains_key(&evm_address));

    let valid_request =
        identity_proof_request(&chain_id, &evm_key, &evm_address, &ed_key, &ed_pubkey);
    let response = app
        .oneshot(
            Request::post("/v1/validator/register")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&valid_request)?))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert!(state
        .read()
        .await
        .validator_registrations
        .contains_key(&evm_address));

    Ok(())
}

#[tokio::test]
async fn public_validator_profile_reports_unavailable_membership_authority() -> anyhow::Result<()> {
    let (state, tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let (_, evm_address) = make_evm_keypair();
    {
        let mut s = state.write().await;
        let validator = common::Validator {
            id: "node-profile".into(),
            alias: "profile".into(),
            pubkey: "aa".repeat(32),
            eth_address: evm_address.clone(),
            stake: 100,
            reputation: 7,
            status: "active".into(),
            ..Default::default()
        };
        s.validator_set.validators.push(validator.clone());
        s.validator_set_bootstrap.validators.push(validator);
    }
    let app = router(
        state.clone(),
        new_event_bus(),
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );
    let available = app
        .clone()
        .oneshot(Request::get(format!("/v1/public/validators/{evm_address}")).body(Body::empty())?)
        .await?;
    assert_eq!(available.status(), StatusCode::OK);
    let available_body = axum::body::to_bytes(available.into_body(), usize::MAX).await?;
    let available_json: serde_json::Value = serde_json::from_slice(&available_body)?;
    assert_eq!(available_json["membership_authority"], "available");
    assert!(available_json["certified_membership"].is_object());

    std::fs::write(
        tempdir.path().join("validator-set-history.json"),
        b"{malformed-history",
    )?;
    let unavailable = app
        .oneshot(Request::get(format!("/v1/public/validators/{evm_address}")).body(Body::empty())?)
        .await?;
    assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = axum::body::to_bytes(unavailable.into_body(), usize::MAX).await?;
    let json: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(json["membership_authority"], "unavailable");
    assert_eq!(json["code"], "membership_authority_unavailable");
    assert_eq!(json["error"], "validator membership authority unavailable");
    Ok(())
}
