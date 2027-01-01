use super::*;

#[tokio::test]
async fn grpc_submit_package_rejects_unstaked_publishers() -> anyhow::Result<()> {
    let (state, _tempdir, _p2p_handle, _tx_sender, _tx_receiver) = make_test_state(0).await?;
    let service = crate::grpc::server::MyRegistry::new(state.clone());
    let (chain_id, staking_contract) = {
        let state = state.read().await;
        (
            state.config.chain_id.clone(),
            state.config.staking_addr.clone(),
        )
    };
    let publish_req = make_signed_request(&chain_id, &staking_contract);
    let canonical = publish_req.id.canonical();
    let result = service
        .submit_package(GrpcRequest::new(make_submit_request(&publish_req)))
        .await;

    let status = result.expect_err("unstaked publishers must be rejected");
    assert_eq!(status.code(), Code::PermissionDenied);
    assert!(status.message().contains("has no on-chain stake"));
    assert!(!state.read().await.pending_pool.contains(&canonical));

    Ok(())
}

#[tokio::test]
async fn grpc_dual_key_proof_requires_signed_issued_at() -> anyhow::Result<()> {
    let (state, _tempdir, _p2p_handle, _tx_sender, _tx_receiver) = make_test_state(0).await?;
    let service = crate::grpc::server::MyRegistry::new(state.clone());
    let (chain_id, staking_contract) = {
        let state = state.read().await;
        (
            state.config.chain_id.clone(),
            state.config.staking_addr.clone(),
        )
    };
    let publish_req = make_signed_request(&chain_id, &staking_contract);
    let mut grpc_req = make_submit_request(&publish_req);
    grpc_req.publisher_issued_at = 0;

    let status = service
        .submit_package(GrpcRequest::new(grpc_req))
        .await
        .expect_err("a dual-key proof without its signed issued-at must fail closed");
    assert_eq!(status.code(), Code::InvalidArgument);
    assert!(status.message().contains("publisher_issued_at is required"));

    Ok(())
}

#[tokio::test]
async fn rest_receive_vote_preserves_ml_model_version() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let (signing_key, validator_pubkey) = make_keypair();
    let canonical = "npm:test@1.0.0";
    let content_hash = common::sha256_hex(b"vote-payload");
    let ml_model_version = "creg-detect-v2.0.0";

    {
        let mut s = state.write().await;
        s.set_validator_set(common::ValidatorSet::new(vec![validator(
            "node-1",
            &validator_pubkey,
        )]));
    }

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

    let vote = make_vote_message(
        canonical,
        &content_hash,
        "node-1",
        &signing_key,
        &validator_pubkey,
        ml_model_version,
        true,
    );

    let response = app
        .oneshot(
            Request::post("/v1/consensus/vote")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&vote)?))?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::OK);

    let s = state.read().await;
    let stored = s
        .package_round(canonical)
        .and_then(|round| round.signatures().first())
        .expect("vote should be stored");
    assert_eq!(stored.ml_model_version, ml_model_version);

    Ok(())
}

#[tokio::test]
async fn rest_receive_vote_rejects_degraded_scanner_profile() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let (signing_key, validator_pubkey) = make_keypair();
    let canonical = "npm:test@1.0.0";
    let content_hash = common::sha256_hex(b"vote-payload");

    {
        let mut s = state.write().await;
        s.set_validator_set(common::ValidatorSet::new(vec![validator(
            "node-1",
            &validator_pubkey,
        )]));
    }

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

    let vote = make_vote_message(
        canonical,
        &content_hash,
        "node-1",
        &signing_key,
        &validator_pubkey,
        "degraded-no-model",
        true,
    );

    let response = app
        .oneshot(
            Request::post("/v1/consensus/vote")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&vote)?))?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(state.read().await.package_round(canonical).is_none());

    Ok(())
}

#[tokio::test]
async fn rest_receive_vote_replaces_duplicate_validator_entry_in_round() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let (signing_key, validator_pubkey) = make_keypair();
    let canonical = "npm:test@1.0.0";
    let content_hash = common::sha256_hex(b"vote-payload");

    {
        let mut s = state.write().await;
        s.set_validator_set(common::ValidatorSet::new(vec![validator(
            "node-1",
            &validator_pubkey,
        )]));
    }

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

    let approve_vote = make_vote_message(
        canonical,
        &content_hash,
        "node-1",
        &signing_key,
        &validator_pubkey,
        "creg-detect-v1.0.0",
        true,
    );
    let mut reject_vote = make_vote_message(
        canonical,
        &content_hash,
        "node-1",
        &signing_key,
        &validator_pubkey,
        "creg-detect-v2.0.0",
        false,
    );
    reject_vote.reject_reason = Some("malicious".to_string());

    for vote in [approve_vote, reject_vote] {
        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/consensus/vote")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&vote)?))?,
            )
            .await?;

        assert_eq!(response.status(), StatusCode::OK);
    }

    let s = state.read().await;
    let round = s.package_round(canonical).expect("round should exist");
    assert_eq!(round.vote_count(), 1);
    let stored = round.signatures().first().expect("vote should be stored");
    assert_eq!(stored.ml_model_version, "creg-detect-v2.0.0");
    assert!(matches!(
        &stored.vote,
        common::ValidatorVote::Reject { reason } if reason == "malicious"
    ));

    Ok(())
}

/// Once hybrid signatures are active a round is decided from the v4 envelopes
/// and the certificate signatures, so a vote that arrives only over HTTP must
/// keep them, as one from gossipsub does.
#[tokio::test]
async fn rest_receive_vote_keeps_hybrid_vote_parts() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let seed = [21u8; 32];
    let signing_key = SigningKey::from_bytes(&seed);
    let validator_pubkey = hex::encode(signing_key.verifying_key().as_bytes());
    let hybrid_key = common::crypto::SigningKey::hybrid_from_seeds(&seed, &[22u8; 32]);
    let (_, pq_pubkey) = hybrid_key.public_key().hybrid_parts().expect("hybrid key");
    let mut voter = validator("node-1", &validator_pubkey);
    voter.pq_pubkey = Some(hex::encode(pq_pubkey));
    let committee = common::AnalysisCommittee {
        size: 1,
        effective_size: 1,
        members: vec![voter.id.clone()],
        ..Default::default()
    };
    let canonical = "npm:test@1.0.0";
    let content_hash = common::sha256_hex(b"vote-payload");

    state
        .write()
        .await
        .set_validator_set(common::ValidatorSet::new(vec![voter.clone()]));

    let app = router(
        state.clone(),
        new_event_bus(),
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );
    let post_vote = |vote: &crate::gossip::VoteGossip| {
        let request = Request::post("/v1/consensus/vote")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(vote).expect("vote serializes"),
            ))
            .expect("request");
        let app = app.clone();
        async move { app.oneshot(request).await.expect("response").status() }
    };

    // A node that does not know these fields omits them; its vote counts as
    // before.
    let plain = make_vote_message(
        canonical,
        &content_hash,
        "node-1",
        &signing_key,
        &validator_pubkey,
        "creg-detect-v2.0.0",
        true,
    );
    let wire = serde_json::to_value(&plain)?;
    for field in ["vote_v4", "committee_qc_signature", "committee_qc_domain"] {
        assert!(wire.get(field).is_none(), "{field} should be omitted");
    }
    assert_eq!(post_vote(&plain).await, StatusCode::OK);
    {
        let s = state.read().await;
        let round = s.package_round(canonical).expect("round should exist");
        assert_eq!(round.vote_count(), 1);
        assert!(round.v4_votes().is_empty());
        assert_eq!(round.qc_signatures().count(), 0);
    }

    // Parts that name another validator are not stored.
    let mut hybrid = plain.clone();
    add_hybrid_parts(&mut hybrid, &committee, &hybrid_key)?;
    let mut foreign = hybrid.clone();
    foreign.vote_v4.as_mut().expect("envelope").validator_id = "node-2".into();
    foreign
        .committee_qc_signature
        .as_mut()
        .expect("certificate signature")
        .validator_id = "node-2".into();
    assert_eq!(post_vote(&foreign).await, StatusCode::OK);
    {
        let s = state.read().await;
        let round = s.package_round(canonical).expect("round should exist");
        assert!(round.v4_votes().is_empty());
        assert_eq!(round.qc_signatures().count(), 0);
    }

    // The voter's own parts are, and the envelope still verifies.
    assert_eq!(post_vote(&hybrid).await, StatusCode::OK);
    // A Class C hold resends the vote with a quarantine signature.
    let hold_signature = crate::committee_qc::sign_qc(
        &committee,
        common::QUARANTINE_QC_DOMAIN,
        canonical,
        &content_hash,
        &hybrid.evidence_digest,
        "node-1",
        &hybrid_key,
    );
    let mut hold = hybrid.clone();
    hold.committee_qc_signature = Some(hold_signature.clone());
    hold.committee_qc_domain = Some(common::QUARANTINE_QC_DOMAIN.into());
    assert_eq!(post_vote(&hold).await, StatusCode::OK);

    let s = state.read().await;
    let round = s.package_round(canonical).expect("round should exist");
    assert_eq!(round.vote_count(), 1);
    let envelopes = round.v4_votes();
    assert_eq!(envelopes.len(), 1, "the v4 envelope should be stored");
    envelopes[0].verify(&voter, true)?;
    for (domain, signature) in [
        (common::APPROVAL_QC_DOMAIN, hybrid.committee_qc_signature),
        (common::QUARANTINE_QC_DOMAIN, Some(hold_signature)),
    ] {
        let stored = round
            .qc_signatures()
            .find(|entry| entry.domain == domain)
            .unwrap_or_else(|| panic!("no {domain} signature stored"));
        assert_eq!(Some(&stored.signature), signature.as_ref());
        assert_eq!(stored.content_hash, content_hash);
        assert_eq!(stored.evidence_digest, hybrid.evidence_digest);
    }

    Ok(())
}

/// Gossipsub refuses a reject without a reason, so the HTTP copy of the same
/// vote must not count either.
#[tokio::test]
async fn rest_receive_vote_refuses_reject_without_reason() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let (signing_key, validator_pubkey) = make_keypair();
    let canonical = "npm:test@1.0.0";

    state
        .write()
        .await
        .set_validator_set(common::ValidatorSet::new(vec![validator(
            "node-1",
            &validator_pubkey,
        )]));

    let app = router(
        state.clone(),
        new_event_bus(),
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );

    for reason in [None, Some(""), Some("  ")] {
        let mut vote = make_vote_message(
            canonical,
            &common::sha256_hex(b"vote-payload"),
            "node-1",
            &signing_key,
            &validator_pubkey,
            "creg-detect-v2.0.0",
            false,
        );
        vote.reject_reason = reason.map(String::from);
        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/consensus/vote")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&vote)?))?,
            )
            .await?;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{reason:?}");
        assert!(state.read().await.package_round(canonical).is_none());
    }

    Ok(())
}

/// The OpenAPI schemas are written by hand, so check them against the JSON a
/// node sends.
#[test]
fn openapi_documents_every_vote_field() -> anyhow::Result<()> {
    let seed = [21u8; 32];
    let signing_key = SigningKey::from_bytes(&seed);
    let mut vote = make_vote_message(
        "npm:test@1.0.0",
        &common::sha256_hex(b"vote-payload"),
        "node-1",
        &signing_key,
        &hex::encode(signing_key.verifying_key().as_bytes()),
        "creg-detect-v2.0.0",
        false,
    );
    vote.reject_reason = Some("malicious".into());
    add_hybrid_parts(
        &mut vote,
        &common::AnalysisCommittee::default(),
        &common::crypto::SigningKey::hybrid_from_seeds(&seed, &[22u8; 32]),
    )?;
    vote.committee_qc_domain = Some(common::QUARANTINE_QC_DOMAIN.into());
    vote.vote_v4.as_mut().expect("envelope").semantic_vote = Some(common::SemanticVoteV4 {
        disposition: common::SemanticDispositionV4::QuarantineReview,
        model_family: "family".into(),
        finding_digests: Vec::new(),
    });
    let sent = serde_json::to_value(&vote)?;

    let spec = serde_json::to_value(ApiDoc::openapi())?;
    let body = &spec["paths"]["/v1/consensus/vote"]["post"]["requestBody"];
    assert_eq!(
        body["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/VoteGossip"
    );
    for (schema, json) in [
        ("VoteGossip", &sent),
        ("QcSignatureV1", &sent["committee_qc_signature"]),
        ("VoteV4Envelope", &sent["vote_v4"]),
        ("SemanticVoteV4", &sent["vote_v4"]["semantic_vote"]),
    ] {
        let schema_json = &spec["components"]["schemas"][schema];
        for field in json.as_object().expect("object").keys() {
            assert!(
                schema_json["properties"][field].is_object(),
                "{schema}.{field} is not documented"
            );
        }
    }
    let required = spec["components"]["schemas"]["VoteGossip"]["required"]
        .as_array()
        .expect("required fields");
    for optional in ["vote_v4", "committee_qc_signature", "committee_qc_domain"] {
        assert!(!required.contains(&optional.into()), "{optional}");
    }

    Ok(())
}

#[tokio::test]
async fn consensus_state_exposes_vote_metadata() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let (_signing_key, validator_pubkey) = make_keypair();
    let bundles = test_analysis_bundles();
    let deterministic_risk = test_deterministic_risk();
    let canonical = "npm:test@1.0.0";

    {
        let mut s = state.write().await;
        s.set_validator_set(common::ValidatorSet::new(vec![validator(
            "node-1",
            &validator_pubkey,
        )]));
        s.record_package_vote(
            canonical,
            common::ValidatorSignature {
                validator_id: "node-1".into(),
                validator_pubkey,
                signature: "vote-sig".into(),
                vote: common::ValidatorVote::Approve,
                signed_at: chrono::Utc::now(),
                ml_model_version: "creg-detect-v1.0.0".into(),
                analysis_bundles: bundles.clone(),
                evidence_digest: "evidence-digest-1".into(),
                deterministic_risk: deterministic_risk.clone(),
                is_mandatory: true,
                ..Default::default()
            },
        );
    }

    let event_bus = new_event_bus();
    let app = router(
        state,
        event_bus,
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );

    let response = app
        .oneshot(Request::get("/v1/consensus/state").body(Body::empty())?)
        .await?;

    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let body_json: serde_json::Value = serde_json::from_slice(&body)?;
    let round = &body_json["active_rounds"][0];

    assert_eq!(round["consensus_subject"], canonical);
    assert_eq!(
        round["votes"][0]["analysis_bundles"]["policy_bundle_id"],
        bundles.policy_bundle_id
    );
    assert_eq!(round["votes"][0]["evidence_digest"], "evidence-digest-1");
    assert_eq!(
        round["votes"][0]["deterministic_risk"]["disposition"],
        deterministic_risk.disposition
    );

    Ok(())
}

#[tokio::test]
async fn get_package_exposes_deterministic_risk_and_bundle_metadata() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let (_signing_key, publisher_pubkey) = make_keypair();
    let bundles = test_analysis_bundles();
    let deterministic_risk = test_deterministic_risk();
    let record = ChainRecord {
        id: PackageId::new("npm", "test", "1.0.0"),
        content_hash: common::sha256_hex(b"package-detail"),
        ipfs_cid: "bafydetailmetadata".into(),
        publisher_pubkey,
        block_hash: "0xabc123".into(),
        published_at: chrono::Utc::now(),
        status: PackageStatus::Verified,
        analysis_bundles: bundles.clone(),
        evidence_digest: "detail-evidence-digest".into(),
        deterministic_risk: deterministic_risk.clone(),
        ..ChainRecord::default()
    };
    let canonical = record.id.canonical();

    {
        let s = state.read().await;
        s.chain.save_package(&record)?;
    }

    let event_bus = new_event_bus();
    let app = router(
        state,
        event_bus,
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );

    let response = app
        .oneshot(
            Request::get(format!("/v1/packages/{}", urlencoding::encode(&canonical)))
                .body(Body::empty())?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let body_json: serde_json::Value = serde_json::from_slice(&body)?;

    assert_eq!(
        body_json["analysis_bundles"]["policy_bundle_id"],
        bundles.policy_bundle_id
    );
    assert_eq!(body_json["evidence_digest"], "detail-evidence-digest");
    assert_eq!(
        body_json["deterministic_risk"]["band"],
        deterministic_risk.band
    );
    assert_eq!(
        body_json["deterministic_risk"]["disposition"],
        deterministic_risk.disposition
    );
    assert_eq!(body_json["status"], "verified");
    assert_eq!(body_json["evidence_phase"], "quorum-reached");
    assert_eq!(body_json["block_phase"], "committed");
    assert_eq!(body_json["chain_status"], "verified");
    assert!(body_json.get("quarantine_reason").is_none());

    Ok(())
}

/// ECA-07: a quarantined record must be reported as `quarantined` (with
/// its reason and deadline), never as the break-glass-installable
/// `pending`.
#[tokio::test]
async fn get_package_reports_quarantine_not_pending() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let (_signing_key, publisher_pubkey) = make_keypair();
    let record = ChainRecord {
        id: PackageId::new("npm", "held", "1.0.0"),
        content_hash: common::sha256_hex(b"held-package"),
        ipfs_cid: "bafyheldpackage".into(),
        publisher_pubkey,
        block_hash: "0xdef456".into(),
        published_at: chrono::Utc::now(),
        status: PackageStatus::Quarantined {
            reason: "class C committee hold".into(),
            expires_at_unix: 1_900_000_000,
        },
        ..ChainRecord::default()
    };
    let canonical = record.id.canonical();
    state.read().await.chain.save_package(&record)?;

    let app = router(
        state,
        new_event_bus(),
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );

    for path in [
        format!("/v1/packages/{}", urlencoding::encode(&canonical)),
        format!("/v1/public/packages/{}", urlencoding::encode(&canonical)),
    ] {
        let response = app
            .clone()
            .oneshot(Request::get(&path).body(Body::empty())?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let body = to_bytes(response.into_body(), usize::MAX).await?;
        let body_json: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(body_json["status"], "quarantined", "{path}");
        assert_eq!(body_json["quarantine_reason"], "class C committee hold");
        assert_eq!(body_json["quarantine_expires_at_unix"], 1_900_000_000);
    }
    Ok(())
}

#[tokio::test]
async fn get_package_pending_with_quorum_exposes_pipeline_stages() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let (_signing_key, validator_pubkey) = make_keypair();
    let req = make_request_with_sigs(vec![], vec![], 0);
    let canonical = req.id.canonical();

    {
        let mut s = state.write().await;
        s.set_validator_set(common::ValidatorSet::new(vec![validator(
            "node-1",
            &validator_pubkey,
        )]));
        s.pending_pool.insert(req);
        s.record_package_vote(
            &canonical,
            common::ValidatorSignature {
                validator_id: "node-1".into(),
                validator_pubkey,
                signature: "vote-sig".into(),
                vote: common::ValidatorVote::Approve,
                signed_at: chrono::Utc::now(),
                ml_model_version: "creg-detect-v1.0.0".into(),
                analysis_bundles: test_analysis_bundles(),
                evidence_digest: "evidence-digest-1".into(),
                deterministic_risk: test_deterministic_risk(),
                is_mandatory: true,
                ..Default::default()
            },
        );
    }

    let event_bus = new_event_bus();
    let app = router(
        state,
        event_bus,
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );

    let response = app
        .oneshot(
            Request::get(format!(
                "/v1/public/packages/{}",
                urlencoding::encode(&canonical)
            ))
            .body(Body::empty())?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let body_json: serde_json::Value = serde_json::from_slice(&body)?;

    assert_eq!(body_json["status"], "pending");
    assert_eq!(body_json["evidence_phase"], "quorum-reached");
    assert_eq!(body_json["block_phase"], "queued");
    assert_eq!(body_json["chain_status"], "pending");

    Ok(())
}

#[tokio::test]
async fn cors_defaults_block_cross_origin_preflight() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let event_bus = new_event_bus();
    let app = router(
        state,
        event_bus,
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/v1/packages")
                .header(header::ORIGIN, "http://localhost:4173")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "content-type")
                .body(Body::empty())?,
        )
        .await?;

    assert!(
        response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none(),
        "default policy should not emit allow-origin for cross-origin requests"
    );

    Ok(())
}

#[tokio::test]
async fn cors_allows_configured_origin_and_credentials() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let event_bus = new_event_bus();
    let cors = crate::config::CorsConfig {
        allowed_origins: vec!["http://localhost:4173".into()],
        allowed_methods: vec![
            "GET".into(),
            "POST".into(),
            "DELETE".into(),
            "OPTIONS".into(),
        ],
        allow_credentials: true,
    };
    let app = router(
        state,
        event_bus,
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        cors,
        tx_sender,
        p2p_handle,
    );

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/v1/packages")
                .header(header::ORIGIN, "http://localhost:4173")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "content-type")
                .body(Body::empty())?,
        )
        .await?;

    assert_eq!(
        response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|value| value.to_str().ok()),
        Some("http://localhost:4173")
    );
    assert_eq!(
        response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .and_then(|value| value.to_str().ok()),
        Some("true")
    );

    Ok(())
}

#[tokio::test]
async fn governance_proposals_unconfigured_returns_200_empty_not_501() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    {
        let mut s = state.write().await;
        s.config.eth_rpc_url.clear();
        s.config.governance_addr.clear();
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
        .oneshot(Request::get("/v1/public/governance/proposals").body(Body::empty())?)
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let body_json: Value = serde_json::from_slice(&body)?;
    assert_eq!(body_json["source"], "unconfigured");
    assert_eq!(body_json["total"], 0);
    assert_eq!(body_json["proposals"].as_array().map(|a| a.len()), Some(0));
    Ok(())
}

#[tokio::test]
async fn governance_proposals_l1_error_returns_503_not_501() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    {
        let mut s = state.write().await;
        s.config.eth_rpc_url = "http://127.0.0.1:1".into();
        s.config.governance_addr = "0x1111111111111111111111111111111111111111".into();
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
        .oneshot(Request::get("/v1/governance/proposals?limit=5").body(Body::empty())?)
        .await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let body_json: Value = serde_json::from_slice(&body)?;
    assert_eq!(body_json["error"], "governance_l1_unavailable");
    assert_eq!(body_json["proposals"].as_array().map(|a| a.len()), Some(0));
    Ok(())
}

// Anvil account #0 — valid secp256k1 material for signer-parse tests only.
pub(super) const TEST_GOVERNANCE_KEY: &str =
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const GOVERNANCE_SUBMIT_BODY: &str = r#"{"target":"0x1111111111111111111111111111111111111111","calldata":"0x","description":"test proposal"}"#;

pub(super) async fn governance_write_app(
    state: SharedState,
    p2p_handle: crate::p2p::P2PHandle,
    tx_sender: FinalizedTxSender,
) -> axum::Router {
    router(
        state,
        new_event_bus(),
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    )
}

#[tokio::test]
async fn governance_writes_reject_missing_and_wrong_operator_credentials() -> anyhow::Result<()> {
    let _env_lock = api_env_lock().lock().await;
    let _backend = EnvRestore::remove("CREG_SECRETS_BACKEND");
    let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "gov-write-secret");
    let _gov_key = EnvRestore::set(
        crate::governance_api::GOVERNANCE_KEY_ENV,
        TEST_GOVERNANCE_KEY,
    );
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    {
        let mut s = state.write().await;
        s.config.eth_rpc_url = "http://127.0.0.1:1".into();
        s.config.governance_addr = "0x1111111111111111111111111111111111111111".into();
    }
    let app = governance_write_app(state, p2p_handle, tx_sender).await;

    let missing = app
        .clone()
        .oneshot(
            Request::post("/v1/operator/governance/proposals")
                .header("content-type", "application/json")
                .body(Body::from(GOVERNANCE_SUBMIT_BODY))?,
        )
        .await?;
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

    let wrong_header = app
        .clone()
        .oneshot(
            Request::post("/v1/operator/governance/proposals")
                .header(OPERATOR_KEY_HEADER, "wrong-secret")
                .header("content-type", "application/json")
                .body(Body::from(GOVERNANCE_SUBMIT_BODY))?,
        )
        .await?;
    assert_eq!(wrong_header.status(), StatusCode::UNAUTHORIZED);

    let prefix_secret = app
        .clone()
        .oneshot(
            Request::post("/v1/operator/governance/proposals/0/vote")
                .header(OPERATOR_KEY_HEADER, "gov-write-secret-extra")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"approve":true}"#))?,
        )
        .await?;
    assert_eq!(prefix_secret.status(), StatusCode::UNAUTHORIZED);

    let wrong_bearer = app
        .clone()
        .oneshot(
            Request::post("/v1/operator/governance/proposals/1/execute")
                .header(header::AUTHORIZATION, "Bearer wrong-secret")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(wrong_bearer.status(), StatusCode::UNAUTHORIZED);

    Ok(())
}

#[tokio::test]
async fn governance_writes_fail_closed_without_operator_secret() -> anyhow::Result<()> {
    let _env_lock = api_env_lock().lock().await;
    let _api_key = EnvRestore::remove(OPERATOR_API_KEY_ENV);
    let _gov_key = EnvRestore::set(
        crate::governance_api::GOVERNANCE_KEY_ENV,
        TEST_GOVERNANCE_KEY,
    );
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let app = governance_write_app(state, p2p_handle, tx_sender).await;

    let response = app
        .oneshot(
            Request::post("/v1/operator/governance/proposals")
                .header(OPERATOR_KEY_HEADER, "anything")
                .header("content-type", "application/json")
                .body(Body::from(GOVERNANCE_SUBMIT_BODY))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let body_text = String::from_utf8(body.to_vec())?;
    assert!(body_text.contains(OPERATOR_API_KEY_ENV));
    Ok(())
}

#[tokio::test]
async fn public_and_legacy_governance_paths_do_not_accept_writes() -> anyhow::Result<()> {
    let _env_lock = api_env_lock().lock().await;
    let _backend = EnvRestore::remove("CREG_SECRETS_BACKEND");
    let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "gov-write-secret");
    let _gov_key = EnvRestore::set(
        crate::governance_api::GOVERNANCE_KEY_ENV,
        TEST_GOVERNANCE_KEY,
    );
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let app = governance_write_app(state, p2p_handle, tx_sender).await;

    for path in [
        "/v1/public/governance/proposals",
        "/v1/governance/proposals",
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::post(path)
                    .header(OPERATOR_KEY_HEADER, "gov-write-secret")
                    .header("content-type", "application/json")
                    .body(Body::from(GOVERNANCE_SUBMIT_BODY))?,
            )
            .await?;
        assert_eq!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{path} must not accept POST"
        );
    }

    let public_get = app
        .oneshot(Request::get("/v1/public/governance/proposals").body(Body::empty())?)
        .await?;
    assert_ne!(public_get.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn governance_writes_do_not_use_bridge_key_and_require_dedicated_signer() -> anyhow::Result<()>
{
    let _env_lock = api_env_lock().lock().await;
    let _backend = EnvRestore::remove("CREG_SECRETS_BACKEND");
    let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "gov-write-secret");
    let _gov_key = EnvRestore::remove(crate::governance_api::GOVERNANCE_KEY_ENV);
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    {
        let mut s = state.write().await;
        s.config.bridge_privkey = Some(TEST_GOVERNANCE_KEY.into());
        s.config.eth_rpc_url = "http://127.0.0.1:1".into();
        s.config.governance_addr = "0x1111111111111111111111111111111111111111".into();
    }
    let app = governance_write_app(state, p2p_handle, tx_sender).await;

    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/operator/governance/proposals")
                .header(OPERATOR_KEY_HEADER, "gov-write-secret")
                .header("content-type", "application/json")
                .body(Body::from(GOVERNANCE_SUBMIT_BODY))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let body_json: Value = serde_json::from_slice(&body)?;
    assert_eq!(body_json["error"], "governance_signer_unconfigured");
    let message = body_json["message"].as_str().unwrap_or_default();
    assert!(message.contains(crate::governance_api::GOVERNANCE_KEY_ENV));
    assert!(message.contains("CREG_BRIDGE_KEY"));

    let malformed = {
        let _bad_key = EnvRestore::set(crate::governance_api::GOVERNANCE_KEY_ENV, "deadbeef");
        app.oneshot(
            Request::post("/v1/operator/governance/proposals/3/vote")
                .header(header::AUTHORIZATION, "Bearer gov-write-secret")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"approve":false}"#))?,
        )
        .await?
    };
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);
    let malformed_body = to_bytes(malformed.into_body(), usize::MAX).await?;
    let malformed_json: Value = serde_json::from_slice(&malformed_body)?;
    assert_eq!(malformed_json["error"], "invalid_governance_key");
    Ok(())
}

#[tokio::test]
async fn authorized_governance_writes_reach_l1_and_do_not_look_unauthenticated(
) -> anyhow::Result<()> {
    let _env_lock = api_env_lock().lock().await;
    let _backend = EnvRestore::remove("CREG_SECRETS_BACKEND");
    let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "gov-write-secret");
    let _gov_key = EnvRestore::set(
        crate::governance_api::GOVERNANCE_KEY_ENV,
        TEST_GOVERNANCE_KEY,
    );
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    {
        let mut s = state.write().await;
        s.config.eth_rpc_url = "http://127.0.0.1:1".into();
        s.config.governance_addr = "0x1111111111111111111111111111111111111111".into();
    }
    let app = governance_write_app(state, p2p_handle, tx_sender).await;

    let submit = app
        .clone()
        .oneshot(
            Request::post("/v1/operator/governance/proposals")
                .header(OPERATOR_KEY_HEADER, "gov-write-secret")
                .header("content-type", "application/json")
                .body(Body::from(GOVERNANCE_SUBMIT_BODY))?,
        )
        .await?;
    assert_eq!(submit.status(), StatusCode::SERVICE_UNAVAILABLE);
    let submit_json: Value =
        serde_json::from_slice(&to_bytes(submit.into_body(), usize::MAX).await?)?;
    assert_eq!(submit_json["error"], "governance_l1_unavailable");

    let vote = app
        .clone()
        .oneshot(
            Request::post("/v1/operator/governance/proposals/0/vote")
                .header(header::AUTHORIZATION, "Bearer gov-write-secret")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"approve":true}"#))?,
        )
        .await?;
    assert_eq!(vote.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_ne!(vote.status(), StatusCode::UNAUTHORIZED);

    let execute = app
        .oneshot(
            Request::post("/v1/operator/governance/proposals/0/execute")
                .header(OPERATOR_KEY_HEADER, "gov-write-secret")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(execute.status(), StatusCode::SERVICE_UNAVAILABLE);
    let execute_json: Value =
        serde_json::from_slice(&to_bytes(execute.into_body(), usize::MAX).await?)?;
    assert_eq!(execute_json["error"], "governance_l1_unavailable");
    Ok(())
}

#[tokio::test]
async fn governance_submit_rejects_invalid_payload_after_auth() -> anyhow::Result<()> {
    let _env_lock = api_env_lock().lock().await;
    let _backend = EnvRestore::remove("CREG_SECRETS_BACKEND");
    let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "gov-write-secret");
    let _gov_key = EnvRestore::set(
        crate::governance_api::GOVERNANCE_KEY_ENV,
        TEST_GOVERNANCE_KEY,
    );
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let app = governance_write_app(state, p2p_handle, tx_sender).await;

    let zero_target = app
        .oneshot(
            Request::post("/v1/operator/governance/proposals")
                .header(OPERATOR_KEY_HEADER, "gov-write-secret")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"target":"0x0000000000000000000000000000000000000000","description":"x"}"#,
                ))?,
        )
        .await?;
    assert_eq!(zero_target.status(), StatusCode::BAD_REQUEST);
    let body_json: Value =
        serde_json::from_slice(&to_bytes(zero_target.into_body(), usize::MAX).await?)?;
    assert_eq!(body_json["error"], "invalid_governance_proposal");
    Ok(())
}

#[tokio::test]
async fn unauthenticated_delete_registration_is_rejected_and_preserves_validator_set(
) -> anyhow::Result<()> {
    let _env_lock = api_env_lock().lock().await;
    let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "reg-admin-secret");
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let evm = "0x1111111111111111111111111111111111111111";
    {
        let mut s = state.write().await;
        s.validator_set.validators.push(common::Validator {
            id: "val-1".into(),
            pubkey: "aa".repeat(32),
            eth_address: evm.into(),
            status: "online".into(),
            ..Default::default()
        });
        s.validator_registrations.insert(
            evm.into(),
            ValidatorRegistrationStatus {
                alias: "val-1".into(),
                identity: ValidatorIdentity {
                    evm_address: evm.into(),
                    node_id: "val-1".into(),
                    ed25519_pubkey: "aa".repeat(32),
                },
                registered_with_node: true,
                applied_on_chain: true,
                governance_approved: true,
                admitted_to_consensus: true,
                active: true,
                staking_state: "active".into(),
                status: "active".into(),
                stake: 100,
                reputation: 100,
                ..Default::default()
            },
        );
    }

    let app = router(
        Arc::clone(&state),
        new_event_bus(),
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );

    for path in [
        format!("/v1/validator/registrations/{evm}"),
        format!("/v1/validators/registrations/{evm}"),
    ] {
        let unauth = app
            .clone()
            .oneshot(Request::delete(&path).body(Body::empty())?)
            .await?;
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(state.read().await.validator_set.validators.len(), 1);
    assert_eq!(state.read().await.validator_registrations.len(), 1);

    let authed = app
        .oneshot(
            Request::delete(format!("/v1/validator/registrations/{evm}"))
                .header(OPERATOR_KEY_HEADER, "reg-admin-secret")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(authed.status(), StatusCode::OK);
    assert!(state.read().await.validator_registrations.is_empty());
    assert_eq!(
        state.read().await.validator_set.validators.len(),
        1,
        "registration deletion must not directly mutate consensus validator_set"
    );
    Ok(())
}

#[tokio::test]
async fn public_validator_protects_metrics_docs_and_caps_rpc_body() -> anyhow::Result<()> {
    let _env_lock = api_env_lock().lock().await;
    let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "metrics-secret");
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    state.write().await.config.expose_public_metrics_docs = false;

    let app = router(
        state,
        new_event_bus(),
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );

    let unauth_metrics = app
        .clone()
        .oneshot(Request::get("/metrics").body(Body::empty())?)
        .await?;
    assert_eq!(unauth_metrics.status(), StatusCode::UNAUTHORIZED);

    let authed_metrics = app
        .clone()
        .oneshot(
            Request::get("/metrics")
                .header(OPERATOR_KEY_HEADER, "metrics-secret")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(authed_metrics.status(), StatusCode::OK);

    let unauth_docs = app
        .clone()
        .oneshot(Request::get("/v1/openapi.json").body(Body::empty())?)
        .await?;
    assert_eq!(unauth_docs.status(), StatusCode::UNAUTHORIZED);

    let oversized_rpc = app
        .oneshot(
            Request::post("/rpc")
                .header("content-type", "application/json")
                .body(Body::from(vec![b' '; SMALL_MUTATING_BODY_BYTES + 1]))?,
        )
        .await?;
    assert_eq!(oversized_rpc.status(), StatusCode::PAYLOAD_TOO_LARGE);

    assert!(constant_time_eq("secret-1", "secret-1"));
    assert!(!constant_time_eq("secret-1", "secret-2"));
    assert!(!constant_time_eq("short", "longer-secret"));
    Ok(())
}

/// ECA-39: a contended state lock while the router is built must not
/// expose `/metrics` and the API docs publicly.
#[tokio::test]
async fn contended_state_lock_keeps_metrics_docs_private() -> anyhow::Result<()> {
    let _env_lock = api_env_lock().lock().await;
    let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "metrics-secret");
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    state.write().await.config.expose_public_metrics_docs = true;

    let app = {
        let _held = state.write().await;
        router(
            Arc::clone(&state),
            new_event_bus(),
            RateLimiter::new(RateLimitConfig::default()),
            AttestationStore::new(),
            crate::config::CorsConfig::default(),
            tx_sender,
            p2p_handle,
        )
    };

    let unauth_metrics = app
        .clone()
        .oneshot(Request::get("/metrics").body(Body::empty())?)
        .await?;
    assert_eq!(unauth_metrics.status(), StatusCode::UNAUTHORIZED);
    let unauth_docs = app
        .oneshot(Request::get("/v1/openapi.json").body(Body::empty())?)
        .await?;
    assert_eq!(unauth_docs.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}
