use super::*;

#[tokio::test]
async fn rest_submit_package_rejects_unstaked_publishers() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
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
    let (chain_id, staking_contract) = {
        let state = state.read().await;
        (
            state.config.chain_id.clone(),
            state.config.staking_addr.clone(),
        )
    };
    let request = make_signed_request(&chain_id, &staking_contract);
    let canonical = request.id.canonical();

    let response = app
        .oneshot(
            Request::post("/v1/packages")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&request)?))?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let body_text = String::from_utf8(body.to_vec())?;
    assert!(body_text.contains("has no on-chain stake"));
    assert!(!state.read().await.pending_pool.contains(&canonical));

    Ok(())
}

#[tokio::test]
async fn grouped_publisher_packages_alias_uses_admission() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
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
    let (chain_id, staking_contract) = {
        let state = state.read().await;
        (
            state.config.chain_id.clone(),
            state.config.staking_addr.clone(),
        )
    };
    let request = make_signed_request(&chain_id, &staking_contract);
    let canonical = request.id.canonical();

    let response = app
        .oneshot(
            Request::post("/v1/publisher/packages")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&request)?))?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let body_text = String::from_utf8(body.to_vec())?;
    assert!(body_text.contains("has no on-chain stake"));
    assert!(!state.read().await.pending_pool.contains(&canonical));

    Ok(())
}

#[tokio::test]
async fn rest_router_mounts_json_rpc_endpoint() -> anyhow::Result<()> {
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
            Request::post("/rpc")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&serde_json::json!({
                    "jsonrpc": "2.0",
                    "method": "creg_blockNumber",
                    "params": [],
                    "id": 1,
                }))?))?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let body_json: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(body_json["result"], "0x0");
    assert_eq!(body_json["id"], 1);

    Ok(())
}

#[tokio::test]
async fn transparency_latest_event_is_unsigned_and_not_install_eligible() -> anyhow::Result<()> {
    let _env_lock = api_env_lock().lock().await;
    let _log_key = EnvRestore::remove("CREG_TRANSPARENCY_LOG_KEY");
    let _signer_id = EnvRestore::remove("CREG_TRANSPARENCY_LOG_SIGNER_ID");
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    {
        let state = state.read().await;
        state.chain.append_transparency_event(
            "creg-test-log",
            "package-finalized",
            "npm:log-test@1.0.0",
            &common::sha256_hex(b"first payload"),
            "test-fixture",
            "2026-07-14T00:00:00Z",
        )?;
        state.chain.append_transparency_event(
            "creg-test-log",
            "revocation",
            "npm:log-test@1.0.0",
            &common::sha256_hex(b"second payload"),
            "test-fixture",
            "2026-07-14T00:01:00Z",
        )?;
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

    let missing_subject = app
        .clone()
        .oneshot(
            Request::get("/v1/public/transparency/creg-test-log/latest-event")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(missing_subject.status(), StatusCode::BAD_REQUEST);

    let response = app
        .clone()
        .oneshot(
            Request::get(
                "/v1/public/transparency/creg-test-log/latest-event?subject=npm%3Alog-test%401.0.0",
            )
            .body(Body::empty())?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let body_json: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(body_json["install_eligible"], false);
    assert_eq!(body_json["event"]["kind"], "revocation");
    assert_eq!(body_json["event"]["sequence"], 1);
    assert!(body_json["head"]["signature"].is_null());
    assert!(body_json["note"]
        .as_str()
        .unwrap_or("")
        .contains("Unsigned head"));

    let unsigned_signed_head = app
        .oneshot(
            Request::get("/v1/public/transparency/creg-test-log/signed-head").body(Body::empty())?,
        )
        .await?;
    assert_eq!(
        unsigned_signed_head.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    Ok(())
}

#[tokio::test]
async fn transparency_signed_head_requires_log_key_and_verifies() -> anyhow::Result<()> {
    let _env_lock = api_env_lock().lock().await;
    let log_key = SigningKey::from_bytes(&[9u8; 32]);
    let pubkey = hex::encode(log_key.verifying_key().as_bytes());
    let _log_key = EnvRestore::set("CREG_TRANSPARENCY_LOG_KEY", hex::encode(log_key.to_bytes()));
    let _signer_id = EnvRestore::set("CREG_TRANSPARENCY_LOG_SIGNER_ID", "log-operator");
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    {
        let state = state.read().await;
        state.chain.append_transparency_event(
            "creg-test-log",
            "package-finalized",
            "npm:signed-head@1.0.0",
            &common::sha256_hex(b"payload"),
            "test-fixture",
            "2026-08-24T00:00:00Z",
        )?;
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
            Request::get("/v1/public/transparency/creg-test-log/signed-head").body(Body::empty())?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let signed: common::SignedTreeHead = serde_json::from_slice(&body)?;
    common::verify_signed_tree_head(&signed, &pubkey)?;
    assert_eq!(signed.log_signer_id, "log-operator");
    assert_eq!(signed.head.log_id, "creg-test-log");
    Ok(())
}

#[tokio::test]
async fn health_reports_build_provenance_without_changing_existing_fields() -> anyhow::Result<()> {
    let _env_lock = api_env_lock().lock().await;
    let _image_digest = EnvRestore::set("CREG_IMAGE_DIGEST", "sha256:wp14-test");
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
        .oneshot(Request::get("/v1/health").body(Body::empty())?)
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let body: Value = serde_json::from_slice(&body)?;
    // Existing fields keep their shape (WP-1.4 must be additive).
    assert_eq!(body["status"], "ok");
    assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
    assert!(body["node_id"].is_string());
    assert!(body["is_validator"].is_boolean());
    assert!(body["sync"]["lag_blocks"].is_number());
    // New build object.
    assert!(body["build"]["git_revision"].is_string());
    assert!(body["build"]["features"].is_string());
    assert_eq!(body["build"]["release_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(body["build"]["image_digest"], "sha256:wp14-test");
    Ok(())
}

#[tokio::test]
async fn rest_router_mounts_grouped_api_boundary_routes() -> anyhow::Result<()> {
    let _env_lock = api_env_lock().lock().await;
    let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "grouped-boundary-secret");
    let _operator_pubkey = EnvRestore::remove(OPERATOR_PUBKEY_ENV);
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

    let public_health = app
        .clone()
        .oneshot(Request::get("/v1/public/health").body(Body::empty())?)
        .await?;
    assert_eq!(public_health.status(), StatusCode::OK);

    let response = app
        .oneshot(
            Request::get("/v1/operator/api-boundaries")
                .header(OPERATOR_KEY_HEADER, "grouped-boundary-secret")
                .body(Body::empty())?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let body_json: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(body_json["preferred_prefixes"]["public"], "/v1/public");
    assert_eq!(
        body_json["preferred_prefixes"]["publisher"],
        "/v1/publisher"
    );
    assert_eq!(body_json["legacy_aliases"], "enabled");
    assert_eq!(body_json["private_route_auth"]["fail_closed"], true);
    assert!(body_json["routes"]
        .as_array()
        .map(|routes| routes.iter().any(|route| route["path"] == "/v1/internal/*"))
        .unwrap_or(false));

    Ok(())
}

#[tokio::test]
async fn private_api_acl_fails_closed_without_operator_secret() -> anyhow::Result<()> {
    let _env_lock = api_env_lock().lock().await;
    let _api_key = EnvRestore::remove(OPERATOR_API_KEY_ENV);
    let _operator_pubkey = EnvRestore::set(OPERATOR_PUBKEY_ENV, "ab".repeat(32));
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
            Request::get("/v1/operator/api-boundaries")
                .header(OPERATOR_KEY_HEADER, "anything")
                .body(Body::empty())?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let body_text = String::from_utf8(body.to_vec())?;
    assert!(body_text.contains(OPERATOR_API_KEY_ENV));

    Ok(())
}

#[tokio::test]
async fn private_api_acl_protects_operator_and_internal_routes() -> anyhow::Result<()> {
    let _env_lock = api_env_lock().lock().await;
    let _api_key = EnvRestore::set(OPERATOR_API_KEY_ENV, "private-route-secret");
    let _operator_pubkey = EnvRestore::remove(OPERATOR_PUBKEY_ENV);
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

    let missing_operator_auth = app
        .clone()
        .oneshot(Request::get("/v1/operator/pending").body(Body::empty())?)
        .await?;
    assert_eq!(missing_operator_auth.status(), StatusCode::UNAUTHORIZED);

    let wrong_operator_auth = app
        .clone()
        .oneshot(
            Request::get("/v1/operator/pending")
                .header(OPERATOR_KEY_HEADER, "wrong-secret")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(wrong_operator_auth.status(), StatusCode::UNAUTHORIZED);

    let authorized_operator = app
        .clone()
        .oneshot(
            Request::get("/v1/operator/pending")
                .header(OPERATOR_KEY_HEADER, "private-route-secret")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(authorized_operator.status(), StatusCode::OK);

    let missing_internal_auth = app
        .clone()
        .oneshot(
            Request::post("/v1/internal/blocks/announce")
                .header("content-type", "application/json")
                .body(Body::from("{}"))?,
        )
        .await?;
    assert_eq!(missing_internal_auth.status(), StatusCode::UNAUTHORIZED);

    let missing_authority_auth = app
        .clone()
        .oneshot(
            Request::post("/v1/validator/namespace-authority/attest")
                .header("content-type", "application/json")
                .body(Body::from("{}"))?,
        )
        .await?;
    assert_eq!(missing_authority_auth.status(), StatusCode::UNAUTHORIZED);

    let authorized_authority_reaches_handler = app
        .clone()
        .oneshot(
            Request::post("/v1/validator/namespace-authority/attest")
                .header(header::AUTHORIZATION, "Bearer private-route-secret")
                .header("content-type", "application/json")
                .body(Body::from("{}"))?,
        )
        .await?;
    assert_ne!(
        authorized_authority_reaches_handler.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_ne!(
        authorized_authority_reaches_handler.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    let authorized_internal_reaches_handler = app
        .oneshot(
            Request::post("/v1/internal/blocks/announce")
                .header(header::AUTHORIZATION, "Bearer private-route-secret")
                .header("content-type", "application/json")
                .body(Body::from("{}"))?,
        )
        .await?;
    assert_ne!(
        authorized_internal_reaches_handler.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_ne!(
        authorized_internal_reaches_handler.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    Ok(())
}

#[tokio::test]
async fn rest_revoke_package_queues_transaction_via_router_sender() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, tx_receiver) = make_test_state(0).await?;
    state.write().await.config.is_validator = true;
    let (signing_key, publisher_pubkey) = make_keypair();
    let record = ChainRecord {
        id: PackageId::new("npm", "test", "1.0.0"),
        content_hash: common::sha256_hex(b"revocation-payload"),
        ipfs_cid: "bafyrevoketest".into(),
        publisher_pubkey: publisher_pubkey.clone(),
        block_hash: "0xabc123".into(),
        published_at: chrono::Utc::now(),
        status: PackageStatus::Verified,
        ..ChainRecord::default()
    };
    let canonical = record.id.canonical();
    {
        let s = state.read().await;
        s.chain.save_package(&record)?;
    }

    let reason = "malware detected".to_string();
    let signature = hex::encode(
        signing_key
            .sign(format!("{}:revoke:{}", canonical, reason).as_bytes())
            .to_bytes(),
    );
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

    let response = app
        .oneshot(
            Request::post(format!(
                "/v1/packages/{}/revoke",
                urlencoding::encode(&canonical)
            ))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&serde_json::json!({
                "reason": reason.clone(),
                "revoker_pubkey": publisher_pubkey.clone(),
                "signature": signature,
            }))?))?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::OK);
    let queued_tx = tx_receiver
        .lock()
        .await
        .recv()
        .await
        .expect("revoke transaction should be queued");
    match queued_tx {
        Transaction::RevokeV2 {
            request,
            evidence_hash,
            ..
        } => {
            assert_eq!(request.package_canonical, canonical);
            assert_eq!(request.reason, reason);
            assert_eq!(request.revoker_pubkey, publisher_pubkey);
            assert_eq!(evidence_hash, record.content_hash);
        }
        other => panic!("expected revoke transaction, got {:?}", other),
    }

    Ok(())
}

#[tokio::test]
async fn namespace_lifecycle_route_queues_authenticated_transfer() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, tx_receiver) = make_test_state(0).await?;
    let (current, current_pubkey) = make_keypair();
    let (next, next_pubkey) = make_keypair();
    let namespace =
        establish_test_namespace_controller(&state, "lifecycle-route", current_pubkey).await?;
    let now = chrono::Utc::now();
    let event = signed_namespace_lifecycle_event(
        common::NamespaceLifecycleAction::Transfer,
        &namespace,
        &current,
        &next,
        1,
        now,
        now + chrono::Duration::hours(1),
    );
    let app = router(
        state,
        new_event_bus(),
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );

    let mismatched = app
        .clone()
        .oneshot(
            Request::post("/v1/publisher/namespaces/delegate")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&event)?))?,
        )
        .await?;
    assert_eq!(mismatched.status(), StatusCode::BAD_REQUEST);
    assert!(
        tx_receiver.lock().await.try_recv().is_err(),
        "an action submitted to the wrong lifecycle endpoint must not be queued"
    );

    let response = app
        .oneshot(
            Request::post("/v1/publisher/namespaces/transfer")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&event)?))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let queued = tx_receiver
        .lock()
        .await
        .try_recv()
        .expect("transfer should be queued");
    match queued {
        common::Transaction::NamespaceLifecycle(queued) => {
            assert_eq!(queued.namespace, namespace);
            assert_eq!(queued.next_controller_ed25519_pubkey, next_pubkey);
        }
        other => panic!("expected namespace lifecycle transaction, got {other:?}"),
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn namespace_lifecycle_v2_preflight_and_enqueue_exclude_a_chain_writer() -> anyhow::Result<()>
{
    let (state, _tempdir, p2p_handle, tx_sender, tx_receiver) = make_test_state(0).await?;
    let (current, current_pubkey) = make_keypair();
    let (next, _next_pubkey) = make_keypair();
    let genesis_hash = "a".repeat(64);
    {
        let mut state = state.write().await;
        state.config.network_genesis_hash = genesis_hash.clone();
    }
    let namespace =
        establish_test_namespace_controller(&state, "lifecycle-v2-race", current_pubkey).await?;
    let now = chrono::Utc::now().timestamp();
    let event = signed_namespace_lifecycle_event_v2(
        "creg-api-test",
        &genesis_hash,
        &namespace,
        &current,
        &next,
        1,
        now,
        now.saturating_add(3_600),
    );

    let preflight_complete = Arc::new(std::sync::Barrier::new(2));
    let resume = Arc::new(std::sync::Barrier::new(2));
    *NAMESPACE_LIFECYCLE_ADMISSION_TEST_HOOK
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        Some(NamespaceLifecycleAdmissionTestHook {
            namespace: namespace.clone(),
            preflight_complete: Arc::clone(&preflight_complete),
            resume: Arc::clone(&resume),
        });

    let app = router(
        state.clone(),
        new_event_bus(),
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );
    let request = tokio::spawn(async move {
        app.oneshot(
            Request::post("/v1/publisher/namespaces/transfer")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&event)?))?,
        )
        .await
        .map_err(anyhow::Error::from)
    });

    let reached = Arc::clone(&preflight_complete);
    tokio::task::spawn_blocking(move || {
        reached.wait();
    })
    .await?;

    let writer_state = Arc::clone(&state);
    let (writer_started_tx, writer_started_rx) = tokio::sync::oneshot::channel();
    let mut writer = tokio::spawn(async move {
        let _ = writer_started_tx.send(());
        let state = writer_state.write().await;
        let tip_height = state.chain.tip_height()?;
        let parent = state
            .chain
            .get_block_by_height(tip_height)?
            .ok_or_else(|| anyhow::anyhow!("test canonical parent is unavailable"))?;
        let block = common::Block {
            header: common::BlockHeader {
                height: tip_height.saturating_add(1),
                prev_hash: parent.hash(),
                merkle_root: common::merkle_root(&[]),
                proposer_id: "concurrent-chain-writer".into(),
                timestamp: crate::block_time::next_live_timestamp(
                    parent.header.timestamp,
                    chrono::Utc::now(),
                )?,
                validator_set_hash: common::canonical_validator_set_hash(&state.validator_set),
                vrf_output: None,
                vrf_proof: None,
                view_number: 0,
                view_change_certificate: vec![],
                status_root: None,
            },
            transactions: Vec::new(),
            pbft_signatures: Vec::new(),
        };
        state.chain.insert_block(&block)
    });
    writer_started_rx.await?;
    let early_writer_result =
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut writer)
            .await
            .ok();
    let writer_finished_while_preflight_paused = early_writer_result.is_some();

    // Always release the request before asserting, so a regression cannot
    // strand a runtime worker at the test-only barrier.
    let release = Arc::clone(&resume);
    tokio::task::spawn_blocking(move || {
        release.wait();
    })
    .await?;
    let response_result = request.await;
    let writer_result = match early_writer_result {
        Some(result) => result,
        None => writer.await,
    };
    *NAMESPACE_LIFECYCLE_ADMISSION_TEST_HOOK
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;

    let response = response_result??;
    writer_result??;
    assert!(
        !writer_finished_while_preflight_paused,
        "a canonical writer must not advance the chain between lifecycle preflight and enqueue"
    );
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(state.read().await.chain.tip_height()?, 1);
    let queued = state.read().await.chain.finalized_work_for_tracker(99)?;
    assert_eq!(queued.len(), 1);
    assert_eq!(
        queued[0].1, 0,
        "durable work must retain the same tip height used by its preflight"
    );
    assert!(matches!(
        &queued[0].0,
        common::Transaction::NamespaceLifecycleV2(_)
    ));
    assert!(matches!(
        tx_receiver.lock().await.try_recv(),
        Ok(common::Transaction::NamespaceLifecycleV2(_))
    ));
    Ok(())
}

#[tokio::test]
async fn namespace_lifecycle_route_rejects_conflicting_controller_and_replay() -> anyhow::Result<()>
{
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let (controller, controller_pubkey) = make_keypair();
    let (next, _next_pubkey) = make_keypair();
    let namespace =
        establish_test_namespace_controller(&state, "lifecycle-conflict", controller_pubkey)
            .await?;
    let (attacker, _attacker_pubkey) = make_keypair();
    let now = chrono::Utc::now();
    let unauthorized = signed_namespace_lifecycle_event(
        common::NamespaceLifecycleAction::Transfer,
        &namespace,
        &attacker,
        &next,
        1,
        now,
        now + chrono::Duration::hours(1),
    );
    let valid = signed_namespace_lifecycle_event(
        common::NamespaceLifecycleAction::Delegate,
        &namespace,
        &controller,
        &next,
        2,
        now,
        now + chrono::Duration::hours(1),
    );
    let app = router(
        state,
        new_event_bus(),
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );

    let unauthorized_response = app
        .clone()
        .oneshot(
            Request::post("/v1/publisher/namespaces/lifecycle")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&unauthorized)?))?,
        )
        .await?;
    assert_eq!(unauthorized_response.status(), StatusCode::FORBIDDEN);

    let accepted = app
        .clone()
        .oneshot(
            Request::post("/v1/publisher/namespaces/lifecycle")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&valid)?))?,
        )
        .await?;
    assert_eq!(accepted.status(), StatusCode::OK);
    let replay = app
        .oneshot(
            Request::post("/v1/publisher/namespaces/lifecycle")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&valid)?))?,
        )
        .await?;
    assert_eq!(replay.status(), StatusCode::CONFLICT);
    Ok(())
}

#[tokio::test]
async fn namespace_lifecycle_route_rejects_expired_and_unverified_recovery() -> anyhow::Result<()> {
    let (state, _tempdir, p2p_handle, tx_sender, _tx_receiver) = make_test_state(0).await?;
    let (current, current_pubkey) = make_keypair();
    let (next, _next_pubkey) = make_keypair();
    let namespace =
        establish_test_namespace_controller(&state, "lifecycle-expiry", current_pubkey).await?;
    let now = chrono::Utc::now();
    let expired = signed_namespace_lifecycle_event(
        common::NamespaceLifecycleAction::Transfer,
        &namespace,
        &current,
        &next,
        1,
        now - chrono::Duration::hours(2),
        now - chrono::Duration::hours(1),
    );
    let recovery = signed_namespace_lifecycle_event(
        common::NamespaceLifecycleAction::Recover,
        &namespace,
        &current,
        &next,
        2,
        now,
        now + chrono::Duration::hours(1),
    );
    let app = router(
        state,
        new_event_bus(),
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx_sender,
        p2p_handle,
    );

    let expired_response = app
        .clone()
        .oneshot(
            Request::post("/v1/publisher/namespaces/lifecycle")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&expired)?))?,
        )
        .await?;
    assert_eq!(expired_response.status(), StatusCode::BAD_REQUEST);
    let recovery_response = app
        .oneshot(
            Request::post("/v1/publisher/namespaces/lifecycle")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&recovery)?))?,
        )
        .await?;
    assert_eq!(recovery_response.status(), StatusCode::CONFLICT);
    Ok(())
}
