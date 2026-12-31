//! Public read endpoints: certified membership and whole-chain lookups.
use super::*;

const VALIDATOR_ID: &str = "node-reads";
const OLD_ADDRESS: &str = "0x00000000000000000000000000000000000000aa";

fn member(evm_address: &str) -> common::Validator {
    common::Validator {
        id: VALIDATOR_ID.into(),
        alias: "reads".into(),
        pubkey: "ab".repeat(32),
        eth_address: evm_address.into(),
        stake: 100,
        reputation: 7,
        status: "active".into(),
        ..Default::default()
    }
}

fn app_with(state: &SharedState, p2p: P2PHandle, tx: FinalizedTxSender) -> Router {
    router(
        state.clone(),
        new_event_bus(),
        RateLimiter::new(RateLimitConfig::default()),
        AttestationStore::new(),
        crate::config::CorsConfig::default(),
        tx,
        p2p,
    )
}

async fn get_json(app: &Router, uri: &str) -> anyhow::Result<(StatusCode, Value)> {
    let response = app
        .clone()
        .oneshot(Request::get(uri).body(Body::empty())?)
        .await?;
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    Ok((status, serde_json::from_slice(&body)?))
}

fn publish(name: &str) -> Transaction {
    Transaction::Publish(ChainRecord {
        id: PackageId::new("npm", name, "1.0.0"),
        content_hash: common::sha256_hex(name.as_bytes()),
        publisher_pubkey: "publisher".into(),
        published_at: chrono::Utc::now(),
        status: PackageStatus::Verified,
        ..Default::default()
    })
}

/// Append one block per entry on top of the tip, one second apart.
fn append_blocks(
    chain: &crate::chain_store::ChainStore,
    blocks: impl IntoIterator<Item = (&'static str, Vec<Transaction>)>,
) -> anyhow::Result<()> {
    let tip = chain.tip_height()?;
    let mut parent = chain
        .get_block_by_height(tip)?
        .ok_or_else(|| anyhow::anyhow!("tip block is missing"))?;
    for (proposer, transactions) in blocks {
        let block = common::Block {
            header: common::BlockHeader {
                height: parent.header.height + 1,
                prev_hash: parent.hash(),
                merkle_root: common::merkle_root(&transactions),
                proposer_id: proposer.into(),
                timestamp: parent.header.timestamp + chrono::Duration::seconds(1),
                validator_set_hash: "test".into(),
                vrf_output: None,
                vrf_proof: None,
                view_number: 0,
                view_change_certificate: vec![],
                status_root: None,
            },
            transactions,
            pbft_signatures: vec![],
        };
        chain.insert_block(&block)?;
        parent = block;
    }
    Ok(())
}

#[tokio::test]
async fn an_uncertified_runtime_member_is_not_reported_as_active() -> anyhow::Result<()> {
    let (state, _tempdir, p2p, tx, _rx) = make_test_state(0).await?;
    let (_, registered) = make_evm_keypair();
    let (_, unregistered) = make_evm_keypair();
    {
        let mut s = state.write().await;
        // In this node's runtime set only: the certified set does not have them.
        s.validator_set.validators.push(member(&registered));
        s.validator_set.validators.push(common::Validator {
            id: "node-other".into(),
            ..member(&unregistered)
        });
        s.validator_registrations.insert(
            registered.clone(),
            ValidatorRegistrationStatus {
                identity: ValidatorIdentity {
                    evm_address: registered.clone(),
                    node_id: VALIDATOR_ID.into(),
                    ed25519_pubkey: "ab".repeat(32),
                },
                status: "registered".into(),
                ..Default::default()
            },
        );
    }
    let app = app_with(&state, p2p, tx);

    let (status, profile) = get_json(&app, &format!("/v1/public/validators/{registered}")).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(profile["membership_authority"], "available");
    assert!(profile["certified_membership"].is_null());
    assert_eq!(profile["in_active_set"], false);
    assert_eq!(profile["status"], "registered");
    assert!(profile["node_id"].is_null());

    let (status, _) = get_json(&app, &format!("/v1/public/validators/{unregistered}")).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn admission_status_is_unavailable_without_membership_authority() -> anyhow::Result<()> {
    let (state, tempdir, p2p, tx, _rx) = make_test_state(0).await?;
    let (_, evm_address) = make_evm_keypair();
    state
        .write()
        .await
        .validator_set_bootstrap
        .validators
        .push(member(&evm_address));
    let app = app_with(&state, p2p, tx);
    let routes = [
        "/v1/public/validator/admission-status",
        "/v1/validator/admission-status",
    ];
    for route in routes {
        let (status, report) = get_json(&app, route).await?;
        assert_eq!(status, StatusCode::OK, "{route}");
        assert_eq!(report["applicants"][0]["certified_member"], true, "{route}");
    }

    std::fs::write(
        tempdir.path().join("validator-set-history.json"),
        b"{malformed-history",
    )?;
    for route in routes {
        let (status, body) = get_json(&app, route).await?;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{route}");
        assert_eq!(body["code"], "membership_authority_unavailable", "{route}");
        assert_eq!(body["membership_authority"], "unavailable", "{route}");
        // No membership claim, and no file path, reaches the client.
        assert!(body.get("applicants").is_none(), "{route}");
        assert!(
            !body.to_string().contains("validator-set-history"),
            "{route}: {body}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn public_lookups_cover_the_whole_chain() -> anyhow::Result<()> {
    let (state, _tempdir, p2p, tx, _rx) = make_test_state(0).await?;
    let (_, evm_address) = make_evm_keypair();
    {
        let mut s = state.write().await;
        s.validator_set.validators.push(member(&evm_address));
        s.validator_set_bootstrap
            .validators
            .push(member(&evm_address));
        // Blocks 1 and 2 hold the interesting entries; 510 empty blocks follow.
        let oldest = [
            (VALIDATOR_ID, vec![publish("oldest-package")]),
            (
                VALIDATOR_ID,
                vec![
                    publish("other-package"),
                    Transaction::Revoke {
                        package_canonical: "npm:other-package@1.0.0".into(),
                        reason: "test".into(),
                        revoked_by: OLD_ADDRESS.to_uppercase().replace("0X", "0x"),
                        evidence_hash: String::new(),
                    },
                ],
            ),
        ];
        append_blocks(
            &s.chain,
            oldest
                .into_iter()
                .chain((0..510).map(|_| ("someone-else", vec![]))),
        )?;
        assert_eq!(s.chain.tip_height()?, 512);
    }
    let app = app_with(&state, p2p, tx);

    let (status, found) =
        get_json(&app, "/v1/public/transactions/npm:oldest-package@1.0.0").await?;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert_eq!(found["block_height"], 1);
    let (status, _) = get_json(&app, "/v1/public/transactions/npm:absent@1.0.0").await?;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, address) = get_json(&app, &format!("/v1/public/addresses/{OLD_ADDRESS}")).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(address["tx_count"], 1);
    assert_eq!(address["scanned_blocks"], 513);
    assert_eq!(address["indexed_height"], 512);

    let (status, activity) = get_json(
        &app,
        &format!("/v1/public/addresses/{OLD_ADDRESS}/transactions"),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(activity["total"], 1);
    assert_eq!(activity["transactions"][0]["block_height"], 2);
    assert_eq!(activity["transactions"][0]["tx_index"], 1);
    assert_eq!(activity["transactions"][0]["kind"], "revoke");
    assert_eq!(
        activity["transactions"][0]["canonical"],
        "npm:other-package@1.0.0"
    );
    // `scan` still narrows the answer to the newest blocks.
    let (_, recent) = get_json(
        &app,
        &format!("/v1/public/addresses/{OLD_ADDRESS}/transactions?scan=500"),
    )
    .await?;
    assert_eq!(recent["total"], 0);
    assert_eq!(recent["scanned_blocks"], 500);

    let (_, proposals) = get_json(
        &app,
        &format!("/v1/public/addresses/{evm_address}/transactions"),
    )
    .await?;
    let heights: Vec<_> = proposals["transactions"]
        .as_array()
        .expect("transactions")
        .iter()
        .map(|event| (event["block_height"].as_u64(), event["kind"].as_str()))
        .collect();
    assert_eq!(
        heights,
        [(Some(2), Some("propose")), (Some(1), Some("propose"))]
    );

    let (status, profile) = get_json(&app, &format!("/v1/public/validators/{evm_address}")).await?;
    assert_eq!(status, StatusCode::OK);
    let proposed: Vec<_> = profile["recent_proposals"]
        .as_array()
        .expect("recent proposals")
        .iter()
        .map(|block| block["header"]["height"].as_u64())
        .collect();
    assert_eq!(proposed, [Some(2), Some(1)]);
    assert_eq!(profile["scanned_blocks"], 513);
    assert_eq!(profile["indexed_height"], 512);
    Ok(())
}

#[tokio::test]
async fn an_index_that_does_not_reach_the_tip_is_not_an_empty_answer() -> anyhow::Result<()> {
    let (state, _tempdir, p2p, tx, _rx) = make_test_state(0).await?;
    let (_, evm_address) = make_evm_keypair();
    {
        let mut s = state.write().await;
        s.validator_set_bootstrap
            .validators
            .push(member(&evm_address));
        append_blocks(
            &s.chain,
            [
                (VALIDATOR_ID, vec![publish("kept")]),
                (VALIDATOR_ID, vec![]),
            ],
        )?;
        // Leaves the index at the abandoned block until it is rebuilt.
        s.chain.rollback_to_height(1)?;
    }
    let app = app_with(&state, p2p, tx);
    for path in [
        "transactions/npm:kept@1.0.0".to_string(),
        format!("addresses/{evm_address}"),
        format!("addresses/{evm_address}/transactions"),
    ] {
        let (status, body) = get_json(&app, &format!("/v1/public/{path}")).await?;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
        assert_eq!(body["code"], "chain_index_unavailable", "{path}");
    }
    let (_, found) = get_json(&app, "/v1/public/search?q=absent").await?;
    assert_eq!(found["truncated"], true);

    // Membership does not depend on the index.
    let (status, profile) = get_json(&app, &format!("/v1/public/validators/{evm_address}")).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(profile["in_active_set"], true);
    assert_eq!(profile["indexed_height"], Value::Null);
    assert_eq!(profile["recent_proposals"], serde_json::json!([]));
    Ok(())
}

#[tokio::test]
async fn search_finds_packages_past_the_first_thousand() -> anyhow::Result<()> {
    let (state, _tempdir, p2p, tx, _rx) = make_test_state(0).await?;
    {
        let s = state.read().await;
        let mut packages: Vec<_> = (0..1_050)
            .map(|n| publish(&format!("aaa-{n:04}")))
            .collect();
        packages.push(publish("zzz-Target-tool"));
        append_blocks(&s.chain, [("node", packages)])?;
    }
    let app = app_with(&state, p2p, tx);
    let title = "npm:zzz-Target-tool@1.0.0";
    // By the start of the name, of any word in it, and of the canonical id.
    for query in ["zzz-t", "target", "tool", "npm:zzz"] {
        let (status, found) = get_json(&app, &format!("/v1/public/search?q={query}")).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(found["matches"][0]["title"], title, "{query}: {found}");
    }
    Ok(())
}
