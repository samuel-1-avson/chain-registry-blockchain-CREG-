use super::*;

fn target(id: &str) -> Target {
    Target {
        node_id: id.to_owned(),
        peer_id: libp2p::identity::Keypair::generate_ed25519()
            .public()
            .to_peer_id()
            .to_string(),
        origin: "https://validator.example".into(),
        token_file: PathBuf::new(),
    }
}

#[test]
fn readiness_requires_the_exact_anchor_role_identity_and_expected_peers() {
    let member = Validator {
        id: "observer-one".into(),
        pubkey: "fixture-ed".into(),
        pq_pubkey: Some("fixture-pq".into()),
        ..Default::default()
    };
    let local = target(&member.id);
    let other = target("incumbent");
    let expected_peers = HashSet::from([local.peer_id.as_str(), other.peer_id.as_str()]);
    let anchor = Anchor {
        chain_id: "creg-readiness-fixture".into(),
        genesis_hash: "fixture-genesis".into(),
        height: 5,
        hash: "canonical-tip".into(),
        previous_set_hash: "canonical-authority".into(),
    };
    let nonce = uuid::Uuid::new_v4();
    let mut sample = Readiness {
        nonce,
        anchor: anchor.clone(),
        node_id: member.id.clone(),
        peer_id: local.peer_id.clone(),
        connected_peers: vec![other.peer_id.clone()],
        ed25519_hash: Some(key_hash(&member.pubkey)),
        mldsa44_hash: member.pq_pubkey.as_deref().map(key_hash),
        voting: false,
        auto_activate: true,
        synced: true,
        sandbox_ready: true,
    };
    let check = |sample: &Readiness, incumbent| {
        verify_sample(
            sample,
            &member,
            incumbent,
            &local,
            &expected_peers,
            &anchor,
            nonce,
        )
    };
    assert!(check(&sample, false).is_ok());
    assert!(check(&sample, true).is_err());
    sample.voting = true;
    assert!(check(&sample, true).is_ok());

    sample.anchor.hash = "fork-at-the-same-height".into();
    assert!(check(&sample, true)
        .unwrap_err()
        .to_string()
        .contains("finalized tip"));
    sample.anchor = anchor.clone();
    sample.nonce = uuid::Uuid::new_v4();
    assert!(check(&sample, true)
        .unwrap_err()
        .to_string()
        .contains("stale"));
    sample.nonce = nonce;
    sample.mldsa44_hash = None;
    assert!(check(&sample, true)
        .unwrap_err()
        .to_string()
        .contains("identity"));
    sample.mldsa44_hash = member.pq_pubkey.as_deref().map(key_hash);
    sample.sandbox_ready = false;
    assert!(check(&sample, true)
        .unwrap_err()
        .to_string()
        .contains("sandbox"));
    sample.sandbox_ready = true;
    sample.connected_peers = vec![target("unrelated").peer_id];
    assert!(check(&sample, true)
        .unwrap_err()
        .to_string()
        .contains("validator peers"));
}

#[test]
fn readiness_evidence_expires_and_is_bound_to_one_transition() {
    let mut proposal = AuthenticatedValidatorSetSnapshot {
        schema_version: common::VALIDATOR_SNAPSHOT_SCHEMA_VERSION,
        effective_from_height: 6,
        previous_block_hash: "fixture-tip".into(),
        previous_validator_set_hash: "fixture-prior-authority".into(),
        validator_set_hash: "fixture-next-authority".into(),
        validators: ValidatorSet::default(),
        transition_signatures: Vec::new(),
    };
    let mut evidence = Evidence {
        started: Instant::now(),
        transition_id: common::validator_snapshot_certificate_hash(&proposal),
    };
    assert!(evidence.confirms(&proposal));
    proposal.validator_set_hash = "other-roster".into();
    assert!(!evidence.confirms(&proposal));
    evidence.transition_id = common::validator_snapshot_certificate_hash(&proposal);
    evidence.started -= READINESS_VALID_FOR + Duration::from_secs(1);
    assert!(!evidence.confirms(&proposal));
}

#[test]
fn readiness_endpoints_require_https_or_a_literal_loopback() {
    let loopback = std::net::Ipv4Addr::LOCALHOST;
    let applies = |url: &str| valid_origin(&Url::parse(url).unwrap());
    assert!(applies("https://validator.example"));
    assert!(applies(&format!("http://{loopback}:8000")));
    assert!(!applies("http://validator.example"));
    assert!(!applies("http://localhost:8000"));
    assert!(!applies("https://fixture@validator.example"));
    assert!(!applies("https://validator.example/path"));
    assert!(!applies("https://validator.example/?query=fixture"));
}
