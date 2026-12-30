// public handlers, moved verbatim from api.rs (WP-5.1).

use super::*;

#[derive(Serialize)]
pub(crate) struct ChainStatsResponse {
    #[serde(flatten)]
    chain: crate::chain_store::ChainStats,
    chain_id: String,
    genesis_hash: Option<String>,
    spec_signature_verified: bool,
    l1_rpc_configured: bool,
    is_validator: bool,
    validator_count: usize,
    active_validators: usize,
    total_stake: u64,
    total_stake_native: String,
    peer_count: usize,
    bridge_status: String,
    l1_block: u64,
    pending_tx_count: usize,
    publisher_count: usize,
    finalized_height: u64,
    finalization_lag: u64,
    finalization_source: &'static str,
    validator_set_source: String,
    validator_set_sync_state: String,
    validator_set_last_finalized_source_block: Option<u64>,
}

pub(crate) async fn chain_stats(State(state): State<SharedState>) -> impl IntoResponse {
    let s = state.read().await;
    let validators = &s.validator_set.validators;
    let total_stake: u64 = validators.iter().map(|validator| validator.stake).sum();
    let active_count = validators.iter().filter(|v| v.status != "offline").count();
    let tip = s.chain.stats().tip_height;
    let finalized = s.bridge_status.last_finalized_eth_block;
    let genesis_hash = s
        .chain
        .get_block_by_height(0)
        .ok()
        .flatten()
        .map(|b| b.hash());
    let chain_id = if s.config.chain_id.is_empty() {
        if s.config.is_testnet {
            "creg-testnet-1".to_string()
        } else {
            "creg-mainnet-1".to_string()
        }
    } else {
        s.config.chain_id.clone()
    };
    Json(ChainStatsResponse {
        chain: s.chain.stats(),
        chain_id,
        genesis_hash,
        spec_signature_verified: s.config.namespace_authority_policy_source_verified,
        l1_rpc_configured: !s.config.eth_rpc_url.trim().is_empty(),
        is_validator: s.config.is_validator,
        validator_count: validators.len(),
        active_validators: active_count,
        total_stake,
        total_stake_native: total_stake.to_string(),
        peer_count: s.p2p_status.peers.len(),
        bridge_status: if s.bridge_status.bridge_sync_status.trim().is_empty() {
            "Unknown".to_string()
        } else {
            s.bridge_status.bridge_sync_status.clone()
        },
        l1_block: finalized,
        pending_tx_count: s.pending_pool.len(),
        publisher_count: s.publisher_index.publisher_count(),
        // Canonical CREG blocks are stored only after commit validation. L1
        // checkpoint height belongs in l1_block, never in CREG finality.
        finalized_height: tip,
        finalization_lag: 0,
        finalization_source: "creg-canonical-store",
        validator_set_source: s.validator_set_sync.mode.clone(),
        validator_set_sync_state: s.validator_set_sync.state.clone(),
        validator_set_last_finalized_source_block: s.validator_set_sync.last_finalized_source_block,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PackagePipelineStages {
    evidence_phase: &'static str,
    block_phase: &'static str,
    chain_status: &'static str,
}

/// BFT evidence quorum: ⌊2n/3⌋ + 1 (matches `/v1/consensus/state`).
pub(crate) fn evidence_quorum(total_validators: usize) -> usize {
    if total_validators == 0 {
        1
    } else {
        (2 * total_validators / 3) + 1
    }
}

pub(crate) fn derive_evidence_phase(
    round: Option<&crate::state::PackageRound>,
    quorum: usize,
) -> &'static str {
    let Some(round) = round else {
        return "none";
    };
    let mut approvals = 0usize;
    let mut rejections = 0usize;
    for sig in round.signatures() {
        match &sig.vote {
            ValidatorVote::Approve => approvals += 1,
            ValidatorVote::Reject { .. } => rejections += 1,
        }
    }
    if rejections >= quorum {
        "rejected"
    } else if approvals >= quorum {
        "quorum-reached"
    } else if round.vote_count() > 0 {
        "voting"
    } else {
        "none"
    }
}

pub(crate) fn derive_block_phase(
    canonical: &str,
    evidence_phase: &str,
    on_chain: bool,
    pbft_engine: &crate::state::PbftEngine,
) -> &'static str {
    if on_chain {
        return "committed";
    }
    if pbft_engine.canonical_in_non_terminal_round(canonical) {
        return "proposed";
    }
    if evidence_phase == "quorum-reached" {
        return "queued";
    }
    "none"
}

pub(crate) fn derive_chain_status(
    record_status: Option<&PackageStatus>,
    in_pending_pool: bool,
) -> &'static str {
    match record_status {
        Some(PackageStatus::Verified) => "verified",
        Some(PackageStatus::Quarantined { .. }) => "quarantined",
        Some(PackageStatus::Revoked { .. }) => "rejected",
        Some(PackageStatus::Pending) => "pending",
        None if in_pending_pool => "pending",
        None => "pending",
    }
}

pub(crate) fn package_pipeline_stages(
    canonical: &str,
    record_status: Option<&PackageStatus>,
    in_pending_pool: bool,
    state: &crate::NodeState,
) -> PackagePipelineStages {
    let on_chain = record_status.is_some();
    let quorum = evidence_quorum(state.validator_set.validators.len());
    let mut evidence_phase = derive_evidence_phase(state.package_round(canonical), quorum);
    if on_chain
        && matches!(
            record_status,
            Some(PackageStatus::Verified) | Some(PackageStatus::Revoked { .. })
        )
    {
        evidence_phase = "quorum-reached";
    }
    let block_phase = derive_block_phase(canonical, evidence_phase, on_chain, &state.pbft_engine);
    let chain_status = derive_chain_status(record_status, in_pending_pool);
    PackagePipelineStages {
        evidence_phase,
        block_phase,
        chain_status,
    }
}

pub(crate) async fn list_packages(
    State(state): State<SharedState>,
    Query(params): Query<ListPackagesParams>,
) -> Response {
    let offset = params.offset.unwrap_or(0);
    let limit = params.limit.unwrap_or(50).min(200);
    let ecosystem = params.ecosystem.as_deref();
    let status_filter = params.status.as_deref().and_then(|s| match s {
        "verified" => Some(PackageStatus::Verified),
        "pending" => Some(PackageStatus::Pending),
        "revoked" => Some(PackageStatus::Revoked {
            reason: String::new(),
        }),
        _ => None,
    });

    let s = state.read().await;
    match s
        .chain
        .list_packages(offset, limit, ecosystem, status_filter.as_ref())
    {
        Ok((records, total)) => {
            #[derive(Serialize)]
            struct ListResp {
                packages: Vec<PackageSummary>,
                total: usize,
                offset: usize,
                limit: usize,
            }

            #[derive(Serialize)]
            struct PackageSummary {
                canonical: String,
                ecosystem: String,
                name: String,
                version: String,
                status: String,
                publisher: String,
                published_at: String,
                analysis_bundles: common::AnalysisBundleRefs,
                evidence_digest: String,
                deterministic_risk: common::DeterministicRiskSummary,
            }

            let packages: Vec<PackageSummary> = records
                .into_iter()
                .map(|r| PackageSummary {
                    canonical: r.id.canonical(),
                    ecosystem: r.id.ecosystem.clone(),
                    name: r.id.name.clone(),
                    version: r.id.version.clone(),
                    status: match &r.status {
                        PackageStatus::Verified => "verified".into(),
                        PackageStatus::Pending => "pending".into(),
                        PackageStatus::Quarantined { .. } => "quarantined".into(),
                        PackageStatus::Revoked { .. } => "revoked".into(),
                    },
                    publisher: r.publisher_pubkey.clone(),
                    published_at: r.published_at.to_rfc3339(),
                    analysis_bundles: r.analysis_bundles.clone(),
                    evidence_digest: r.evidence_digest.clone(),
                    deterministic_risk: r.deterministic_risk.clone(),
                })
                .collect();

            Json(ListResp {
                packages,
                total,
                offset,
                limit,
            })
            .into_response()
        }
        Err(e) => server_err(format!("Failed to list packages: {}", e)),
    }
}

#[derive(Serialize)]
pub(crate) struct PackageResp {
    canonical: String,
    status: &'static str,
    evidence_phase: &'static str,
    block_phase: &'static str,
    chain_status: &'static str,
    block_hash: Option<String>,
    content_hash: Option<String>,
    ipfs_cid: Option<String>,
    publisher: Option<String>,
    published_at: Option<String>,
    revocation_reason: Option<String>,
    /// Committee hold reason; present only for `status == "quarantined"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    quarantine_reason: Option<String>,
    /// Unix seconds at which the hold fails closed into `Revoked`.
    #[serde(skip_serializing_if = "Option::is_none")]
    quarantine_expires_at_unix: Option<i64>,
    analysis_bundles: Option<common::AnalysisBundleRefs>,
    evidence_digest: Option<String>,
    deterministic_risk: Option<common::DeterministicRiskSummary>,
    // Committee info now embedded in ChainRecord for verified packages
    analysis_committee: Option<serde_json::Value>,
}

pub(crate) async fn get_package(
    State(state): State<SharedState>,
    Path(canonical): Path<String>,
) -> Response {
    let canonical = urlencoding::decode(&canonical)
        .unwrap_or_default()
        .to_string();
    let s = state.read().await;
    let in_pending_pool = s.pending_pool.contains(&canonical);

    // Check verified chain first.
    if let Ok(Some(record)) = s.chain.get_package(&canonical) {
        let stages = package_pipeline_stages(&canonical, Some(&record.status), in_pending_pool, &s);
        let (quarantine_reason, quarantine_expires_at_unix) = match &record.status {
            PackageStatus::Quarantined {
                reason,
                expires_at_unix,
            } => (Some(reason.clone()), Some(*expires_at_unix)),
            _ => (None, None),
        };
        let resp = PackageResp {
            canonical: record.id.canonical(),
            // ECA-07: a committee hold is reported as `quarantined`, never as
            // `pending` (which clients treat as break-glass installable).
            status: match &record.status {
                PackageStatus::Verified => "verified",
                PackageStatus::Revoked { .. } => "revoked",
                PackageStatus::Quarantined { .. } => "quarantined",
                PackageStatus::Pending => "pending",
            },
            quarantine_reason,
            quarantine_expires_at_unix,
            evidence_phase: stages.evidence_phase,
            block_phase: stages.block_phase,
            chain_status: stages.chain_status,
            block_hash: Some(record.block_hash.clone()),
            content_hash: Some(record.content_hash.clone()),
            ipfs_cid: Some(record.ipfs_cid.clone()),
            publisher: Some(record.publisher_pubkey.clone()),
            published_at: Some(record.published_at.to_rfc3339()),
            revocation_reason: if let PackageStatus::Revoked { reason } = &record.status {
                Some(reason.clone())
            } else {
                None
            },
            analysis_bundles: Some(record.analysis_bundles.clone()),
            evidence_digest: Some(record.evidence_digest.clone()),
            deterministic_risk: Some(record.deterministic_risk.clone()),
            analysis_committee: record.analysis_committee.as_ref().map(|c| {
                let members_detailed: Vec<serde_json::Value> = c.members.iter().map(|m| {
                    let score_at_final = c.member_performance_at_finalization.get(m).copied().unwrap_or(0);
                    serde_json::json!({ "id": m, "performance_score_at_finalization": score_at_final })
                }).collect();
                serde_json::json!({
                    "size": c.size,
                    "members": members_detailed,
                    "seed": c.seed,
                    "effective_size": c.effective_size,
                    "performance_bias": c.performance_bias,
                    "member_performance_at_finalization": c.member_performance_at_finalization,
                })
            }),
        };
        return Json(resp).into_response();
    }

    // Check pending pool.
    if in_pending_pool {
        let stages = package_pipeline_stages(&canonical, None, true, &s);
        return Json(serde_json::json!({
            "canonical": canonical,
            "status": "pending",
            "evidence_phase": stages.evidence_phase,
            "block_phase": stages.block_phase,
            "chain_status": stages.chain_status,
            "analysis_bundles": serde_json::Value::Null,
            "evidence_digest": serde_json::Value::Null,
            "deterministic_risk": serde_json::Value::Null
        }))
        .into_response();
    }

    not_found(format!("Package not found: {}", canonical))
}

pub(crate) async fn get_package_intelligence(
    State(state): State<SharedState>,
    Path(canonical): Path<String>,
) -> Response {
    let canonical = urlencoding::decode(&canonical)
        .unwrap_or_default()
        .to_string();
    let s = state.read().await;
    let store = crate::intelligence::IntelligenceStore::new(&s.config.data_dir);
    let content_hash = s
        .chain
        .get_package(&canonical)
        .ok()
        .flatten()
        .map(|record| record.content_hash);
    let report = content_hash
        .as_deref()
        .and_then(|hash| store.get_by_content_hash(hash));
    Json(registry_view::IntelligenceSummaryV1::from_report(
        &canonical,
        content_hash.as_deref(),
        report.as_ref(),
    ))
    .into_response()
}

pub(crate) async fn get_package_committee(
    State(state): State<SharedState>,
    Path(canonical): Path<String>,
) -> Response {
    let canonical = urlencoding::decode(&canonical)
        .unwrap_or_default()
        .to_string();
    let s = state.read().await;

    if let Some(c) = s.pending_pool.get_committee(&canonical) {
        let members_detailed: Vec<serde_json::Value> = c
            .members
            .iter()
            .map(|mid| {
                let perf = s
                    .validator_set
                    .validators
                    .iter()
                    .find(|v| &v.id == mid)
                    .map(|v| v.performance_score)
                    .unwrap_or(0);
                serde_json::json!({ "id": mid, "performance_score": perf })
            })
            .collect();
        return Json(serde_json::json!({
            "canonical": canonical,
            "size": c.size,
            "members": members_detailed,
            "seed": c.seed,
            "effective_size": c.effective_size,
            "performance_bias": c.performance_bias,
        }))
        .into_response();
    }

    if let Ok(Some(record)) = s.chain.get_package(&canonical) {
        if let Some(c) = record.get_analysis_committee() {
            // Full or reconstructed committee. For modern records, member_performance_at_finalization
            // has the scores captured at the exact moment of finalization (including this package's effect).
            let members_detailed: Vec<serde_json::Value> = c
                .members
                .iter()
                .map(|mid| {
                    let score_at_final = c
                        .member_performance_at_finalization
                        .get(mid)
                        .copied()
                        .unwrap_or(0);
                    // Live score may have changed since finalization
                    let live_score = s
                        .validator_set
                        .validators
                        .iter()
                        .find(|v| &v.id == mid)
                        .map(|v| v.performance_score)
                        .unwrap_or(0);
                    serde_json::json!({
                        "id": mid,
                        "performance_score_at_finalization": score_at_final,
                        "current_performance_score": live_score,
                    })
                })
                .collect();
            return Json(serde_json::json!({
                "canonical": canonical,
                "size": c.size,
                "members": members_detailed,
                "seed": c.seed,
                "effective_size": c.effective_size,
                "performance_bias": c.performance_bias,
                "mandatory_contributed": record.analysis_mandatory_contributed,
                "note": if record.analysis_committee.is_some() {
                    "at-finalization-time scores captured in member_performance_at_finalization"
                } else {
                    "legacy record - members list not available, scores not captured"
                },
            }))
            .into_response();
        }
        // Legacy fallback
        return Json(serde_json::json!({
            "canonical": canonical,
            "size": record.analysis_committee_size,
            "seed": record.analysis_selection_seed,
            "effective_size": record.analysis_effective_size,
            "mandatory_contributed": record.analysis_mandatory_contributed,
            "note": "no committee data; very old record"
        }))
        .into_response();
    }

    Json(serde_json::json!({"error": "no committee info for package"})).into_response()
}

pub(crate) async fn generate_package_intelligence(
    State(state): State<SharedState>,
    Path(canonical): Path<String>,
) -> Response {
    if !crate::intelligence::intelligence_enabled() {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "CREG_INTELLIGENCE_ENABLED is not set on this node"
            })),
        )
            .into_response();
    }

    let canonical = urlencoding::decode(&canonical)
        .unwrap_or_default()
        .to_string();
    let (record, data_dir) = {
        let s = state.read().await;
        let Some(record) = s.chain.get_package(&canonical).ok().flatten() else {
            return not_found(format!("Package not found: {}", canonical));
        };
        (record, s.config.data_dir.clone())
    };

    // Generated by creg-agent-runner (Zone 4); the operator route keeps the
    // full report.
    match crate::intelligence::generate_and_store(&record, &data_dir).await {
        Ok(report) => Json(serde_json::json!({
            "canonical": canonical,
            "status": report.status,
            "report": report,
        }))
        .into_response(),
        Err(error) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": error.to_string() })),
        )
            .into_response(),
    }
}

pub(crate) async fn get_proof(
    State(state): State<SharedState>,
    Path(canonical): Path<String>,
) -> Response {
    let canonical = urlencoding::decode(&canonical)
        .unwrap_or_default()
        .to_string();
    let s = state.read().await;

    match crate::proof::build_proof(
        &canonical,
        &s.chain,
        &s.validator_set_bootstrap,
        &s.config.data_dir,
    ) {
        Ok(Some(proof)) => Json(proof).into_response(),
        Ok(None) => not_found(format!("No proof available for: {}", canonical)),
        Err(e) => server_err(e.to_string()),
    }
}

pub(crate) async fn get_transparency_head(
    State(state): State<SharedState>,
    Path(log_id): Path<String>,
) -> Response {
    let state = state.read().await;
    match state.chain.transparency_tree_head(&log_id) {
        Ok(Some(head)) => Json(head).into_response(),
        Ok(None) => not_found(format!("No transparency tree head for log: {log_id}")),
        Err(error) => server_err(error.to_string()),
    }
}

pub(crate) fn transparency_log_signer(
) -> std::result::Result<Option<(String, common::crypto::SigningKey)>, String> {
    let Ok(raw) = std::env::var("CREG_TRANSPARENCY_LOG_KEY") else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    // ADR-017 §10.10: a 32-byte Ed25519 seed, or a v2 hybrid key file whose
    // heads then carry hybrid signatures for clients that pin its key.
    let key = common::keyfile::signing_key_from_secret_text(&raw)
        .map_err(|error| format!("CREG_TRANSPARENCY_LOG_KEY is invalid: {error}"))?;
    let signer_id = std::env::var("CREG_TRANSPARENCY_LOG_SIGNER_ID")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "log-operator".into());
    Ok(Some((signer_id, key)))
}

/// Signed tree heads for witnesses. Unsigned GET /head stays monitoring-only.
pub(crate) async fn get_transparency_signed_head(
    State(state): State<SharedState>,
    Path(log_id): Path<String>,
) -> Response {
    let signer = match transparency_log_signer() {
        Ok(Some(signer)) => signer,
        Ok(None) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": "signed tree heads are not enabled on this node",
                    "install_eligible": false,
                    "note": "Unsigned GET /head is monitoring only. Set CREG_TRANSPARENCY_LOG_KEY on the log operator to emit SignedTreeHead for witnesses.",
                })),
            )
                .into_response();
        }
        Err(error) => return server_err(error),
    };
    let state = state.read().await;
    match state.chain.transparency_tree_head(&log_id) {
        Ok(Some(head)) => {
            let (signer_id, key) = signer;
            Json(sign_tree_head(head, signer_id, &key)).into_response()
        }
        Ok(None) => not_found(format!("No transparency tree head for log: {log_id}")),
        Err(error) => server_err(error.to_string()),
    }
}

pub(crate) async fn get_transparency_inclusion_proof(
    State(state): State<SharedState>,
    Path((log_id, sequence)): Path<(String, u64)>,
) -> Response {
    let state = state.read().await;
    match state.chain.transparency_inclusion_proof(&log_id, sequence) {
        Ok(proof) => Json(proof).into_response(),
        Err(error) => not_found(error.to_string()),
    }
}

pub(crate) async fn get_transparency_consistency_proof(
    State(state): State<SharedState>,
    Path((log_id, tree_size)): Path<(String, u64)>,
) -> Response {
    let state = state.read().await;
    match state
        .chain
        .transparency_consistency_proof(&log_id, tree_size)
    {
        Ok(proof) => Json(proof).into_response(),
        Err(error) => not_found(error.to_string()),
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct TransparencySubjectQuery {
    #[serde(default)]
    subject: String,
}

pub(crate) async fn get_transparency_latest_event(
    State(state): State<SharedState>,
    Path(log_id): Path<String>,
    Query(query): Query<TransparencySubjectQuery>,
) -> Response {
    if query.subject.trim().is_empty() {
        return bad_request("query parameter subject is required");
    }
    let state = state.read().await;
    match state
        .chain
        .transparency_latest_event_for_subject(&log_id, &query.subject)
    {
        Ok(Some(event)) => {
            match state
                .chain
                .transparency_inclusion_proof(&log_id, event.sequence)
            {
                Ok(inclusion) => match state.chain.transparency_tree_head(&log_id) {
                    Ok(Some(head)) => Json(serde_json::json!({
                        "event": event,
                        "inclusion": inclusion,
                        "head": head,
                        "install_eligible": false,
                        "note": "Unsigned head for monitoring only. Clients must require a witnessed SignedTreeHead before install.",
                    }))
                    .into_response(),
                    Ok(None) => not_found(format!("No transparency tree head for log: {log_id}")),
                    Err(error) => server_err(error.to_string()),
                },
                Err(error) => not_found(error.to_string()),
            }
        }
        Ok(None) => not_found(format!(
            "No transparency event for subject '{}' in log {log_id}",
            query.subject
        )),
        Err(error) => server_err(error.to_string()),
    }
}

/// Serialize a Block to JSON with top-level `hash` and `finalized` fields injected.
/// `Block` only stores `header` + `transactions`; the hash is computed on-the-fly
/// via `block.hash()`.  Clients (explorer, TUI) expect a `hash` field in the response.
///
/// Every block returned from the chain store is, by definition, finalized —
/// it was either the genesis block or survived PBFT consensus. We inject
/// `finalized: true` so the UI never labels stored blocks as "Pending".
pub(crate) fn block_to_json(b: &common::Block) -> serde_json::Value {
    let mut v = serde_json::to_value(b).unwrap_or_default();
    if let serde_json::Value::Object(ref mut map) = v {
        map.insert("hash".into(), serde_json::Value::String(b.hash()));
        map.insert("finalized".into(), serde_json::Value::Bool(true));
    }
    v
}

pub(crate) async fn get_block_by_height(
    State(state): State<SharedState>,
    Path(height): Path<u64>,
) -> Response {
    let s = state.read().await;
    match s.chain.get_block_by_height(height) {
        Ok(Some(b)) => Json(block_to_json(&b)).into_response(),
        Ok(None) => not_found(format!("No block at height {}", height)),
        Err(e) => server_err(e.to_string()),
    }
}

pub(crate) async fn get_block_by_hash(
    State(state): State<SharedState>,
    Path(hash): Path<String>,
) -> Response {
    let s = state.read().await;
    match s.chain.get_block_by_hash(&hash) {
        Ok(Some(b)) => Json(block_to_json(&b)).into_response(),
        Ok(None) => not_found(format!("No block with hash {}", hash)),
        Err(e) => server_err(e.to_string()),
    }
}

#[derive(Deserialize)]
pub(crate) struct ListBlocksParams {
    offset: Option<u64>,
    limit: Option<u64>,
    before_height: Option<u64>,
    after_height: Option<u64>,
}

pub(crate) async fn list_blocks_paginated(
    State(state): State<SharedState>,
    Query(params): Query<ListBlocksParams>,
) -> Response {
    let limit = params.limit.unwrap_or(20).min(100);

    let s = state.read().await;
    let tip = match s.chain.tip_height() {
        Ok(h) => h,
        Err(e) => return server_err(format!("Failed to read tip height: {}", e)),
    };

    // Cursor mode takes precedence over offset.
    let (offset, next_before, next_after) = if let Some(before) = params.before_height {
        // Blocks strictly below `before`, newest first → start at before-1.
        let start = before.saturating_sub(1);
        let computed_offset = tip.saturating_sub(start);
        let next_before = start.saturating_sub(limit.saturating_sub(1));
        (computed_offset, Some(next_before), None)
    } else if let Some(after) = params.after_height {
        // Blocks strictly above `after`, newest first → tip down to after+1.
        if after >= tip {
            (0, None, Some(after))
        } else {
            let window_top = tip.min(after.saturating_add(limit));
            let computed_offset = tip.saturating_sub(window_top);
            (computed_offset, None, Some(window_top))
        }
    } else {
        (params.offset.unwrap_or(0), None, None)
    };

    match s.chain.list_blocks(offset, limit) {
        Ok(mut blocks) => {
            blocks.retain(|b| {
                params.before_height.is_none_or(|h| b.header.height < h)
                    && params.after_height.is_none_or(|h| b.header.height > h)
            });
            let mut next_before_height = next_before;
            if next_before_height.is_none() && params.before_height.is_some() {
                next_before_height = blocks.last().map(|b| b.header.height);
            }

            let builder = axum::http::Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "application/json")
                .header("X-Total-Height", tip.to_string())
                .header("X-Offset", offset.to_string())
                .header("X-Limit", limit.to_string());

            let blocks_with_hash: Vec<serde_json::Value> =
                blocks.iter().map(block_to_json).collect();
            let body = serde_json::json!({
                "blocks": blocks_with_hash,
                "tip_height": tip,
                "offset": offset,
                "limit": limit,
                "next_before_height": next_before_height,
                "next_after_height": next_after,
            });

            builder
                .body(axum::body::Body::from(
                    serde_json::to_vec(&body).unwrap_or_default(),
                ))
                .unwrap_or_else(|_| server_err("Response build error"))
        }
        Err(e) => server_err(format!("Failed to list blocks: {}", e)),
    }
}

pub(crate) async fn get_transaction(
    State(state): State<SharedState>,
    Path(canonical): Path<String>,
) -> Response {
    let canonical = urlencoding::decode(&canonical)
        .unwrap_or_default()
        .to_string();
    let s = state.read().await;

    // Scan recent blocks for a matching transaction.
    let blocks = match s.chain.list_blocks(0, 200) {
        Ok(b) => b,
        Err(e) => return server_err(format!("Failed to read blocks: {}", e)),
    };

    for block in &blocks {
        for tx in &block.transactions {
            let tx_canonical = match tx {
                common::Transaction::Publish(record) => record.id.canonical(),
                common::Transaction::PublishAuthorizedV1 { record, .. } => record.id.canonical(),
                common::Transaction::Revoke {
                    package_canonical, ..
                } => package_canonical.clone(),
                common::Transaction::RevokeV2 { request, .. } => request.package_canonical.clone(),
                common::Transaction::Slash { validator_id, .. } => validator_id.clone(),
                common::Transaction::ValidatorJoin { validator_id, .. } => validator_id.clone(),
                common::Transaction::ValidatorLeave { validator_id } => validator_id.clone(),
                common::Transaction::RotatePublisherKey {
                    canonical_prefix, ..
                } => canonical_prefix.clone(),
                common::Transaction::NamespaceLifecycle(event) => event.namespace.clone(),
                common::Transaction::NamespaceLifecycleV2(event) => event.namespace.clone(),
                common::Transaction::QuarantineV1 { record, .. } => record.id.canonical(),
                common::Transaction::QuarantineResolutionV1 {
                    package_canonical, ..
                } => package_canonical.clone(),
            };

            if tx_canonical == canonical {
                return Json(serde_json::json!({
                    "transaction": tx,
                    "block_height": block.header.height,
                    "block_hash": block.hash(),
                }))
                .into_response();
            }
        }
    }

    not_found(format!("Transaction not found: {}", canonical))
}

#[derive(Deserialize)]
pub(crate) struct BlockAnnounceReq {
    /// Height of the announced block.
    height: u64,
    /// Hex-encoded SHA-256 block hash.
    block_hash: String,
    /// Validator ID of the proposer.
    proposer: String,
    /// Hex-encoded Ed25519 public key of the proposer.
    proposer_pubkey: String,
    /// Hex-encoded Ed25519 signature of `"{block_hash}:{height}"`.
    signature: String,
}

pub(crate) async fn receive_block_announcement(
    State(state): State<SharedState>,
    Json(ann): Json<BlockAnnounceReq>,
) -> impl IntoResponse {
    use common::crypto::{PublicKey, Signature, SignatureScheme, VerifyMode};

    // ── 1. Verify Ed25519 signature ───────────────────────────────────────────
    let sig_msg = format!("{}:{}", ann.block_hash, ann.height);
    let sig_valid: Result<(), _> = (|| {
        let pk_bytes = hex::decode(&ann.proposer_pubkey)
            .map_err(|_| anyhow::anyhow!("proposer_pubkey is not valid hex"))?;
        let vk = PublicKey::from_bytes(SignatureScheme::Ed25519, &pk_bytes)
            .map_err(|_| anyhow::anyhow!("proposer_pubkey is not a valid Ed25519 key"))?;
        let sig_bytes = hex::decode(&ann.signature)
            .map_err(|_| anyhow::anyhow!("signature is not valid hex"))?;
        let sig = Signature::from_bytes(SignatureScheme::Ed25519, &sig_bytes)
            .map_err(|_| anyhow::anyhow!("signature is not a valid Ed25519 signature"))?;
        vk.verify(sig_msg.as_bytes(), &sig, VerifyMode::Strict)
            .map_err(|_| anyhow::anyhow!("Signature verification failed"))
    })();

    if let Err(e) = sig_valid {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": format!("Invalid proposer signature: {}", e) })),
        )
            .into_response();
    }

    // ── 2. Proposer must be a registered validator ────────────────────────────
    let s = state.read().await;
    let is_validator = s
        .validator_set
        .validators
        .iter()
        .any(|v| v.pubkey == ann.proposer_pubkey);

    if !is_validator {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": format!(
                    "Proposer pubkey {} is not a registered validator",
                    &ann.proposer_pubkey[..ann.proposer_pubkey.len().min(16)]
                )
            })),
        )
            .into_response();
    }

    tracing::debug!(
        proposer = %ann.proposer,
        height = ann.height,
        hash = %&ann.block_hash[..ann.block_hash.len().min(12)],
        "Block announcement accepted"
    );
    Json(serde_json::json!({ "status": "noted" })).into_response()
}

pub(crate) async fn get_publisher(
    State(state): State<SharedState>,
    Path(pubkey): Path<String>,
) -> Response {
    let s = state.read().await;
    match s.publisher_index.get(&pubkey) {
        Some(stats) => Json(stats.clone()).into_response(),
        None => not_found(format!("Publisher not found: {}", pubkey)),
    }
}

pub(crate) const ADDRESS_DEFAULT_SCAN_BLOCKS: u64 = 500;

pub(crate) const ADDRESS_MAX_SCAN_BLOCKS: u64 = 5000;

pub(crate) fn is_evm_address_like(s: &str) -> bool {
    let stripped = s.strip_prefix("0x").unwrap_or(s);
    stripped.len() == 40 && stripped.chars().all(|c| c.is_ascii_hexdigit())
}

pub(crate) fn tx_kind_label(tx: &Transaction) -> &'static str {
    match tx {
        Transaction::Publish(_) => "publish",
        Transaction::PublishAuthorizedV1 { .. } => "publish-authorized-v1",
        Transaction::Revoke { .. } => "revoke",
        Transaction::RevokeV2 { .. } => "revoke-v2",
        Transaction::Slash { .. } => "slash",
        Transaction::ValidatorJoin { .. } => "validator-join",
        Transaction::ValidatorLeave { .. } => "validator-leave",
        Transaction::RotatePublisherKey { .. } => "rotate-key",
        Transaction::NamespaceLifecycle(_) => "namespace-lifecycle",
        Transaction::NamespaceLifecycleV2(_) => "namespace-lifecycle-v2",
        Transaction::QuarantineV1 { .. } => "quarantine-v1",
        Transaction::QuarantineResolutionV1 { .. } => "quarantine-resolution-v1",
    }
}

pub(crate) fn tx_canonical(tx: &Transaction) -> Option<String> {
    match tx {
        Transaction::Publish(rec) => Some(rec.id.canonical()),
        Transaction::PublishAuthorizedV1 { record, .. } => Some(record.id.canonical()),
        Transaction::QuarantineV1 { record, .. } => Some(record.id.canonical()),
        Transaction::QuarantineResolutionV1 {
            package_canonical, ..
        } => Some(package_canonical.clone()),
        Transaction::Revoke {
            package_canonical, ..
        } => Some(package_canonical.clone()),
        Transaction::RevokeV2 { request, .. } => Some(request.package_canonical.clone()),
        Transaction::RotatePublisherKey {
            canonical_prefix, ..
        } => Some(canonical_prefix.clone()),
        Transaction::NamespaceLifecycle(event) => Some(event.namespace.clone()),
        Transaction::NamespaceLifecycleV2(event) => Some(event.namespace.clone()),
        _ => None,
    }
}

/// True if the given tx references `addr` (case-insensitive) in any role.
pub(crate) fn tx_touches_address(tx: &Transaction, addr: &str) -> bool {
    match tx {
        Transaction::Revoke { revoked_by, .. } => revoked_by.to_ascii_lowercase() == addr,
        Transaction::RevokeV2 { request, .. } => request.revoker_pubkey.eq_ignore_ascii_case(addr),
        Transaction::Slash { validator_id, .. } => validator_id.to_ascii_lowercase() == addr,
        Transaction::ValidatorJoin { validator_id, .. } => {
            validator_id.to_ascii_lowercase() == addr
        }
        Transaction::ValidatorLeave { validator_id } => validator_id.to_ascii_lowercase() == addr,
        Transaction::PublishAuthorizedV1 { authorization, .. } => {
            authorization.publisher_address.eq_ignore_ascii_case(addr)
        }
        Transaction::NamespaceLifecycleV2(event) => event.next_controller_evm_address == addr,
        // Publish / ownership lifecycle events use Ed25519 pubkeys, not EVM addresses — skip here.
        _ => false,
    }
}

pub(crate) async fn get_address(
    State(state): State<SharedState>,
    Path(address): Path<String>,
) -> Response {
    if !is_evm_address_like(&address) {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!("Not a valid EVM address: {}", address),
            }),
        )
            .into_response();
    }
    let normalized = address.to_ascii_lowercase();
    let s = state.read().await;

    let registration = s
        .validator_registrations
        .get(&normalized)
        .cloned()
        .map(|r| serde_json::to_value(&r).unwrap_or(serde_json::Value::Null));

    let active = s
        .validator_set
        .validators
        .iter()
        .find(|v| v.eth_address.eq_ignore_ascii_case(&normalized))
        .cloned();

    let scan = ADDRESS_DEFAULT_SCAN_BLOCKS;
    let blocks = s.chain.list_blocks(0, scan).unwrap_or_default();
    let scanned_blocks = blocks.len() as u64;

    let mut blocks_proposed = 0u32;
    let mut tx_count = 0u32;
    let proposer_id = active
        .as_ref()
        .map(|v| v.id.as_str())
        .unwrap_or(&normalized);
    for b in &blocks {
        if b.header.proposer_id.eq_ignore_ascii_case(proposer_id) {
            blocks_proposed += 1;
        }
        for tx in &b.transactions {
            if tx_touches_address(tx, &normalized)
                || active.as_ref().is_some_and(|v| {
                    tx_touches_address(tx, &v.id.to_ascii_lowercase())
                        || tx_touches_address(tx, &v.pubkey.to_ascii_lowercase())
                })
            {
                tx_count += 1;
            }
        }
    }

    Json(serde_json::json!({
        "address": normalized,
        "is_validator": registration.is_some() || active.is_some(),
        "is_active_validator": active.is_some(),
        "validator": registration,
        "active_status": active.as_ref().map(|v| v.status.clone()),
        "stake": active.as_ref().map(|v| v.stake.to_string()),
        "stake_unit": "CREG",
        "node_id": active.as_ref().map(|v| v.id.clone()),
        "reputation": active.as_ref().map(|v| v.reputation),
        "blocks_proposed": blocks_proposed,
        "tx_count": tx_count,
        "scanned_blocks": scanned_blocks,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub(crate) struct AddressTxParams {
    limit: Option<usize>,
    scan: Option<u64>,
}

pub(crate) async fn get_address_transactions(
    State(state): State<SharedState>,
    Path(address): Path<String>,
    Query(params): Query<AddressTxParams>,
) -> Response {
    if !is_evm_address_like(&address) {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!("Not a valid EVM address: {}", address),
            }),
        )
            .into_response();
    }
    let normalized = address.to_ascii_lowercase();
    let limit = params.limit.unwrap_or(50).min(500);
    let scan = params
        .scan
        .unwrap_or(ADDRESS_DEFAULT_SCAN_BLOCKS)
        .min(ADDRESS_MAX_SCAN_BLOCKS);

    let s = state.read().await;
    let blocks = s.chain.list_blocks(0, scan).unwrap_or_default();
    let scanned_blocks = blocks.len() as u64;

    let mut results: Vec<serde_json::Value> = Vec::new();
    let active = s
        .validator_set
        .validators
        .iter()
        .find(|v| v.eth_address.eq_ignore_ascii_case(&normalized));
    let proposer_id = active.map(|v| v.id.as_str()).unwrap_or(&normalized);
    for b in &blocks {
        let block_hash = b.hash();
        let ts = b.header.timestamp.to_rfc3339();
        let proposer_match = b.header.proposer_id.eq_ignore_ascii_case(proposer_id);
        if proposer_match {
            results.push(serde_json::json!({
                "block_height": b.header.height,
                "block_hash": block_hash,
                "tx_index": 0,
                "kind": "propose",
                "canonical": serde_json::Value::Null,
                "timestamp": ts,
            }));
        }
        for (idx, tx) in b.transactions.iter().enumerate() {
            if tx_touches_address(tx, &normalized)
                || active.is_some_and(|v| {
                    tx_touches_address(tx, &v.id.to_ascii_lowercase())
                        || tx_touches_address(tx, &v.pubkey.to_ascii_lowercase())
                })
            {
                results.push(serde_json::json!({
                    "block_height": b.header.height,
                    "block_hash": block_hash,
                    "tx_index": idx,
                    "kind": tx_kind_label(tx),
                    "canonical": tx_canonical(tx),
                    "timestamp": ts,
                }));
            }
        }
        if results.len() >= limit {
            break;
        }
    }
    results.truncate(limit);

    Json(serde_json::json!({
        "address": normalized,
        "transactions": results,
        "scanned_blocks": scanned_blocks,
        "total": results.len(),
    }))
    .into_response()
}

fn membership_authority_unavailable() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "error": "validator membership authority unavailable",
            "code": "membership_authority_unavailable",
            "membership_authority": "unavailable",
        })),
    )
        .into_response()
}

pub(crate) async fn get_validator_profile(
    State(state): State<SharedState>,
    Path(address): Path<String>,
) -> Response {
    let normalized = address.to_ascii_lowercase();
    let (runtime_active, registrations, data_dir, bootstrap, tip_height) = {
        let s = state.read().await;
        // Support either EVM address or node id for lookup.
        let active = s
            .validator_set
            .validators
            .iter()
            .find(|v| {
                v.eth_address.eq_ignore_ascii_case(&normalized)
                    || v.id.eq_ignore_ascii_case(&normalized)
            })
            .cloned();
        (
            active,
            s.validator_registrations.clone(),
            s.config.data_dir.clone(),
            s.validator_set_bootstrap.clone(),
            s.chain.tip_height(),
        )
    };
    let tip_height = match tip_height {
        Ok(tip) => tip,
        Err(error) => {
            tracing::warn!(%error, "validator profile cannot read chain tip");
            return membership_authority_unavailable();
        }
    };
    let certified = match crate::validator_set_history::verification_set_at(
        &data_dir,
        tip_height.saturating_add(1),
        &bootstrap,
    ) {
        Ok(authority) => authority.validators.into_iter().find(|validator| {
            common::validator_status_is_active(&validator.status)
                && (validator.eth_address.eq_ignore_ascii_case(&normalized)
                    || validator.id.eq_ignore_ascii_case(&normalized))
        }),
        Err(error) => {
            tracing::warn!(%error, "validator profile cannot load membership authority");
            return membership_authority_unavailable();
        }
    };
    let registration = registrations
        .get(&normalized)
        .or_else(|| {
            certified.as_ref().and_then(|validator| {
                registrations.get(&validator.eth_address.to_ascii_lowercase())
            })
        })
        .cloned();
    let registration_conflict =
        registration
            .as_ref()
            .zip(certified.as_ref())
            .is_some_and(|(registration, validator)| {
                let identity = registration.identity.normalized();
                identity.node_id != validator.id
                    || !identity
                        .ed25519_pubkey
                        .eq_ignore_ascii_case(&validator.pubkey)
                    || !identity
                        .evm_address
                        .eq_ignore_ascii_case(&validator.eth_address)
            });
    let active = certified.clone().or(runtime_active);

    if registration.is_none() && active.is_none() {
        return not_found(format!("Validator not found: {}", address));
    }

    let (stake, reputation, status, in_active_set, performance_score, contribution_count) =
        match active.as_ref() {
            Some(v) => (
                v.stake.to_string(),
                v.reputation,
                v.status.clone(),
                true,
                v.performance_score,
                v.contribution_count,
            ),
            None => (
                registration
                    .as_ref()
                    .map(|r| r.stake.to_string())
                    .unwrap_or_default(),
                registration.as_ref().map(|r| r.reputation).unwrap_or(0),
                registration
                    .as_ref()
                    .map(|r| r.status.clone())
                    .unwrap_or_else(|| "unknown".to_string()),
                false,
                0u32,
                0u32,
            ),
        };

    let (
        blocks,
        validator_rewards_contract,
        treasury_addr,
        treasury_balance,
        total_rewards_distributed,
        rewards_pool_balance,
        last_incentives_refresh,
    ) = {
        let s = state.read().await;
        (
            s.chain.list_blocks(0, 500).unwrap_or_default(),
            s.config.validator_rewards_addr.clone(),
            s.config.treasury_addr.clone(),
            s.treasury_balance,
            s.total_rewards_distributed,
            s.rewards_pool_balance,
            s.last_incentives_refresh,
        )
    };
    let proposer_id = active
        .as_ref()
        .map(|v| v.id.as_str())
        .unwrap_or(&normalized);
    let recent_proposals: Vec<serde_json::Value> = blocks
        .iter()
        .filter(|b| b.header.proposer_id.eq_ignore_ascii_case(proposer_id))
        .take(25)
        .map(block_to_json)
        .collect();

    Json(serde_json::json!({
        "address": normalized,
        "registration": registration,
        "membership_authority": "available",
        "certified_membership": certified.as_ref().map(|validator| serde_json::json!({
            "node_id": validator.id,
            "evm_address": validator.eth_address,
            "ed25519_pubkey": validator.pubkey,
            "stake_creg": validator.stake,
            // ADR-017: the certified ML-DSA-44 key, once enrolled.
            "pq_pubkey": validator.pq_pubkey,
        })),
        "registration_conflict": registration_conflict,
        "in_active_set": in_active_set,
        "stake": stake,
        "stake_unit": "CREG",
        "reputation": reputation,
        "status": status,
        "performance_score": performance_score,
        "contribution_count": contribution_count,
        "recent_proposals": recent_proposals,
        "scanned_blocks": blocks.len(),
        "proposal_limit": 25,
        "node_id": active.as_ref().map(|v| v.id.clone()),
        "eth_address": active.as_ref().map(|v| v.eth_address.clone()),
        "pubkey": active.as_ref().map(|v| v.pubkey.clone()),
        "incentives": {
            "validator_rewards_contract": validator_rewards_contract,
            "treasury_addr": treasury_addr,
            "treasury_balance": treasury_balance,
            "total_rewards_distributed": total_rewards_distributed,
            "rewards_pool_balance": rewards_pool_balance,
            "last_refresh": last_incentives_refresh,
            "performance_score": performance_score,
            "contribution_count": contribution_count,
            "note": "See §9.12 in CREG_SYSTEM_WORKFLOW.md: rewards emitted via L1 distributeWorkRewards on Verified (base 0.00001 CREG + bonuses). performance_score feeds future mandatory committee selection. Treasury is the funding source (governance mints)."
        },
        "note": "performance_score reflects observed analysis reliability (higher = better resources/performance for mandatory committees). Full reward/points math and flows in workflow §9.12."
    }))
    .into_response()
}

pub(crate) async fn list_pending(State(state): State<SharedState>) -> impl IntoResponse {
    let s = state.read().await;
    Json(serde_json::json!({
        "count":    s.pending_pool.len(),
        "packages": s.pending_pool.all_canonicals()
    }))
}

#[derive(Deserialize)]
pub(crate) struct SearchParams {
    q: String,
}

#[derive(Serialize)]
pub(crate) struct SearchMatch {
    kind: &'static str,
    href: String,
    title: String,
    subtitle: String,
}

/// GET /v1/search?q=<query>
///
/// Smart-classifies the query string and returns matching entities:
///  - All digits → block by height
///  - 0x + 40 hex → EVM address (check validator set)
///  - 0x + 64 hex → try block by hash, then transaction
///  - Contains '@' → package canonical
///  - Otherwise → scan package names, validator aliases
pub(crate) async fn search_handler(
    State(state): State<SharedState>,
    Query(params): Query<SearchParams>,
) -> Response {
    let q = params.q.trim().to_string();
    if q.is_empty() {
        return Json(serde_json::json!({ "matches": Vec::<serde_json::Value>::new() }))
            .into_response();
    }

    let s = state.read().await;
    let mut matches: Vec<SearchMatch> = Vec::new();
    const MAX_RESULTS: usize = 10;

    // 1. All digits → block height
    if q.chars().all(|c| c.is_ascii_digit()) {
        if let Ok(height) = q.parse::<u64>() {
            if let Ok(Some(_)) = s.chain.get_block_by_height(height) {
                matches.push(SearchMatch {
                    kind: "block",
                    href: format!("/block/{}", height),
                    title: format!("Block #{}", height),
                    subtitle: "Block by height".into(),
                });
            }
        }
    }

    // 2. 0x + 40 hex → EVM address
    let stripped = q.strip_prefix("0x").unwrap_or(&q);
    if stripped.len() == 40 && stripped.chars().all(|c| c.is_ascii_hexdigit()) {
        let normalized = q.to_ascii_lowercase();
        matches.push(SearchMatch {
            kind: "address",
            href: format!("/address/{}", normalized),
            title: normalized.clone(),
            subtitle: "EVM address".into(),
        });
        // Check if it's a validator
        let clean = normalized
            .strip_prefix("0x")
            .unwrap_or(&normalized)
            .to_string();
        let is_validator = s.validator_registrations.contains_key(&normalized)
            || s.validator_registrations.contains_key(&clean)
            || s.validator_set
                .validators
                .iter()
                .any(|v| v.eth_address.eq_ignore_ascii_case(&normalized));
        if is_validator {
            matches.push(SearchMatch {
                kind: "validator",
                href: format!("/validator/{}", normalized),
                title: normalized.clone(),
                subtitle: "Validator".into(),
            });
        }
    }

    // 3. 0x + 64 hex → block hash or tx hash
    if stripped.len() == 64 && stripped.chars().all(|c| c.is_ascii_hexdigit()) {
        let hash_lower = q.to_ascii_lowercase();
        if let Ok(Some(block)) = s.chain.get_block_by_hash(&hash_lower) {
            matches.push(SearchMatch {
                kind: "block",
                href: format!("/block/{}", block.header.height),
                title: format!("Block #{}", block.header.height),
                subtitle: format!("hash: {}…", &hash_lower[..16]),
            });
        }
    }

    // 4. Contains '@' → package canonical
    if q.contains('@') && !q.starts_with("0x") {
        if let Ok(Some(record)) = s.chain.get_package(&q) {
            let status_str = match &record.status {
                PackageStatus::Verified => "verified",
                PackageStatus::Pending => "pending",
                PackageStatus::Quarantined { .. } => "quarantined",
                PackageStatus::Revoked { .. } => "revoked",
            };
            matches.push(SearchMatch {
                kind: "package",
                href: format!("/package/{}", urlencoding::encode(&q)),
                title: record.id.canonical(),
                subtitle: format!("status: {}", status_str),
            });
        } else if s.pending_pool.contains(&q) {
            matches.push(SearchMatch {
                kind: "package",
                href: format!("/package/{}", urlencoding::encode(&q)),
                title: q.clone(),
                subtitle: "pending".into(),
            });
        }
    }

    // 5. Free text — search validator aliases and publisher index
    if matches.is_empty()
        || (!q.starts_with("0x") && !q.chars().all(|c| c.is_ascii_digit()) && !q.contains('@'))
    {
        let q_lower = q.to_ascii_lowercase();
        // Package names are the primary free-text search target. The scan is
        // bounded; direct canonical lookup above remains available for older
        // entries beyond this window.
        if let Ok((packages, _)) = s.chain.list_packages(0, 1000, None, None) {
            for record in packages {
                if matches.len() >= MAX_RESULTS {
                    break;
                }
                let canonical = record.id.canonical();
                if canonical.to_ascii_lowercase().contains(&q_lower)
                    && !matches.iter().any(|m| m.title == canonical)
                {
                    matches.push(SearchMatch {
                        kind: "package",
                        href: format!("/package/{}", urlencoding::encode(&canonical)),
                        title: canonical,
                        subtitle: "committed package".into(),
                    });
                }
            }
        }
        // Scan validator aliases
        for (key, reg) in s.validator_registrations.iter() {
            if matches.len() >= MAX_RESULTS {
                break;
            }
            if reg.alias.to_ascii_lowercase().contains(&q_lower) || key.contains(&q_lower) {
                let addr = key.clone();
                if !matches.iter().any(|m| m.href.contains(&addr)) {
                    matches.push(SearchMatch {
                        kind: "validator",
                        href: format!("/validator/{}", addr),
                        title: if reg.alias.is_empty() {
                            addr.clone()
                        } else {
                            reg.alias.clone()
                        },
                        subtitle: format!("validator: {}", addr),
                    });
                }
            }
        }
        // Scan publisher index
        for stats in s.publisher_index.all_stats() {
            if matches.len() >= MAX_RESULTS {
                break;
            }
            let pubkey = &stats.pubkey;
            if pubkey.to_ascii_lowercase().contains(&q_lower)
                && !matches.iter().any(|m| m.href.contains(pubkey))
            {
                matches.push(SearchMatch {
                    kind: "publisher",
                    href: format!("/publisher/{}", urlencoding::encode(pubkey)),
                    title: pubkey.clone(),
                    subtitle: "publisher".into(),
                });
            }
        }
    }

    matches.truncate(MAX_RESULTS);
    Json(serde_json::json!({ "matches": matches })).into_response()
}

pub(crate) async fn bridge_status(State(state): State<SharedState>) -> impl IntoResponse {
    let s = state.read().await;
    Json(s.bridge_status.clone())
}

pub(crate) async fn bridge_anchors(State(state): State<SharedState>) -> impl IntoResponse {
    let s = state.read().await;

    let journal = crate::bridge_anchors::load(&s.config.data_dir);
    if !journal.is_empty() {
        let total = journal.len();
        return Json(serde_json::json!({
            "anchors": journal,
            "total": total,
            "proof_mode": "checkpoint-attestation",
        }));
    }

    Json(serde_json::json!({
        "anchors": [],
        "total": 0,
        "proof_mode": s.bridge_status.proof_mode,
        "note": "No persisted anchor records. Current bridge status is not historical evidence.",
    }))
}

pub(crate) async fn governance_proposals(
    State(state): State<SharedState>,
    Query(query): Query<crate::governance_api::GovernanceProposalsQuery>,
) -> impl IntoResponse {
    crate::governance_api::handle(state, query).await
}

/// GET /v1/reorgs — History of chain reorganizations
#[utoipa::path(
    get,
    path = "/v1/reorgs",
    tag = "Chain",
    responses(
        (status = 200, description = "Reorg history")
    )
)]
pub(crate) async fn reorgs(State(state): State<SharedState>) -> impl IntoResponse {
    let reorgs = state.read().await.reorgs.clone();
    Json(reorgs).into_response()
}

/// GET /v1/public/evidence/equivocation — evidence that a validator signed two
/// conflicting PBFT blocks, as observed by this node (ADR-016, detection only).
/// Each entry is self-contained and can be verified without trusting this node.
pub(crate) async fn list_equivocation_evidence(
    State(state): State<SharedState>,
) -> impl IntoResponse {
    let s = state.read().await;
    let monitor = &s.equivocation;
    Json(serde_json::json!({
        "detection_enabled": monitor.is_enabled(),
        "count": monitor.evidence_count(),
        "tracked_votes": monitor.tracked_votes(),
        "pending_votes": monitor.pending_votes(),
        "cached_headers": monitor.cached_headers(),
        "stats": monitor.stats(),
        "evidence": monitor.evidence(),
    }))
    .into_response()
}

/// GET /v1/public/evidence/equivocation/:evidence_id
pub(crate) async fn get_equivocation_evidence(
    State(state): State<SharedState>,
    Path(evidence_id): Path<String>,
) -> impl IntoResponse {
    let s = state.read().await;
    match s.equivocation.get(&evidence_id) {
        Some(evidence) => Json(evidence.clone()).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "unknown equivocation evidence id" })),
        )
            .into_response(),
    }
}

/// GET /v1/richlist — Top staked accounts
#[utoipa::path(
    get,
    path = "/v1/richlist",
    tag = "Diagnostics",
    responses(
        (status = 200, description = "Top accounts by stake")
    )
)]
pub(crate) async fn richlist(State(state): State<SharedState>) -> impl IntoResponse {
    let mut top: Vec<_> = state
        .read()
        .await
        .validator_registrations
        .values()
        .cloned()
        .collect();

    // Sort descending by stake
    top.sort_by_key(|v| std::cmp::Reverse(v.stake));

    // Truncate to top 500
    top.truncate(500);

    Json(top).into_response()
}
