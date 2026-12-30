// operator handlers, moved verbatim from api.rs (WP-5.1).

use super::*;

#[derive(Serialize)]
pub(crate) struct RuntimeConfigResponse {
    version: String,
    build: String,
    chain_id: String,
    /// Genesis identity currently applied to this node. This is public
    /// verification metadata; the node never exposes signing material.
    genesis_hash: String,
    /// True only when the active chain-spec policy pins came from a verified
    /// detached signature during startup.
    spec_signature_verified: bool,
    /// Whether an L1 RPC endpoint is configured. The endpoint itself is never
    /// returned through this public monitoring response.
    l1_rpc_configured: bool,
    network: String,
    profile: String,
    is_testnet: bool,
    is_validator: bool,
    registry_address: Option<String>,
    token_contract: Option<String>,
    staking_contract: Option<String>,
    /// Analysis work rewards (ValidatorRewards.sol) – emitted on Verified via pipeline hook.
    /// See workflow.md §9.12 for full mechanics (base 0.00001 CREG, points, isMandatory, performance feedback).
    validator_rewards_contract: Option<String>,
    /// Treasury address used to source rewards (from CregToken/ValidatorRewards). For monitoring.
    treasury_addr: Option<String>,
    cors_allowed_origins: Vec<String>,
    cors_allowed_methods: Vec<String>,
    cors_allow_credentials: bool,
    validator_registration_mode: String,
    validator_registration_note: String,
    validator_set_source: String,
    validator_set_sync_state: String,
    validator_set_last_finalized_source_block: Option<u64>,
    node_id: String,
    validator_pubkey: Option<String>,
    /// MAL-001: sandbox engine this validator will use ("firecracker", "nsjail",
    /// "dev-bypass", or "none").
    sandbox_engine: String,
    /// MAL-001: true when CREG_DEV_SANDBOX=true is active. Must be false on
    /// public validator profiles.
    sandbox_dev_bypass: bool,
    // Incentive emission counters (see §9.12 and §15)
    reward_emissions_succeeded: u64,
    reward_emissions_failed: u64,
    reward_emissions_skipped: u64,
    treasury_balance: u128,
    pending_rewards_estimate: u128,
    total_rewards_distributed: u128,
    rewards_pool_balance: u128,
    last_incentives_refresh: Option<u64>,
}

pub(crate) fn non_zero_address(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("0x0000000000000000000000000000000000000000")
    {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Small helper for treasury monitoring: query ERC20 balanceOf(treasury) via L1 RPC.
/// Returns 0 on any error (best effort, non-blocking for config/metrics).
pub(crate) async fn query_treasury_balance(
    rpc_url: &str,
    token_addr: &str,
    treasury_addr: &str,
) -> anyhow::Result<u128> {
    use alloy::primitives::Address;
    use alloy::sol;

    sol! {
        #[sol(rpc)]
        interface IERC20 {
            function balanceOf(address account) external view returns (uint256);
        }
    }

    let provider = crate::rpc_failover::build_l1_provider(rpc_url)?;
    let token: Address = token_addr.parse()?;
    let treasury: Address = treasury_addr.parse()?;

    let token_contract = IERC20::new(token, &provider);
    let bal = token_contract.balanceOf(treasury).call().await?._0;
    Ok(bal.to::<u128>())
}

pub(crate) async fn query_total_rewards_distributed(
    rpc_url: &str,
    rewards_addr: &str,
) -> anyhow::Result<u128> {
    use alloy::sol;

    sol! {
        #[sol(rpc)]
        interface IValidatorRewards {
            function totalRewardsDistributed() external view returns (uint256);
        }
    }

    let provider = crate::rpc_failover::build_l1_provider(rpc_url)?;
    let contract = IValidatorRewards::new(rewards_addr.parse()?, &provider);
    let val = contract.totalRewardsDistributed().call().await?._0;
    Ok(val.to::<u128>())
}

pub(crate) async fn query_rewards_pool(rpc_url: &str, pinning_addr: &str) -> anyhow::Result<u128> {
    use alloy::sol;

    sol! {
        #[sol(rpc)]
        interface IPinningRewards {
            function rewardsPool() external view returns (uint256);
        }
    }

    let provider = crate::rpc_failover::build_l1_provider(rpc_url)?;
    let contract = IPinningRewards::new(pinning_addr.parse()?, &provider);
    let val = contract.rewardsPool().call().await?._0;
    Ok(val.to::<u128>())
}

/// Refresh incentives values from L1 into state (treasury balance, total distributed, pool).
/// Best effort; called from background task or on-demand.
pub async fn refresh_incentives_status(
    state: Arc<tokio::sync::RwLock<crate::NodeState>>,
    config: &crate::config::NodeConfig,
) {
    if config.eth_rpc_url.is_empty() {
        return;
    }
    let rpc = &config.eth_rpc_url;

    // Treasury balance
    if let Some(tr) = &config.treasury_addr {
        if let Ok(bal) = query_treasury_balance(rpc, &config.token_addr, tr).await {
            let mut s = state.write().await;
            s.treasury_balance = bal;
        }
    }

    // ValidatorRewards total distributed
    if !config.validator_rewards_addr.trim().is_empty()
        && config.validator_rewards_addr != "0x0000000000000000000000000000000000000000"
    {
        if let Ok(total) =
            query_total_rewards_distributed(rpc, &config.validator_rewards_addr).await
        {
            let mut s = state.write().await;
            s.total_rewards_distributed = total;
        }
    }

    // Pinning pool if configured
    if let Some(pinning) = &config.pinning_rewards_addr {
        if !pinning.trim().is_empty() && pinning != "0x0000000000000000000000000000000000000000" {
            if let Ok(pool) = query_rewards_pool(rpc, pinning).await {
                let mut s = state.write().await;
                s.rewards_pool_balance = pool;
            }
        }
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    {
        let mut s = state.write().await;
        s.last_incentives_refresh = Some(now);
    }
}

pub(crate) async fn runtime_config(State(state): State<SharedState>) -> impl IntoResponse {
    let sandbox = validator::sandbox_backend::active_engine_status().await;
    let s = state.read().await;

    // Small L1 query for actual treasury monitoring (balance of treasury in token)
    // Run on demand; updates state for subsequent calls/metrics. Also refreshes pending est if possible.
    let treasury_bal = if let Some(tr) = &s.config.treasury_addr {
        let tok = &s.config.token_addr;
        let rpc = &s.config.eth_rpc_url;
        if let Ok(bal) = query_treasury_balance(rpc, tok, tr).await {
            let mut sw = state.write().await;
            sw.treasury_balance = bal;
            bal
        } else {
            s.treasury_balance
        }
    } else {
        s.treasury_balance
    };
    // For pending estimate, we can leave as-is or add similar contract query in future micro.
    let pending_est = s.pending_rewards_estimate;
    let chain_id = if s.config.chain_id.is_empty() {
        if s.config.is_testnet {
            "creg-testnet-1".to_string()
        } else {
            "creg-mainnet-1".to_string()
        }
    } else {
        s.config.chain_id.clone()
    };
    let network = if s.config.is_testnet {
        "testnet"
    } else {
        "mainnet"
    };
    Json(RuntimeConfigResponse {
        version: env!("CARGO_PKG_VERSION").to_string(),
        build: format!("v{}", env!("CARGO_PKG_VERSION")),
        chain_id,
        genesis_hash: s.config.network_genesis_hash.clone(),
        spec_signature_verified: s.config.namespace_authority_policy_source_verified,
        l1_rpc_configured: !s.config.eth_rpc_url.trim().is_empty(),
        network: network.to_string(),
        profile: network.to_string(),
        is_testnet: s.config.is_testnet,
        is_validator: s.config.is_validator,
        registry_address: non_zero_address(&s.config.registry_addr),
        token_contract: non_zero_address(&s.config.token_addr),
        staking_contract: non_zero_address(&s.config.staking_addr),
        validator_rewards_contract: non_zero_address(&s.config.validator_rewards_addr),
        treasury_addr: s.config.treasury_addr.clone(),
        cors_allowed_origins: s.config.cors.allowed_origins.clone(),
        cors_allowed_methods: s.config.cors.allowed_methods.clone(),
        cors_allow_credentials: s.config.cors.allow_credentials,
        validator_registration_mode: "staking-plus-identity-sync".to_string(),
        validator_registration_note: "Stake on-chain, register your validator EVM address, node ID, and Ed25519 pubkey with /v1/validators/register, then wait for the chain-synced validator-set worker to observe your active membership before you participate in consensus.".to_string(),
        validator_set_source: s.validator_set_sync.mode.clone(),
        validator_set_sync_state: s.validator_set_sync.state.clone(),
        validator_set_last_finalized_source_block: s
            .validator_set_sync
            .last_finalized_source_block,
        node_id: s.config.node_id.clone(),
        validator_pubkey: s.config.validator_privkey.as_ref().and_then(|pk| {
            let raw = pk.expose_secret().strip_prefix("0x").unwrap_or(pk.expose_secret());
            if let Ok(bytes) = hex::decode(raw) {
                if let Ok(sk) = common::crypto::SigningKey::from_seed(
                    common::crypto::SignatureScheme::Ed25519,
                    &bytes,
                ) {
                    return Some(sk.public_key().to_hex());
                }
            }
            None
        }),
        sandbox_engine: sandbox.engine,
        sandbox_dev_bypass: sandbox.dev_bypass,
        reward_emissions_succeeded: s.reward_emissions_succeeded,
        reward_emissions_failed: s.reward_emissions_failed,
        reward_emissions_skipped: s.reward_emissions_skipped,
        treasury_balance: treasury_bal,
        pending_rewards_estimate: pending_est,
        total_rewards_distributed: s.total_rewards_distributed,
        rewards_pool_balance: s.rewards_pool_balance,
        last_incentives_refresh: s.last_incentives_refresh,
    })
}

pub(crate) async fn get_nodes(State(state): State<SharedState>) -> impl IntoResponse {
    let s = state.read().await;
    let node_id = s.config.node_id.clone();

    // Convert current validator set to API response, marking "self" where appropriate.
    let mut resp = s.validator_set.validators.clone();
    for v in &mut resp {
        if v.id == node_id {
            v.status = "self".into();
        }
    }

    Json(resp)
}

pub(crate) async fn p2p_status(
    State(state): State<SharedState>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    let s = state.read().await;

    // Operator key header allows full peer list exposure (e.g. for monitoring).
    let operator_pubkey = std::env::var("CREG_OPERATOR_PUBKEY").unwrap_or_default();
    let caller_key = headers
        .get("X-Operator-Key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let is_operator = !operator_pubkey.is_empty() && caller_key == operator_pubkey;

    if is_operator {
        // Full topology for authenticated operators.
        Json(serde_json::json!({
            "peer_count": s.p2p_status.peers.len(),
            "peers": s.p2p_status.peers,
            "protocols": s.p2p_status.protocols,
        }))
    } else {
        // Aggregate-only for public callers — include an empty `peers` array
        // so clients (web explorer) that access `p2pStatus.peers.length` don't
        // crash with "Cannot read properties of undefined".
        let empty_peers: Vec<String> = vec![];
        Json(serde_json::json!({
            "peer_count": s.p2p_status.peers.len(),
            "peers": empty_peers,
            "protocols": s.p2p_status.protocols,
        }))
    }
}

pub(crate) async fn governance_submit(
    State(state): State<SharedState>,
    Json(body): Json<crate::governance_api::GovernanceSubmitBody>,
) -> impl IntoResponse {
    crate::governance_api::handle_submit(state, body).await
}

pub(crate) async fn governance_vote(
    State(state): State<SharedState>,
    Path(id): Path<u64>,
    Json(body): Json<crate::governance_api::GovernanceVoteBody>,
) -> impl IntoResponse {
    crate::governance_api::handle_vote(state, id, body).await
}

pub(crate) async fn governance_execute(
    State(state): State<SharedState>,
    Path(id): Path<u64>,
) -> impl IntoResponse {
    crate::governance_api::handle_execute(state, id).await
}

pub(crate) async fn submit_audit(
    Path(id): Path<u64>,
    Json(_audit): Json<AuditSubmission>,
) -> impl IntoResponse {
    // No model-proof verifier, deployed Appeal transaction path, or durable
    // outbox is wired here. Do not acknowledge a submission that cannot run.
    (StatusCode::NOT_IMPLEMENTED, Json(serde_json::json!({
        "status": "unavailable",
        "appeal_id": id,
        "error": "Audit finalization is unavailable until the real proof verifier and Appeal contract delivery are configured"
    }))).into_response()
}

/// `POST /v1/operator/witness-replay` — P4-06 shadow mode.
///
/// Accepts a signed `TriggerWitnessV1`, replays it through Zone 3 with the
/// witness trigger, records the guard outcome and returns the comparison.
/// This is a diagnostic surface only: it never votes, proposes a block or
/// changes package status. Off unless `CREG_WITNESS_REPLAY=shadow`.
#[derive(Deserialize)]
pub(crate) struct WitnessReplayBody {
    witness: common::TriggerWitnessV1,
}

pub(crate) async fn replay_witness(
    State(state): State<SharedState>,
    Json(body): Json<WitnessReplayBody>,
) -> Response {
    use crate::witness_replay::{
        PeerWitnessReplay, WitnessReplayArtifact, WitnessReplayMode, WitnessReplayStatus,
        WitnessReplayTarget,
    };

    let replay = match PeerWitnessReplay::from_env() {
        Ok(replay) => replay,
        Err(error) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: format!("witness replay is enabled but unavailable: {error}"),
                }),
            )
                .into_response()
        }
    };
    if replay.mode() == WitnessReplayMode::Off {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: format!(
                    "witness replay is disabled; set {}=shadow to enable the shadow-only flow",
                    crate::witness_replay::WITNESS_REPLAY_ENV
                ),
            }),
        )
            .into_response();
    }

    let witness = body.witness;
    if let Err(error) = witness.validate_wire_budget() {
        return bad_request(format!("invalid TriggerWitnessV1: {error}"));
    }
    let canonical = witness.package_canonical.trim().to_string();

    // Copy everything the replay needs out of the state lock before any await.
    let prepared = {
        let s = state.read().await;
        let tip = match s.chain.tip_height() {
            Ok(tip) => tip,
            Err(error) => return server_err(error.to_string()),
        };
        let record = match s.chain.get_package(&canonical) {
            Ok(Some(record)) => record,
            Ok(None) => return not_found(format!("package {canonical} is not committed")),
            Err(error) => return server_err(error.to_string()),
        };
        let Some(manifest) = record.manifest.clone() else {
            return bad_request(format!(
                "committed record for {canonical} has no stored manifest; witness replay needs it"
            ));
        };
        let Some(params) = s.config.consensus_params.clone() else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "witness replay needs the signature-verified chain-spec consensus parameters"
                        .into(),
                }),
            )
                .into_response();
        };
        let height = tip.saturating_add(1);
        let validators = match crate::validator_set_history::verification_set_at(
            &s.config.data_dir,
            height,
            &s.validator_set_bootstrap,
        ) {
            Ok(set) => set.validators,
            Err(error) => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(ErrorResponse {
                        error: format!("validator set at height {height} is unavailable: {error}"),
                    }),
                )
                    .into_response()
            }
        };
        (
            s.chain.clone(),
            record,
            manifest,
            params,
            validators,
            height,
            s.config.ipfs_url.clone(),
        )
    };
    let (chain, record, manifest, params, validators, height, ipfs_url) = prepared;

    let tarball = match crate::witness_replay::fetch_witness_artifact(
        &record.ipfs_cid,
        &ipfs_url,
        &record.content_hash,
    )
    .await
    {
        Ok(tarball) => tarball,
        Err(error) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: format!("committed artifact is unavailable: {error:#}"),
                }),
            )
                .into_response()
        }
    };

    let report = match replay
        .review(
            &chain,
            &witness,
            WitnessReplayTarget {
                package_canonical: &canonical,
                content_hash: &record.content_hash,
            },
            &validators,
            height,
            &params,
            WitnessReplayArtifact {
                tarball: &tarball,
                manifest: &manifest,
            },
        )
        .await
    {
        Ok(report) => report,
        Err(error) => return server_err(format!("witness replay failed locally: {error:#}")),
    };

    let code = match report.status {
        WitnessReplayStatus::Reproduced | WitnessReplayStatus::CachedReproduced => StatusCode::OK,
        WitnessReplayStatus::Inconclusive => StatusCode::OK,
        WitnessReplayStatus::NotReproduced
        | WitnessReplayStatus::CachedNotReproduced
        | WitnessReplayStatus::Rejected => StatusCode::CONFLICT,
        WitnessReplayStatus::Unavailable | WitnessReplayStatus::Disabled => {
            StatusCode::SERVICE_UNAVAILABLE
        }
    };
    (
        code,
        Json(serde_json::json!({
            "status": report.status.as_str(),
            "mode": replay.mode().as_str(),
            "package_canonical": canonical,
            "content_hash": record.content_hash,
            "height": height,
            "witness_digest": report.witness_digest,
            "graph_digest": report.graph_digest,
            "observed_violations": report.observed_violations,
            "replays_used": report.replays_used,
            "backend": report.backend,
            "detail": report.detail,
        })),
    )
        .into_response()
}
