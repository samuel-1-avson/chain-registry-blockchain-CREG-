// handlers (moved verbatim from main.rs, WP-5.2).

use super::*;

/// Base PoW difficulty — leading zero bits required in SHA-256(challenge || nonce).
/// 20 bits ≈ 1M hashes ≈ ~1 second on a modern browser. Rises with load.
pub(crate) const POW_DIFFICULTY: u8 = 20;

/// Challenge validity window.
pub(crate) const POW_TTL: Duration = Duration::from_secs(120);

/// Default loopback admin listener (`ECA-32`).
pub(crate) const DEFAULT_ADMIN_BIND: &str = "127.0.0.1:9086";

/// HTML faucet page
pub(crate) async fn index_page() -> impl IntoResponse {
    Html(include_str!("faucet.html"))
}

/// Small inline favicon so browsers do not fall back to a missing default asset.
pub(crate) async fn favicon() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "image/svg+xml")],
        "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>💧</text></svg>",
    )
}

pub(crate) fn parse_address(value: &str, field_name: &str) -> Result<Address, String> {
    value
        .parse::<Address>()
        .map_err(|e| format!("Invalid {}: {}", field_name, e))
}

/// Gas ceilings for faucet transfers; estimates above them are refused.
pub(crate) const TOKEN_TRANSFER_GAS_CEILING: u64 = 150_000;

pub(crate) const NATIVE_TRANSFER_GAS_CEILING: u64 = 100_000;

/// How long a drip request waits for a final receipt before answering
/// "pending" (background recovery finishes it; there is no give-up).
pub(crate) const TRANSFER_CONFIRMATION_WAIT: Duration = Duration::from_secs(180);

/// l1-tx correlation id for one side of a claim.
pub(crate) fn faucet_signer_request_id(claim_id: i64, is_token: bool) -> String {
    format!(
        "faucet:{claim_id}:{}",
        if is_token { "token" } else { "native" }
    )
}

/// Send one side of a claim through the single-writer signer actor (`ECA-28`)
/// and wait for its final state. The claim ledger journals the hash as soon
/// as the transaction is signed and follows fee-bump replacements.
pub(crate) async fn send_via_signer(
    state: &AppState,
    claim_id: i64,
    is_token: bool,
    to: Address,
    value: U256,
    input: Bytes,
    gas_ceiling: u64,
) -> Result<String, String> {
    let label = if is_token { "tCREG" } else { "Native ETH" };
    let request_id = faucet_signer_request_id(claim_id, is_token);
    let limiter = &state.rate_limiter;

    let estimate_request = TransactionRequest::default()
        .with_from(state.signer.address())
        .with_to(to)
        .with_value(value)
        .with_input(input.clone());
    let provider = live_read_provider(&state.config)?;
    let estimated = match provider.estimate_gas(&estimate_request).await {
        Ok(estimated) if estimated <= gas_ceiling => estimated,
        Ok(_) | Err(_) => {
            let _ = limiter.mark_transfer_failed(claim_id, is_token, "").await;
            return Err(format!(
                "{label} transfer gas estimate failed or exceeded the policy ceiling; no transaction was sent"
            ));
        }
    };
    let gas_limit = estimated.saturating_add(estimated / 5).min(gas_ceiling);

    let ticket = match state
        .signer
        .submit(SubmitRequest {
            request_id: request_id.clone(),
            to,
            value,
            input,
            gas_limit,
        })
        .await
    {
        Ok(ticket) => ticket,
        Err(SubmitError::Unavailable(detail)) => {
            // The actor may have signed before stopping; background recovery
            // reads the l1-tx ledger and finishes or fails the claim.
            error!("{label} faucet signer unavailable for claim {claim_id}: {detail}");
            return Err(format!(
                "{label} transfer could not be confirmed as sent; it is held for recovery"
            ));
        }
        Err(other) => {
            // Refused before anything was accepted by the network.
            let _ = limiter.mark_transfer_failed(claim_id, is_token, "").await;
            return Err(format!("{label} transfer was not sent: {other}"));
        }
    };
    let first_hash = ticket.tx_hash.to_string();
    let journaled = if is_token {
        limiter.mark_token_submitted(claim_id, &first_hash).await
    } else {
        limiter.mark_native_submitted(claim_id, &first_hash).await
    };
    if let Err(err) = journaled {
        error!(
            "{label} transfer {first_hash} was signed but its submitted state could not be journaled: {err}"
        );
        return Err(format!(
            "{label} transfer {first_hash} was sent; durable receipt recovery is required"
        ));
    }

    let deadline = Instant::now() + TRANSFER_CONFIRMATION_WAIT;
    loop {
        match state.signer.status(&request_id).await {
            Ok(Some(row)) => {
                let current = row
                    .current_tx_hash()
                    .map(|hash| hash.to_string())
                    .unwrap_or_else(|| first_hash.clone());
                if current != first_hash {
                    if let Err(err) = limiter
                        .follow_replacement_hash(claim_id, is_token, &current)
                        .await
                    {
                        warn!("could not journal replacement hash {current}: {err}");
                    }
                }
                match row.state {
                    TxState::Confirmed => return Ok(current),
                    TxState::Reverted => {
                        limiter
                            .mark_transfer_failed(claim_id, is_token, &current)
                            .await
                            .map_err(|err| {
                                format!("{label} transfer reverted but failure journaling failed: {err}")
                            })?;
                        return Err(format!("{label} transfer transaction {current} reverted"));
                    }
                    TxState::Displaced | TxState::Rejected => {
                        let _ = limiter
                            .mark_transfer_failed(claim_id, is_token, &current)
                            .await;
                        return Err(format!(
                            "{label} transfer {current} was displaced before it was mined"
                        ));
                    }
                    TxState::Signed | TxState::Pending | TxState::Included => {}
                }
            }
            Ok(None) => {}
            Err(err) => warn!("could not read the l1-tx ledger for claim {claim_id}: {err}"),
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "{label} transfer {first_hash} is still pending; background recovery will confirm it"
            ));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

pub(crate) async fn execute_token_transfer(
    state: &AppState,
    claim_id: i64,
    to_address: &str,
) -> Result<String, String> {
    let token_address = parse_address(&state.config.token_contract, "token contract")?;
    let recipient = parse_address(to_address, "recipient address")?;
    let input: Bytes = IERC20::transferCall {
        to: recipient,
        amount: U256::from(state.config.drip_amount),
    }
    .abi_encode()
    .into();
    send_via_signer(
        state,
        claim_id,
        true,
        token_address,
        U256::ZERO,
        input,
        TOKEN_TRANSFER_GAS_CEILING,
    )
    .await
}

pub(crate) async fn execute_native_transfer(
    state: &AppState,
    claim_id: i64,
    to_address: &str,
) -> Result<String, String> {
    let recipient = parse_address(to_address, "recipient address")?;
    send_via_signer(
        state,
        claim_id,
        false,
        recipient,
        U256::from(state.config.native_drip_amount),
        Bytes::new(),
        NATIVE_TRANSFER_GAS_CEILING,
    )
    .await
}

/// Issue a stateless proof-of-work challenge bound to the requester's IP
/// bucket (`ECA-31`). Issuance is rate-limited per IP and its difficulty
/// rises with the global issuance rate.
pub(crate) async fn get_challenge(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let client_ip =
        client_ip_from_request(peer_addr.ip(), &headers, &state.config.trusted_proxy_cidrs);
    match state.pow.issue(&client_ip) {
        Some((challenge, difficulty)) => (
            StatusCode::OK,
            JsonResponse(ChallengeResponse {
                challenge,
                difficulty,
                ttl_secs: state.pow.ttl().as_secs(),
            }),
        )
            .into_response(),
        None => {
            counter!("faucet_rate_limited_total", "reason" => "challenge_rate").increment(1);
            (
                StatusCode::TOO_MANY_REQUESTS,
                JsonResponse(serde_json::json!({
                    "error": "Too many challenge requests from this network; try again in a minute."
                })),
            )
                .into_response()
        }
    }
}

/// Handle drip request
pub(crate) async fn handle_drip(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<DripRequest>,
) -> impl IntoResponse {
    // ── Operator pause check ──────────────────────────────────────────────────
    if state.is_paused.load(Ordering::Relaxed) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            JsonResponse(DripResponse::error(
                "Faucet is temporarily paused by the operator. Please try again later.",
            )),
        );
    }

    let address = request.address.to_lowercase();
    let client_ip =
        client_ip_from_request(peer_addr.ip(), &headers, &state.config.trusted_proxy_cidrs);

    // ── PoW validation ────────────────────────────────────────────────────────
    let pow_enabled = std::env::var("FAUCET_POW_DISABLED").unwrap_or_default() != "true";
    if pow_enabled {
        let challenge = match &request.challenge {
            Some(c) => c.clone(),
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    JsonResponse(DripResponse::error(
                        "Missing proof-of-work challenge. Call GET /api/challenge first.",
                    )),
                );
            }
        };

        let nonce = match &request.nonce {
            Some(n) => n.clone(),
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    JsonResponse(DripResponse::error("Missing proof-of-work nonce.")),
                );
            }
        };

        // Stateless check (tag, IP binding, freshness, work), then durable
        // single-use redemption so a solved challenge cannot be replayed.
        let verified = match state.pow.verify(&challenge, &nonce, &client_ip) {
            Ok(verified) => verified,
            Err(pow::PowError::InsufficientWork) => {
                counter!("faucet_pow_failures_total", "reason" => "invalid_solution").increment(1);
                return (
                    StatusCode::BAD_REQUEST,
                    JsonResponse(DripResponse::error("Invalid proof-of-work solution.")),
                );
            }
            Err(reason) => {
                counter!("faucet_pow_failures_total", "reason" => reason.metric_reason())
                    .increment(1);
                return (
                    StatusCode::BAD_REQUEST,
                    JsonResponse(DripResponse::error(
                        "Unknown or expired challenge. Request a new one.",
                    )),
                );
            }
        };
        match state
            .rate_limiter
            .redeem_pow_challenge(&verified.challenge_id, state.pow.ttl())
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                counter!("faucet_pow_failures_total", "reason" => "replayed").increment(1);
                return (
                    StatusCode::BAD_REQUEST,
                    JsonResponse(DripResponse::error(
                        "This challenge was already used. Request a new one.",
                    )),
                );
            }
            Err(err) => {
                error!("Could not record proof-of-work redemption: {:#}", err);
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    JsonResponse(DripResponse::error(
                        "The faucet ledger is temporarily unavailable; no funds were sent.",
                    )),
                );
            }
        }
    }

    // Validate address format
    if !is_valid_recipient(&address) {
        return (
            StatusCode::BAD_REQUEST,
            JsonResponse(DripResponse::error("Invalid Ethereum address format")),
        );
    }

    // Balance reads gate a real transfer. An RPC error must never be treated
    // as a zero balance or as permission to send.
    let token_balance = match get_token_balance(&state.config, &address).await {
        Ok(balance) => balance,
        Err(err) => {
            error!(
                "Could not read recipient token balance before drip: {}",
                err
            );
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                JsonResponse(DripResponse::error(
                    "The token balance service is temporarily unavailable; no funds were sent.",
                )),
            );
        }
    };
    let native_balance = if state.config.native_drip_amount > 0 {
        match get_native_balance(&state.config, &address).await {
            Ok(balance) => Some(balance),
            Err(err) => {
                error!(
                    "Could not read recipient native balance before drip: {}",
                    err
                );
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    JsonResponse(DripResponse::error(
                        "The native balance service is temporarily unavailable; no funds were sent.",
                    )),
                );
            }
        }
    } else {
        None
    };

    // Check the resulting balance, not only the pre-transfer balance. This
    // prevents a fixed drip from carrying a recipient over the configured cap.
    let should_send_token = post_balance_within_cap(
        token_balance,
        state.config.drip_amount,
        state.config.max_balance,
    );
    let should_send_native = if state.config.native_drip_amount == 0 {
        false
    } else {
        native_balance.is_some_and(|balance| {
            post_balance_within_cap(
                balance,
                state.config.native_drip_amount,
                state.config.native_max_balance,
            )
        })
    };

    if should_send_token && !state.token_claims_enabled() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            JsonResponse(DripResponse::error(
                "The faucet distribution gate, ledger, or governed token policy is not ready; no tCREG was sent.",
            )),
        );
    }

    if should_send_token {
        match get_token_balance(&state.config, &state.config.faucet_address).await {
            Ok(faucet_balance) => match hot_wallet_state(
                faucet_balance,
                state.config.token_hot_wallet_float_wei.unwrap_or_default(),
                state.config.drip_amount,
            ) {
                HotWalletState::Serviceable => {}
                HotWalletState::AboveApprovedFloat => {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        JsonResponse(DripResponse::error(
                            "Faucet balance exceeds the approved hot-wallet float; reconcile it with Governance before serving claims.",
                        )),
                    );
                }
                HotWalletState::OutOfFunds => {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        JsonResponse(DripResponse::error(
                            "Faucet is out of tCREG. An operator must fund the faucet wallet before more token drips are possible.",
                        )),
                    );
                }
            },
            Err(err) => {
                error!("Could not read faucet token balance before drip: {}", err);
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    JsonResponse(DripResponse::error(
                        "The faucet balance service is temporarily unavailable; no funds were sent.",
                    )),
                );
            }
        }
    }

    if should_send_native {
        match get_native_balance(&state.config, &state.config.faucet_address).await {
            Ok(faucet_native) if faucet_native >= state.config.native_drip_amount => {}
            Ok(_) => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    JsonResponse(DripResponse::error(
                        "Faucet is out of testnet ETH for gas drips. Fund the faucet wallet with Sepolia ETH.",
                    )),
                );
            }
            Err(err) => {
                error!("Could not read faucet native balance before drip: {}", err);
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    JsonResponse(DripResponse::error(
                        "The faucet native balance service is temporarily unavailable; no funds were sent.",
                    )),
                );
            }
        }
    }

    if !should_send_token && !should_send_native {
        let token_msg = format!("{} tCREG", token_balance / 10_u128.pow(18));
        let native_msg = native_balance
            .map(|balance| format!("{:.4} ETH", balance as f64 / 10_f64.powi(18)))
            .unwrap_or_else(|| "sufficient testnet ETH".to_string());
        return (
            StatusCode::BAD_REQUEST,
            JsonResponse(DripResponse {
                success: false,
                message: format!(
                    "Address already has enough test funds for now ({}, {}).",
                    token_msg, native_msg
                ),
                error: None,
                tx_hash: None,
                amount: None,
                retry_after_seconds: None,
                cooldown_seconds: None,
                token_tx_hash: None,
                native_tx_hash: None,
                token_amount: None,
                native_amount: None,
            }),
        );
    }

    // Reserve durable address/IP cooldowns and token budgets in one transaction
    // before any transfer. Reserved amounts continue to count against policy
    // after a process restart, including when a transfer outcome needs review.
    let claim_id = match state
        .rate_limiter
        .claim(
            &address,
            &client_ip,
            Duration::from_secs(state.config.cooldown_secs),
            Duration::from_secs(state.config.ip_cooldown_secs),
            if should_send_token {
                state.config.drip_amount
            } else {
                0
            },
            if should_send_native {
                state.config.native_drip_amount
            } else {
                0
            },
            state.config.token_allocation_wei,
            state.config.token_daily_cap_wei,
            state.config.token_address_lifetime_cap_wei,
        )
        .await
    {
        Ok(Ok(claim_id)) => claim_id,
        Ok(Err(rejection)) => {
            let reason = if rejection.message.starts_with("IP rate limit:") {
                "ip"
            } else if rejection.message.contains("allocation")
                || rejection.message.contains("distribution cap")
                || rejection.message.contains("lifetime tCREG")
            {
                "budget"
            } else {
                "address"
            };
            counter!("faucet_rate_limited_total", "reason" => reason).increment(1);
            return (
                StatusCode::TOO_MANY_REQUESTS,
                JsonResponse(DripResponse {
                    retry_after_seconds: Some(rejection.retry_after_seconds),
                    cooldown_seconds: Some(rejection.cooldown_seconds),
                    ..DripResponse::error(rejection.message)
                }),
            );
        }
        Err(err) => {
            error!("Durable faucet claim reservation failed: {}", err);
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                JsonResponse(DripResponse::error(
                    "Faucet accounting storage is unavailable; no funds were sent.",
                )),
            );
        }
    };

    let mut token_tx_hash = None;
    let mut native_tx_hash = None;
    let mut parts = Vec::new();
    let mut failures = Vec::new();

    if should_send_native {
        match execute_native_transfer(&state, claim_id, &address).await {
            Ok(tx_hash) => {
                if let Err(err) = state
                    .rate_limiter
                    .confirm_native_transfer(claim_id, &tx_hash)
                    .await
                {
                    error!(
                        "Native faucet transfer {} confirmed but durable ledger update failed: {}",
                        tx_hash, err
                    );
                    failures.push(
                        "native transfer confirmed; durable ledger update needs reconciliation"
                            .to_string(),
                    );
                }
                match get_native_balance(&state.config, &address).await {
                    Ok(post_balance) if post_balance <= state.config.native_max_balance => {}
                    Ok(post_balance) => {
                        warn!(
                            "Confirmed faucet native transfer {} left recipient {} at {} wei, above configured cap {} wei",
                            tx_hash, address, post_balance, state.config.native_max_balance
                        );
                        failures.push(
                            "confirmed native transfer exceeded the recipient balance cap"
                                .to_string(),
                        );
                    }
                    Err(err) => {
                        warn!("Could not verify recipient balance after confirmed native transfer {}: {}", tx_hash, err);
                        failures.push("confirmed native transfer; post-transfer balance could not be verified".to_string());
                    }
                }
                parts.push(format!(
                    "{:.4} ETH for gas",
                    state.config.native_drip_amount as f64 / 10_f64.powi(18)
                ));
                native_tx_hash = Some(tx_hash);
                counter!("faucet_native_drips_total").increment(1);
            }
            Err(err) => {
                error!("Native gas drip failed: {}", err);
                failures.push(format!("native ETH: {}", err));
                counter!("faucet_failures_total", "kind" => "native").increment(1);
            }
        }
    }

    if should_send_token {
        match execute_token_transfer(&state, claim_id, &address).await {
            Ok(tx_hash) => {
                if let Err(err) = state
                    .rate_limiter
                    .confirm_token_transfer(claim_id, &tx_hash)
                    .await
                {
                    error!(
                        "tCREG faucet transfer {} confirmed but durable ledger update failed: {}",
                        tx_hash, err
                    );
                    failures.push(
                        "tCREG transfer confirmed; durable ledger update needs reconciliation"
                            .to_string(),
                    );
                }
                match get_token_balance(&state.config, &address).await {
                    Ok(post_balance) if post_balance <= state.config.max_balance => {}
                    Ok(post_balance) => {
                        warn!(
                            "Confirmed faucet token transfer {} left recipient {} at {} wei, above configured cap {} wei",
                            tx_hash, address, post_balance, state.config.max_balance
                        );
                        failures.push(
                            "confirmed token transfer exceeded the recipient balance cap"
                                .to_string(),
                        );
                    }
                    Err(err) => {
                        warn!(
                            "Could not verify recipient balance after confirmed transfer {}: {}",
                            tx_hash, err
                        );
                        failures.push(
                            "confirmed token transfer; post-transfer balance could not be verified"
                                .to_string(),
                        );
                    }
                }
                parts.push(format!(
                    "{} tCREG",
                    state.config.drip_amount / 10_u128.pow(18)
                ));
                token_tx_hash = Some(tx_hash);
                counter!("faucet_token_drips_total").increment(1);
            }
            Err(err) => {
                error!("Token drip failed: {}", err);
                failures.push(format!("tCREG: {}", err));
                counter!("faucet_failures_total", "kind" => "token").increment(1);
            }
        }
    }

    if token_tx_hash.is_some() || native_tx_hash.is_some() {
        counter!("faucet_drips_total").increment(1);

        info!(
            "Dripped {} to {}{}{}",
            parts.join(" + "),
            address,
            token_tx_hash
                .as_ref()
                .map(|tx| format!(" (token tx: {})", tx))
                .unwrap_or_default(),
            native_tx_hash
                .as_ref()
                .map(|tx| format!(" (gas tx: {})", tx))
                .unwrap_or_default()
        );

        let token_amount = token_tx_hash
            .as_ref()
            .map(|_| state.config.drip_amount / 10_u128.pow(18));
        let native_amount = native_tx_hash.as_ref().map(|_| {
            format!(
                "{:.4}",
                state.config.native_drip_amount as f64 / 10_f64.powi(18)
            )
        });
        (
            StatusCode::OK,
            JsonResponse(DripResponse {
                success: true,
                message: if failures.is_empty() {
                    format!("Sent {}.", parts.join(" + "))
                } else {
                    format!(
                        "Sent {}. Partial issue: {}",
                        parts.join(" + "),
                        failures.join("; ")
                    )
                },
                error: None,
                tx_hash: token_tx_hash.clone().or_else(|| native_tx_hash.clone()),
                amount: Some(parts.join(" + ")),
                retry_after_seconds: None,
                cooldown_seconds: Some(state.config.cooldown_secs),
                token_tx_hash,
                native_tx_hash,
                token_amount: token_amount.map(|amount| amount.to_string()),
                native_amount,
            }),
        )
    } else {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            JsonResponse(DripResponse {
                success: false,
                message: if failures.is_empty() {
                    "Faucet transfer failed for an unknown reason.".to_string()
                } else {
                    format!("Faucet transfer failed: {}", failures.join("; "))
                },
                error: Some(if failures.is_empty() {
                    "unknown_error".to_string()
                } else {
                    failures.join("; ")
                }),
                tx_hash: None,
                amount: None,
                retry_after_seconds: None,
                cooldown_seconds: None,
                token_tx_hash: None,
                native_tx_hash: None,
                token_amount: None,
                native_amount: None,
            }),
        )
    }
}

pub(crate) fn supply_holder_address(configured: &str, name: &str) -> anyhow::Result<String> {
    let value = configured.trim();
    value.parse::<Address>().with_context(|| {
        format!("invalid or missing {name} address for public supply reporting")
    })?;
    Ok(value.to_ascii_lowercase())
}

pub(crate) async fn supply_holder_balance(
    client: &reqwest::Client,
    config: &FaucetConfig,
    token_address: &str,
    holder_address: &str,
    block_tag: &str,
) -> anyhow::Result<u128> {
    let data = format!("0x70a08231{:0>64}", holder_address.trim_start_matches("0x"));
    eth_call_u128(client, config, token_address, &data, block_tag).await
}

pub(crate) async fn load_verified_public_supply(
    state: &AppState,
) -> anyhow::Result<serde_json::Value> {
    if !state.ledger_reconciled() {
        anyhow::bail!("faucet ledger is not reconciled");
    }
    let config = &state.config;
    let treasury = supply_holder_address(&config.treasury_address, "treasury")?;
    let governance = supply_holder_address(&config.governance_address, "governance")?;
    let staking = supply_holder_address(&config.staking_address, "staking")?;
    let faucet = supply_holder_address(&config.faucet_address, "faucet")?;
    let token = supply_holder_address(&config.token_contract, "token contract")?;
    let chain_id = i64::try_from(config.chain_id).context("chain ID exceeds database range")?;
    let (block, saved_hash, faucet_balance, total_supply, reconciled_at) = state
        .rate_limiter
        .reconciled_supply_snapshot(chain_id, &token)
        .await?
        .context("no verified supply snapshot is available")?;
    let block = u64::try_from(block).context("verified supply block is negative")?;
    if total_supply > MAX_TESTNET_TOKEN_SUPPLY_WEI {
        anyhow::bail!("verified total supply exceeds the testnet cap");
    }
    let block_tag = format!("0x{block:x}");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .build()
        .context("construct supply read client")?;
    let canonical = history_rpc_request(
        &client,
        config,
        "eth_getBlockByNumber",
        serde_json::json!([block_tag.clone(), false]),
    )
    .await?;
    let canonical_hash = canonical
        .get("hash")
        .and_then(serde_json::Value::as_str)
        .context("verified supply block has no canonical hash")?;
    if !canonical_hash.eq_ignore_ascii_case(&saved_hash) {
        anyhow::bail!("verified supply block is no longer canonical");
    }
    let treasury_balance =
        supply_holder_balance(&client, config, &token, &treasury, &block_tag).await?;
    let governance_balance =
        supply_holder_balance(&client, config, &token, &governance, &block_tag).await?;
    let staking_balance =
        supply_holder_balance(&client, config, &token, &staking, &block_tag).await?;
    let named_balance = [
        treasury_balance,
        faucet_balance,
        governance_balance,
        staking_balance,
    ]
    .into_iter()
    .try_fold(0_u128, |sum, balance| sum.checked_add(balance))
    .context("named supply balances overflow")?;
    let other_balance = total_supply
        .checked_sub(named_balance)
        .context("named supply balances exceed verified total supply")?;
    let capacity = MAX_TESTNET_TOKEN_SUPPLY_WEI
        .checked_sub(total_supply)
        .context("verified total supply exceeds the testnet cap")?;
    Ok(serde_json::json!({
        "status": "available",
        "source": "verified_production_ledger_and_exact_block_sepolia_reads",
        "chain_id": config.chain_id,
        "block_number": block,
        "block_hash": saved_hash,
        "reconciled_at": reconciled_at,
        "token_contract": token,
        "total_supply_wei": total_supply.to_string(),
        "max_outstanding_supply_wei": MAX_TESTNET_TOKEN_SUPPLY_WEI.to_string(),
        "remaining_mint_capacity_wei": capacity.to_string(),
        "treasury": { "address": treasury, "balance_wei": treasury_balance.to_string() },
        "faucet": { "address": faucet, "balance_wei": faucet_balance.to_string() },
        "governance": { "address": governance, "balance_wei": governance_balance.to_string() },
        "staking": { "address": staking, "balance_wei": staking_balance.to_string() },
        "other_holders_wei": other_balance.to_string(),
        "token_claims_enabled": state.token_claims_enabled(),
        "faucet_allocation_status": if state.token_claims_enabled() { "open" } else if config.token_claim_policy_ready() { "staged_not_open" } else { "pending_governed_policy" },
    }))
}

/// Show where the minted supply is held at one verified Sepolia block.
pub(crate) async fn get_supply(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let mut cache = state.supply_cache.lock().await;
    if let Some((at, result)) = cache.as_ref() {
        if at.elapsed() < Duration::from_secs(if result.is_some() { 60 } else { 15 }) {
            return match result {
                Some(value) => (StatusCode::OK, JsonResponse(value.clone())),
                None => (
                    StatusCode::BAD_GATEWAY,
                    JsonResponse(
                        serde_json::json!({ "status": "unavailable", "error": "verified Sepolia supply data is temporarily unavailable" }),
                    ),
                ),
            };
        }
    }
    match load_verified_public_supply(&state).await {
        Ok(value) => {
            *cache = Some((Instant::now(), Some(value.clone())));
            (StatusCode::OK, JsonResponse(value))
        }
        Err(_) => {
            error!("Verified public supply read failed");
            *cache = Some((Instant::now(), None));
            (
                StatusCode::BAD_GATEWAY,
                JsonResponse(
                    serde_json::json!({ "status": "unavailable", "error": "verified Sepolia supply data is temporarily unavailable" }),
                ),
            )
        }
    }
}

/// Get faucet statistics
pub(crate) async fn get_stats(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    // Report an unavailable chain read as unavailable; zero is a valid balance
    // and must not be fabricated when the RPC is failing.
    let faucet_balance = match get_token_balance(&state.config, &state.config.faucet_address).await
    {
        Ok(balance) => balance,
        Err(err) => {
            error!("Could not read faucet token balance for stats: {}", err);
            return (
                StatusCode::BAD_GATEWAY,
                JsonResponse(serde_json::json!({
                    "status": "unavailable",
                    "error": "could not read faucet token balance from the configured chain RPC"
                })),
            );
        }
    };
    let faucet_native_balance = match get_native_balance(
        &state.config,
        &state.config.faucet_address,
    )
    .await
    {
        Ok(balance) => balance,
        Err(err) => {
            error!("Could not read faucet native balance for stats: {}", err);
            return (
                StatusCode::BAD_GATEWAY,
                JsonResponse(serde_json::json!({
                    "status": "unavailable",
                    "error": "could not read faucet native balance from the configured chain RPC"
                })),
            );
        }
    };
    let stats = match state.rate_limiter.confirmed_stats().await {
        Ok(stats) => stats,
        Err(err) => {
            error!("Could not read durable faucet claim ledger: {}", err);
            return (
                StatusCode::BAD_GATEWAY,
                JsonResponse(serde_json::json!({
                    "status": "unavailable",
                    "error": "could not read durable faucet claim ledger"
                })),
            );
        }
    };

    (
        StatusCode::OK,
        JsonResponse(serde_json::json!({
        "status": "available",
        "stats_scope": "confirmed_receipts_and_canonical_logs_recorded_in_postgres",
        "ledger_reconciled": state.ledger_reconciled(),
        "token_claims_enabled": state.token_claims_enabled(),
        "token_claim_policy_ready": state.config.token_claim_policy_ready(),
        "token_distribution_open": state.config.token_distribution_open,
        "token_allocation_wei": state.config.token_allocation_wei.map(|value| value.to_string()),
        "token_daily_cap_wei": state.config.token_daily_cap_wei.map(|value| value.to_string()),
        "token_address_lifetime_cap_wei": state.config.token_address_lifetime_cap_wei.map(|value| value.to_string()),
        "token_hot_wallet_float_wei": state.config.token_hot_wallet_float_wei.map(|value| value.to_string()),
        "drip_amount": state.config.drip_amount.to_string(),
        "native_drip_amount": state.config.native_drip_amount.to_string(),
        "cooldown_seconds": state.config.cooldown_secs,
        "max_balance": state.config.max_balance.to_string(),
        "native_max_balance": state.config.native_max_balance.to_string(),
        "token_contract": state.config.token_contract,
        "faucet_address": state.config.faucet_address,
        "faucet_balance": faucet_balance.to_string(),
        "faucet_balance_formatted": format!("{:.2}", faucet_balance as f64 / 10_f64.powi(18)),
        "faucet_native_balance": faucet_native_balance.to_string(),
        "faucet_native_balance_formatted": format!("{:.4}", faucet_native_balance as f64 / 10_f64.powi(18)),
        "stats": stats,
        })),
    )
}

/// Get balance for address (REAL)
pub(crate) async fn get_balance(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(address): axum::extract::Path<String>,
) -> impl IntoResponse {
    info!(">>> get_balance request for address: {}", address);
    if address.parse::<Address>().is_err() {
        return (
            StatusCode::BAD_REQUEST,
            JsonResponse(serde_json::json!({"error": "invalid Ethereum address"})),
        );
    }
    let token_balance = get_token_balance(&state.config, &address).await;
    let native_balance = get_native_balance(&state.config, &address).await;

    match (token_balance, native_balance) {
        (Ok(balance), Ok(native)) => (
            StatusCode::OK,
            JsonResponse(serde_json::json!({
                "status": "available",
                "address": address,
                "balance": balance.to_string(),
                "balance_formatted": format!("{:.2}", balance as f64 / 10_f64.powi(18)),
                "token_balance": balance.to_string(),
                "token_balance_formatted": format!("{:.2}", balance as f64 / 10_f64.powi(18)),
                "native_balance": native.to_string(),
                "native_balance_formatted": format!("{:.4}", native as f64 / 10_f64.powi(18)),
            })),
        ),
        (token_result, native_result) => (
            StatusCode::BAD_GATEWAY,
            JsonResponse(serde_json::json!({
                "status": "unavailable",
                "address": address,
                "error": format!(
                    "token={}, native={}",
                    token_result.err().unwrap_or_else(|| "ok".to_string()),
                    native_result.err().unwrap_or_else(|| "ok".to_string())
                ),
            })),
        ),
    }
}

pub(crate) fn chain_display_name(chain_id: u64) -> &'static str {
    match chain_id {
        11155111 => "CREG Testnet (Sepolia)",
        31337 => "CREG Testnet (Anvil)",
        _ => "CREG Testnet",
    }
}

/// Network configuration info for wallet setup and next-step guidance
pub(crate) async fn get_network_info(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let explorer_url = env_string("FAUCET_EXPLORER_URL", "http://localhost:3007");
    let rpc_url = env_string("FAUCET_PUBLIC_RPC_URL", "http://localhost:8545");
    let chain_id = env_u64("FAUCET_CHAIN_ID", 31337);

    JsonResponse(serde_json::json!({
        "chain_id": chain_id,
        "rpc_url": rpc_url,
        "token_contract": state.config.token_contract,
        "explorer_url": explorer_url,
        "chain_name": chain_display_name(chain_id),
        "currency": "ETH",
        "token_symbol": "tCREG",
        "native_currency_symbol": "ETH",
        "gas_note": "Gas on EVM testnets is paid in the native testnet ETH for that chain, not in ERC-20 tokens.",
    }))
}

/// Health check
pub(crate) async fn health_check(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    if let Err(err) = state.rate_limiter.check_ready().await {
        error!("Faucet cooldown database health check failed: {}", err);
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            JsonResponse(serde_json::json!({
                "status": "degraded",
                "faucet": "offline",
                "mode": "real",
                "error": "durable cooldown storage is unavailable",
            })),
        );
    }

    let health_timeout = Duration::from_secs(6);
    let (token_result, native_result) = tokio::join!(
        tokio::time::timeout(
            health_timeout,
            get_token_balance(&state.config, &state.config.faucet_address),
        ),
        tokio::time::timeout(
            health_timeout,
            get_native_balance(&state.config, &state.config.faucet_address),
        ),
    );
    let token_result = token_result.unwrap_or_else(|_| Err("RPC request timed out".to_string()));
    let native_result = native_result.unwrap_or_else(|_| Err("RPC request timed out".to_string()));
    match (token_result, native_result) {
        (Ok(faucet_balance), Ok(faucet_native_balance)) => {
            let token_funded = faucet_balance >= state.config.drip_amount;
            let ledger_reconciled = state.ledger_reconciled();
            let token_policy_ready = state.config.token_claim_policy_ready();
            let token_ready = token_funded && state.token_claims_enabled();
            let native_ready = state.config.native_drip_amount == 0
                || faucet_native_balance >= state.config.native_drip_amount;
            let fully_ready = token_ready && native_ready;
            // Liveness is separate from claim readiness. Return 200 while the
            // process can reach its database and chain RPC, even if governed
            // token claims are deliberately disabled pending reconciliation.
            let status_code = StatusCode::OK;
            let status = if fully_ready { "healthy" } else { "degraded" };
            let mut body = serde_json::json!({
                "status": status,
                "faucet": "online",
                "mode": "real",
                "faucet_balance": faucet_balance.to_string(),
                "faucet_native_balance": faucet_native_balance.to_string(),
                "token_drips_available": token_ready,
                "token_wallet_funded": token_funded,
                "token_policy_ready": token_policy_ready,
                "token_distribution_open": state.config.token_distribution_open,
                "ledger_reconciled": ledger_reconciled,
                "token_claims_enabled": state.token_claims_enabled(),
                "native_drips_available": native_ready,
            });
            if !token_funded {
                body["warning"] = serde_json::json!(
                    "Faucet wallet has insufficient tCREG; an approved Governance reserve tranche is required"
                );
            } else if !token_policy_ready {
                body["warning"] = serde_json::json!(
                    "Token claims are disabled until allocation caps are configured and the durable ledger is reconciled"
                );
            } else if !state.config.token_distribution_open {
                body["warning"] = serde_json::json!(
                    "Token policy is staged; public distribution has not been opened"
                );
            }
            if !native_ready {
                body["warning_native"] =
                    serde_json::json!("Faucet wallet has insufficient Sepolia ETH for gas drips");
            }
            (status_code, JsonResponse(body))
        }
        (token_result, native_result) => (
            StatusCode::SERVICE_UNAVAILABLE,
            JsonResponse(serde_json::json!({
                "status": "degraded",
                "faucet": "offline",
                "mode": "real",
                "error": "one or more live chain RPC checks failed",
                "token_rpc": if token_result.is_err() { "unavailable" } else { "available" },
                "native_rpc": if native_result.is_err() { "unavailable" } else { "available" },
                "ledger_reconciled": state.ledger_reconciled(),
                "token_claims_enabled": state.token_claims_enabled(),
                "token_drips_available": false,
                "native_drips_available": false,
            })),
        ),
    }
}

/// Compare two secrets without an early exit on the first differing byte.
/// Both sides are hashed first, so the comparison always covers 32 bytes and
/// reveals neither where nor how far the values agree, nor the secret's length.
pub(crate) fn secrets_match(provided: &str, expected: &str) -> bool {
    use sha2::{Digest, Sha256};
    let provided = Sha256::digest(provided.as_bytes());
    let expected = Sha256::digest(expected.as_bytes());
    provided
        .iter()
        .zip(expected.iter())
        .fold(0u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

/// Verify the `Authorization: Bearer <token>` header against the admin token
/// resolved at startup (`FAUCET_ADMIN_TOKEN_REF`, or `env:FAUCET_ADMIN_TOKEN`).
/// Returns `Err((status, json))` when authentication fails so handlers can
/// `return err` immediately.
pub(crate) fn check_admin_auth(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, axum::response::Json<serde_json::Value>)> {
    check_admin_token(state.admin_token.as_ref(), headers)
}

pub(crate) fn check_admin_token(
    admin_token: Option<&chain_registry_secrets::SecretString>,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, axum::response::Json<serde_json::Value>)> {
    let Some(token) = admin_token.filter(|token| !token.expose_secret().is_empty()) else {
        return Err((
            StatusCode::FORBIDDEN,
            axum::response::Json(serde_json::json!({
                "error": "Admin endpoints disabled — set FAUCET_ADMIN_TOKEN_REF to enable them"
            })),
        ));
    };
    let provided = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let expected = Zeroizing::new(format!("Bearer {}", token.expose_secret()));
    if !secrets_match(provided, &expected) {
        return Err((
            StatusCode::UNAUTHORIZED,
            axum::response::Json(serde_json::json!({"error": "Unauthorized"})),
        ));
    }
    Ok(())
}

/// `POST /admin/pause` — stop accepting new drip requests.
pub(crate) async fn admin_pause(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(e) = check_admin_auth(&state, &headers) {
        return e;
    }
    state.is_paused.store(true, Ordering::Relaxed);
    warn!("Faucet PAUSED by operator request");
    (
        StatusCode::OK,
        axum::response::Json(serde_json::json!({"status": "paused"})),
    )
}

/// `POST /admin/resume` — re-enable drip requests after a pause.
pub(crate) async fn admin_resume(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(e) = check_admin_auth(&state, &headers) {
        return e;
    }
    state.is_paused.store(false, Ordering::Relaxed);
    info!("Faucet RESUMED by operator request");
    (
        StatusCode::OK,
        axum::response::Json(serde_json::json!({"status": "running"})),
    )
}

/// `GET /admin/status` — live operational snapshot (address count, pause state, stats).
pub(crate) async fn admin_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(e) = check_admin_auth(&state, &headers) {
        return e;
    }
    let address_count = state.rate_limiter.address_count().await;
    let stats = match state.rate_limiter.confirmed_stats().await {
        Ok(stats) => stats,
        Err(err) => {
            error!(
                "Could not read durable faucet ledger for operator status: {}",
                err
            );
            return (
                StatusCode::BAD_GATEWAY,
                axum::response::Json(serde_json::json!({
                    "status": "unavailable",
                    "error": "could not read durable faucet claim ledger"
                })),
            );
        }
    };
    (
        StatusCode::OK,
        axum::response::Json(serde_json::json!({
            "is_paused": state.is_paused.load(Ordering::Relaxed),
            "stats_scope": "confirmed_receipts_and_canonical_logs_recorded_in_postgres",
            "ledger_reconciled": state.ledger_reconciled(),
            "token_claims_enabled": state.token_claims_enabled(),
            "address_count": address_count,
            "total_drips": stats.total_drips,
            "total_distributed_wei": stats.total_distributed.to_string(),
            "total_native_distributed_wei": stats.total_native_distributed.to_string(),
            "unique_addresses": stats.unique_addresses,
            "last_drip": stats.last_drip,
            "unresolved_claims": stats.unresolved_claims,
        })),
    )
}

/// `GET /admin/recovery` — inspect durable claims awaiting receipt or event recovery.
pub(crate) async fn admin_recovery(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(error) = check_admin_auth(&state, &headers) {
        return error;
    }
    match state.rate_limiter.unresolved_claim_details().await {
        Ok(claims) => (
            StatusCode::OK,
            axum::response::Json(serde_json::json!({
                "status": if claims.is_empty() { "clear" } else { "recovery_required" },
                "claims": claims,
                "automatic_recovery": "submitted hashes are checked against receipts; hashless token reservations are matched against canonical faucet Transfer logs",
                "token_claims_enabled": state.token_claims_enabled(),
            })),
        ),
        Err(error) => {
            error!("Could not read unresolved faucet claim details: {}", error);
            (
                StatusCode::BAD_GATEWAY,
                axum::response::Json(serde_json::json!({
                    "status": "unavailable",
                    "error": "could not read unresolved faucet claims"
                })),
            )
        }
    }
}

pub(crate) fn client_ip_from_request(
    peer_ip: IpAddr,
    headers: &HeaderMap,
    trusted_proxy_cidrs: &[IpNet],
) -> String {
    let is_trusted = |address: &IpAddr| trusted_proxy_cidrs.iter().any(|net| net.contains(address));
    if !is_trusted(&peer_ip) {
        return peer_ip.to_string();
    }

    // Walk the forwarding chain from the trusted peer toward the client. This
    // skips trusted proxy hops and returns the first untrusted address, while
    // ignoring all forwarding headers when the socket peer is not trusted.
    let forwarded: Vec<IpAddr> = headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
        .into_iter()
        .flat_map(|value| value.split(','))
        .filter_map(|value| value.trim().parse().ok())
        .collect();
    let mut client = peer_ip;
    for hop in forwarded.iter().rev() {
        if !is_trusted(&client) {
            break;
        }
        client = *hop;
    }

    client.to_string()
}
