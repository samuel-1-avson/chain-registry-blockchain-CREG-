// crates/faucet/src/main.rs
// Testnet Faucet Service - Distributes test tCREG tokens (REAL IMPLEMENTATION)
#![deny(clippy::unwrap_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod pow;

use alloy::{
    network::TransactionBuilder,
    primitives::{Address, Bytes, U256},
    providers::Provider,
    rpc::types::TransactionRequest,
    signers::local::PrivateKeySigner,
    sol,
    sol_types::SolCall,
};
use anyhow::Context;
use axum::{
    extract::{ConnectInfo, Json, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Json as JsonResponse},
    routing::{get, post},
    Router,
};
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use l1_tx::{
    AlloyL1Rpc, SignerActor, SignerConfig, SignerHandle, SubmitError, SubmitRequest, TxState,
};
use metrics::{counter, gauge};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tracing::{error, info, warn};
use zeroize::Zeroizing;

sol!(
    #[sol(rpc)]
    interface IERC20 {
        function transfer(address to, uint256 amount) external returns (bool);
        function balanceOf(address owner) external view returns (uint256);
    }
);

// ── Postgres-backed persistent rate limiter ───────────────────────────────────

// "Faucet_s"

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let (config, secrets, faucet_key) = FaucetConfig::from_env().await?;
    secrets.warn_hot_key_if_env(
        "faucet",
        chain_registry_secrets::HotKeyRole::Faucet,
        &faucet_key,
        common::is_testnet_env(),
    );
    let testnet = common::is_testnet_env();
    let cors = build_public_cors(
        &config.allowed_origins,
        testnet,
        env_bool("FAUCET_ALLOW_ANY_ORIGIN", false)?,
    )?;
    let admin_bind = admin_bind_address(
        &env_string("FAUCET_ADMIN_BIND", DEFAULT_ADMIN_BIND),
        env_bool("FAUCET_ADMIN_ALLOW_NON_LOOPBACK", false)?,
    )?;
    let admin_token = match std::env::var("FAUCET_ADMIN_TOKEN_REF") {
        Ok(reference) => Some(secrets.resolve_secret_ref(reference.trim()).await?),
        Err(_) if std::env::var("FAUCET_ADMIN_TOKEN").is_ok_and(|v| !v.trim().is_empty()) => {
            Some(secrets.resolve_secret_ref("env:FAUCET_ADMIN_TOKEN").await?)
        }
        Err(_) => None,
    };

    info!("╔════════════════════════════════════════════════════════╗");
    info!("║        Chain Registry Testnet Faucet (REAL)            ║");
    info!("╚════════════════════════════════════════════════════════╝");
    info!(
        "  Drip amount: {} tCREG",
        config.drip_amount / 10_u128.pow(18)
    );
    if config.native_drip_amount > 0 {
        info!(
            "  Gas drip amount: {:.4} ETH",
            config.native_drip_amount as f64 / 10_f64.powi(18)
        );
    }
    info!("  Cooldown: {} seconds", config.cooldown_secs);
    info!("  Token contract: {}", config.token_contract);
    // Endpoint URLs can embed provider API keys; log only their count.
    info!(
        "  RPC endpoints: {}",
        config
            .live_rpc_endpoints()
            .map(|urls| urls.len())
            .unwrap_or(0)
    );
    info!("  Faucet address: {}", config.faucet_address);

    // ── Pre-flight balance check ──────────────────────────────────────────────
    // Warn loudly at startup if the faucet wallet has no tokens.  This catches
    // the common case where Anvil was restarted (losing on-chain state) without
    // re-running deploy-contracts + sync-testnet-artifacts.
    match get_token_balance(&config, &config.faucet_address).await {
        Ok(0) => {
            let chain_id = env_u64("FAUCET_CHAIN_ID", 31337);
            let fund_hint = if chain_id == 11155111 {
                "testnet\\fund-sepolia-faucet-governance.ps1 -FaucetAllocationCreg <approved-tranche> (preview)"
            } else {
                "scripts/start-testnet.ps1 (or Fund-TestnetFaucet)"
            };
            error!("╔═══════════════════════════════════════════════════════════╗");
            error!("║  FAUCET BALANCE IS ZERO — drip requests WILL FAIL         ║");
            error!("║  Next step: {fund_hint}");
            error!("╚═══════════════════════════════════════════════════════════╝");
        }
        Ok(bal) => {
            info!(
                "  Faucet token balance: {:.2} tCREG — ready to drip",
                bal as f64 / 1e18
            );
        }
        Err(e) => {
            warn!(
                "Could not read faucet token balance at startup (RPC may not be ready yet): {}",
                e
            );
        }
    }

    // Durable state: one bounded pool over TLS, a UNIX socket or loopback
    // (`ECA-32`); a plaintext private container network must be opted into.
    let pg_url = env_string("FAUCET_PG_URL", "");
    if pg_url.trim().is_empty() {
        anyhow::bail!("FAUCET_PG_URL is required; refusing to start with volatile cooldowns");
    }
    let (pool, transport) = l1_tx::pg::connect_pool(
        &pg_url,
        "FAUCET_PG_URL",
        env_bool("FAUCET_PG_ALLOW_PLAINTEXT_PRIVATE_NETWORK", false)?,
        env_u64("FAUCET_PG_MAX_CONNECTIONS", 8).clamp(2, 64) as u32,
    )
    .await?;
    drop(pg_url);
    info!("  PostgreSQL: {:?}", transport);
    let rate_limiter = PersistentRateLimiter::new(pool.clone()).await?;
    l1_tx::pg::ensure_schema(&pool).await?;

    // Single-writer signer for the faucet hot key (`ECA-28`, `ECO-INV-07`).
    let signer_endpoints = config.live_rpc_endpoints()?;
    let (signer, signer_task) = SignerActor::spawn(
        faucet_key,
        config.chain_id,
        Arc::new(AlloyL1Rpc::from_urls(&signer_endpoints)?),
        Arc::new(l1_tx::pg::PgNonceLedger::new(pool)),
        SignerConfig {
            confirmations: env_u64("FAUCET_CONFIRMATIONS", 1).max(1),
            ..SignerConfig::default()
        },
    )
    .await?;
    if format!("{:#x}", signer.address()) != config.faucet_address.to_ascii_lowercase() {
        anyhow::bail!("signer actor address does not match FAUCET_ADDRESS");
    }
    tokio::spawn(async move {
        if signer_task.await.is_err() {
            error!("faucet signer actor panicked");
        }
        error!("faucet signer actor stopped; drips are unavailable until restart");
    });

    let pow_key = match std::env::var("FAUCET_POW_HMAC_KEY_REF") {
        Ok(reference) => {
            let secret = secrets.resolve_secret_ref(reference.trim()).await?;
            let bytes = Zeroizing::new(
                hex::decode(secret.expose_secret().trim_start_matches("0x"))
                    .map_err(|_| anyhow::anyhow!("FAUCET_POW_HMAC_KEY_REF must resolve to hex"))?,
            );
            <[u8; 32]>::try_from(bytes.as_slice())
                .map_err(|_| anyhow::anyhow!("FAUCET_POW_HMAC_KEY_REF must resolve to 32 bytes"))?
        }
        Err(_) => pow::PowIssuer::random_key(),
    };
    let pow = pow::PowIssuer::new(
        pow_key,
        POW_TTL,
        u8::try_from(env_u64("FAUCET_POW_DIFFICULTY", u64::from(POW_DIFFICULTY)))
            .unwrap_or(POW_DIFFICULTY),
        u32::try_from(env_u64("FAUCET_CHALLENGES_PER_IP_PER_MINUTE", 20)).unwrap_or(20),
    );

    let state = Arc::new(AppState {
        config,
        rate_limiter,
        ledger_reconciled: AtomicBool::new(false),
        supply_cache: Mutex::new(None),
        pow,
        signer,
        admin_token,
        is_paused: Arc::new(AtomicBool::new(false)),
    });

    let reconciliation_state = Arc::clone(&state);
    tokio::spawn(async move {
        // Recover from transient gateway throttling promptly: the first retry is
        // deliberately short, then the ladder doubles to the existing 900 s cap.
        let mut retry_delay = Duration::from_secs(15);
        loop {
            let result = async {
                sync_claims_with_signer_ledger(&reconciliation_state).await?;
                recover_submitted_receipts(&reconciliation_state).await?;
                reconcile_faucet_ledger(&reconciliation_state).await
            }
            .await;
            match result {
                Ok(()) => {
                    reconciliation_state
                        .ledger_reconciled
                        .store(true, Ordering::Release);
                    retry_delay = Duration::from_secs(15);
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }
                Err(err) => {
                    reconciliation_state
                        .ledger_reconciled
                        .store(false, Ordering::Release);
                    error!("Faucet claim ledger reconciliation failed; token claims remain disabled: {:#}", err);
                    tokio::time::sleep(retry_delay).await;
                    retry_delay = retry_delay.saturating_mul(2).min(Duration::from_secs(900));
                }
            }
        }
    });

    // ── Prometheus metrics recorder ───────────────────────────────────────────
    let prometheus_handle = metrics_exporter_prometheus::PrometheusBuilder::new()
        .install_recorder()
        .expect("failed to install Prometheus metrics recorder");

    // Pre-declare metric descriptions so they appear in /metrics even before
    // the first drip.
    metrics::describe_counter!(
        "faucet_drips_total",
        "Total number of successful drip operations"
    );
    metrics::describe_counter!("faucet_token_drips_total", "Successful tCREG token drips");
    metrics::describe_counter!(
        "faucet_native_drips_total",
        "Successful native ETH gas drips"
    );
    metrics::describe_counter!("faucet_failures_total", "Failed drip attempts");
    metrics::describe_counter!(
        "faucet_rate_limited_total",
        "Requests rejected by rate limiter"
    );
    metrics::describe_counter!(
        "faucet_pow_failures_total",
        "Requests rejected due to invalid PoW"
    );
    metrics::describe_gauge!(
        "faucet_token_balance",
        "Current faucet tCREG token balance (raw wei)"
    );
    metrics::describe_gauge!(
        "faucet_native_balance",
        "Current faucet native ETH balance (raw wei)"
    );

    // Clone config for the background balance gauge task before `state` is
    // moved into the axum router.
    let bg_config = state.config.clone();

    // Public listener: the faucet page, /api/* and /health only (ECA-32).
    let app = Router::new()
        .route("/", get(index_page))
        .route("/favicon.ico", get(favicon))
        .route("/api/challenge", get(get_challenge))
        .route("/api/drip", post(handle_drip))
        .route("/api/stats", get(get_stats))
        .route("/api/supply", get(get_supply))
        .route("/api/balance/:address", get(get_balance))
        .route("/api/network", get(get_network_info))
        .route("/health", get(health_check))
        .layer(cors)
        .with_state(Arc::clone(&state));

    // Operator listener on loopback: Prometheus metrics and token-protected
    // admin routes. It never shares the public listener or its CORS policy.
    let admin_app = Router::new()
        .route(
            "/metrics",
            get(move || {
                let handle = prometheus_handle.clone();
                async move { handle.render() }
            }),
        )
        .route("/admin/pause", post(admin_pause))
        .route("/admin/resume", post(admin_resume))
        .route("/admin/status", get(admin_status))
        .route("/admin/recovery", get(admin_recovery))
        .with_state(state);
    let admin_listener = tokio::net::TcpListener::bind(admin_bind).await?;
    info!(
        "Faucet operator listener on http://{} (metrics, admin)",
        admin_bind
    );
    tokio::spawn(async move {
        if let Err(err) = axum::serve(admin_listener, admin_app).await {
            error!("faucet operator listener stopped: {}", err);
        }
    });

    let port = env_u16("FAUCET_PORT", 8082);
    let addr = SocketAddr::from(([0, 0, 0, 0], port));

    // ── Optional TLS ──────────────────────────────────────────────────────────
    #[cfg(feature = "tls")]
    {
        let tls_cert = std::env::var("FAUCET_TLS_CERT").ok();
        let tls_key = std::env::var("FAUCET_TLS_KEY").ok();

        if let (Some(cert_path), Some(key_path)) = (tls_cert, tls_key) {
            use axum_server::tls_rustls::RustlsConfig;

            let tls_config = RustlsConfig::from_pem_file(&cert_path, &key_path)
                .await
                .expect("Failed to load TLS certificate/key");

            info!("Faucet listening on https://{}", addr);

            axum_server::bind_rustls(addr, tls_config)
                .serve(app.into_make_service())
                .await?;

            return Ok(());
        }
    }

    info!("Faucet listening on http://{}", addr);

    // ── Background balance gauge updater ─────────────────────────────────────
    // Refreshes the Prometheus balance gauges every 30 seconds so Grafana always
    // shows an up-to-date faucet wallet balance without waiting for a drip.
    {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(30));
            loop {
                ticker.tick().await;
                if let Ok(bal) = get_token_balance(&bg_config, &bg_config.faucet_address).await {
                    gauge!("faucet_token_balance").set(bal as f64);
                }
                if let Ok(bal) = get_native_balance(&bg_config, &bg_config.faucet_address).await {
                    gauge!("faucet_native_balance").set(bal as f64);
                }
            }
        });
    }

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}

// ── Admin endpoints ───────────────────────────────────────────────────────────

// Helper functions

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn history_reads_use_the_reconciliation_endpoint_set_when_configured() {
        let live = history_rpc_endpoints(
            "https://live.example",
            "https://live-fallback.example",
            "",
            "https://history-fallback.example",
        )
        .expect("live endpoints");
        assert_eq!(
            live,
            ["https://live.example/", "https://live-fallback.example/"]
        );

        let history = history_rpc_endpoints(
            "https://live.example",
            "https://live-fallback.example",
            "https://history.example/sepolia",
            "https://history-fallback.example, https://history-third.example",
        )
        .expect("history endpoints");
        assert_eq!(
            history,
            [
                "https://history.example/sepolia",
                "https://history-fallback.example/",
                "https://history-third.example/"
            ]
        );
    }

    #[test]
    fn history_endpoint_errors_name_the_setting() {
        let error = history_rpc_endpoints("https://live.example", "", "https://h.example", "nope")
            .expect_err("invalid fallback");
        assert_eq!(
            error.to_string(),
            "FAUCET_RECONCILIATION_RPC_FALLBACKS entry 1 is not a valid URL"
        );
    }

    #[test]
    fn indexer_contract_state_is_encoded_like_eth_call() {
        let word = abi_uint_word(42);
        assert_eq!(word.len(), 66);
        assert_eq!(word, format!("0x{}2a", "0".repeat(62)));
        assert_eq!(
            parse_rpc_hex_u128(&json!(word), "test word").expect("parse"),
            42
        );
        // A JSON-RPC provider returns the same word; quorum compares the
        // normalised forms, so an indexer-backed endpoint can agree with it.
        assert_eq!(
            common::l1_rpc::normalize_rpc_value(json!(abi_uint_word(u128::MAX))),
            common::l1_rpc::normalize_rpc_value(json!(format!(
                "0x{}{}",
                "0".repeat(32),
                "F".repeat(32)
            )))
        );
    }

    /// Start a JSON-RPC stub that answers every request with `result`.
    async fn spawn_rpc_stub(result: Value) -> String {
        let app = Router::new().route(
            "/",
            post(move |Json(body): Json<Value>| {
                let result = result.clone();
                async move {
                    let id = body.get("id").cloned().unwrap_or(Value::Null);
                    JsonResponse(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind RPC stub");
        let address = listener.local_addr().expect("RPC stub address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{address}/")
    }

    fn transfer_log() -> Value {
        json!({
            "address": "0x61c00ebe7c46f0bce63942f7e15bcc434dfc9b7c",
            "blockHash": "0xab",
            "blockNumber": "0xb3c568",
            "data": "0x01",
            "logIndex": "0x1",
            "removed": false,
            "topics": [ERC20_TRANSFER_TOPIC],
            "transactionHash": "0x01",
            "transactionIndex": "0x0"
        })
    }

    #[tokio::test]
    async fn faucet_history_logs_outvote_a_pruned_provider() {
        // The October 2026 outage: one provider returned no Transfer logs for
        // a range the other providers still served.
        let endpoints = [
            spawn_rpc_stub(json!([])).await,
            spawn_rpc_stub(json!([transfer_log()])).await,
            spawn_rpc_stub(json!([transfer_log()])).await,
        ];
        let client = reqwest::Client::new();
        let params = json!([{ "fromBlock": "0x1", "toBlock": "0x2" }]);
        let logs = common::l1_rpc::routed_json_call(&endpoints, "eth_getLogs", |endpoint| {
            let params = params.clone();
            let client = &client;
            async move { rpc_request(client, &endpoint, "eth_getLogs", params).await }
        })
        .await
        .expect("two of three providers agree");
        assert_eq!(logs, json!([transfer_log()]));

        // Without a majority the read fails closed instead of trusting the
        // primary's empty answer.
        let split = [endpoints[0].clone(), endpoints[1].clone()];
        assert!(
            common::l1_rpc::routed_json_call(&split, "eth_getLogs", |endpoint| {
                let params = params.clone();
                let client = &client;
                async move { rpc_request(client, &endpoint, "eth_getLogs", params).await }
            })
            .await
            .is_err()
        );
    }

    // ── Policy, validation and decoding tests (AUD-27) ───────────────────────
    //
    // The faucet signs real token transfers. These tests cover every rule that
    // does not need PostgreSQL or a live chain: the claim gate and governed
    // budgets, post-transfer balance caps, the hot-wallet float, proof-of-work,
    // trusted-proxy client IP handling, log decoding and strict parsing.

    const WEI: u128 = 1_000_000_000_000_000_000;
    const FAUCET_ADDRESS: &str = "0x721c8dbd8208ca9dbdcc12ae9339225458608b81";
    const TEST_TOKEN: &str = "0xbc2a72107c6765364d0a822a88a6e6c61f30eaa6";

    fn test_config() -> FaucetConfig {
        FaucetConfig {
            drip_amount: 100 * WEI,
            native_drip_amount: 0,
            cooldown_secs: 60,
            ip_cooldown_secs: 60,
            max_balance: 10_000 * WEI,
            native_max_balance: WEI,
            rpc_url: "https://rpc.example".into(),
            rpc_fallbacks: String::new(),
            treasury_address: String::new(),
            governance_address: String::new(),
            staking_address: String::new(),
            reconciliation_rpc_url: String::new(),
            reconciliation_rpc_fallbacks: String::new(),
            deployment_receipt_rpc_url: String::new(),
            reconciliation_indexer_url: String::new(),
            token_contract: TEST_TOKEN.into(),
            chain_id: SEPOLIA_CHAIN_ID,
            token_deployment_tx_hash: String::new(),
            token_deployment_block: None,
            reconciliation_confirmations: 64,
            faucet_address: FAUCET_ADDRESS.into(),
            trusted_proxy_cidrs: Vec::new(),
            token_allocation_wei: Some(1_000_000 * WEI),
            token_daily_cap_wei: Some(50_000 * WEI),
            token_address_lifetime_cap_wei: Some(100 * WEI),
            token_hot_wallet_float_wei: Some(100_000 * WEI),
            token_distribution_open: true,
            allowed_origins: Vec::new(),
        }
    }

    #[test]
    fn admin_listener_must_stay_on_loopback() {
        assert_eq!(
            admin_bind_address(DEFAULT_ADMIN_BIND, false).unwrap(),
            "127.0.0.1:9086".parse::<SocketAddr>().unwrap()
        );
        assert!(admin_bind_address("[::1]:9086", false).is_ok());
        assert!(admin_bind_address("0.0.0.0:9086", false).is_err());
        assert!(admin_bind_address("10.0.0.5:9086", false).is_err());
        assert!(admin_bind_address("0.0.0.0:9086", true).is_ok());
        assert!(admin_bind_address("not-an-address", true).is_err());
    }

    #[test]
    fn public_cors_requires_an_allowlist_or_explicit_any_origin() {
        assert!(build_public_cors(&[], false, false).is_err());
        assert!(build_public_cors(&[], true, false).is_err());
        assert!(build_public_cors(&[], true, true).is_ok());
        // The opt-in must not open a non-testnet listener.
        assert!(build_public_cors(&[], false, true).is_err());
        assert!(build_public_cors(&["https://faucet.example".to_string()], false, false).is_ok());
    }

    #[test]
    fn signer_request_ids_are_per_claim_side() {
        assert_eq!(faucet_signer_request_id(42, true), "faucet:42:token");
        assert_eq!(faucet_signer_request_id(42, false), "faucet:42:native");
    }

    /// Runs against PostgreSQL when `CREG_TEST_DATABASE_URL` is set.
    #[tokio::test]
    async fn pow_redemptions_are_single_use_and_claims_follow_replacements() {
        let Ok(url) = std::env::var("CREG_TEST_DATABASE_URL") else {
            eprintln!("skipping: CREG_TEST_DATABASE_URL is not set");
            return;
        };
        let (pool, _) = l1_tx::pg::connect_pool(&url, "CREG_TEST_DATABASE_URL", true, 4)
            .await
            .unwrap();
        let limiter = PersistentRateLimiter::new(pool.clone()).await.unwrap();
        // Bootstrapping twice is a no-op.
        PersistentRateLimiter::new(pool).await.unwrap();

        let id = format!("{:064x}", Utc::now().timestamp_nanos_opt().unwrap_or(1));
        assert!(limiter.redeem_pow_challenge(&id, POW_TTL).await.unwrap());
        assert!(!limiter.redeem_pow_challenge(&id, POW_TTL).await.unwrap());

        let address = format!("0x{:040x}", Utc::now().timestamp_nanos_opt().unwrap_or(2));
        let claim_id = limiter
            .claim(
                &address,
                "198.51.100.77",
                Duration::ZERO,
                Duration::ZERO,
                0,
                WEI,
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .ok()
            .expect("claim accepted");
        let first = format!("0x{}", "aa".repeat(32));
        let replacement = format!("0x{}", "bb".repeat(32));
        limiter
            .mark_native_submitted(claim_id, &first)
            .await
            .unwrap();
        limiter
            .follow_replacement_hash(claim_id, false, &replacement)
            .await
            .unwrap();
        let sides = limiter.unresolved_transfer_sides().await.unwrap();
        let side = sides
            .iter()
            .find(|(id, is_token, _, _)| *id == claim_id && !is_token)
            .expect("native side unresolved");
        assert_eq!(side.3.as_deref(), Some(replacement.as_str()));
        limiter
            .confirm_native_transfer(claim_id, &replacement)
            .await
            .unwrap();
        assert!(!limiter
            .unresolved_transfer_sides()
            .await
            .unwrap()
            .iter()
            .any(|(id, _, _, _)| *id == claim_id));
    }

    #[test]
    fn token_policy_needs_every_governed_budget() {
        assert!(test_config().token_claim_policy_ready());

        for unset in 0..4 {
            let mut config = test_config();
            match unset {
                0 => config.token_allocation_wei = None,
                1 => config.token_daily_cap_wei = None,
                2 => config.token_address_lifetime_cap_wei = None,
                _ => config.token_hot_wallet_float_wei = None,
            }
            assert!(
                !config.token_claim_policy_ready(),
                "an unset budget (case {unset}) must keep token claims closed"
            );
        }
    }

    #[test]
    #[allow(clippy::type_complexity)]
    fn token_policy_rejects_inconsistent_budgets() {
        let mutations: [(&str, fn(&mut FaucetConfig)); 6] = [
            ("zero drip", |c| c.drip_amount = 0),
            ("daily cap above the allocation", |c| {
                c.token_daily_cap_wei = Some(2_000_000 * WEI)
            }),
            ("float above the allocation", |c| {
                c.token_hot_wallet_float_wei = Some(2_000_000 * WEI)
            }),
            ("daily cap below one drip", |c| {
                c.token_daily_cap_wei = Some(99 * WEI)
            }),
            ("address cap below one drip", |c| {
                c.token_address_lifetime_cap_wei = Some(99 * WEI)
            }),
            ("float below one drip", |c| {
                c.token_hot_wallet_float_wei = Some(99 * WEI)
            }),
        ];
        for (name, mutate) in mutations {
            let mut config = test_config();
            mutate(&mut config);
            assert!(
                !config.token_claim_policy_ready(),
                "{name} must keep token claims closed"
            );
        }
    }

    #[test]
    fn token_policy_accepts_budgets_equal_to_one_drip() {
        let mut config = test_config();
        let drip = config.drip_amount;
        config.token_allocation_wei = Some(drip);
        config.token_daily_cap_wei = Some(drip);
        config.token_address_lifetime_cap_wei = Some(drip);
        config.token_hot_wallet_float_wei = Some(drip);
        assert!(config.token_claim_policy_ready());
    }

    #[test]
    fn claims_open_for_exactly_one_gate_combination() {
        // bit 0 open, bit 1 policy ready, bit 2 ledger reconciled, bit 3 NOT paused
        let open: Vec<u8> = (0u8..16)
            .filter(|bits| {
                token_claims_gate(bits & 1 != 0, bits & 2 != 0, bits & 4 != 0, bits & 8 == 0)
            })
            .collect();
        assert_eq!(
            open,
            vec![0b1111],
            "only open + policy + reconciled + not paused may serve claims"
        );
        assert!(!token_claims_gate(true, true, false, false));
        assert!(!token_claims_gate(true, true, true, true));
    }

    #[test]
    fn drips_are_checked_against_the_balance_after_the_transfer() {
        let drip = 100 * WEI;
        let cap = 10_000 * WEI;
        assert!(post_balance_within_cap(0, drip, cap));
        assert!(
            post_balance_within_cap(9_900 * WEI, drip, cap),
            "landing exactly on the cap is allowed"
        );
        assert!(
            !post_balance_within_cap(9_901 * WEI, drip, cap),
            "a recipient below the cap must not finish above it"
        );
        assert!(!post_balance_within_cap(cap, drip, cap));
        assert!(
            !post_balance_within_cap(u128::MAX, 1, u128::MAX),
            "overflow must never turn into permission"
        );
        assert!(post_balance_within_cap(u128::MAX - 1, 1, u128::MAX));
    }

    #[test]
    fn hot_wallet_must_sit_inside_the_approved_float() {
        let float = 100_000 * WEI;
        let drip = 100 * WEI;
        assert_eq!(
            hot_wallet_state(float, float, drip),
            HotWalletState::Serviceable
        );
        assert_eq!(
            hot_wallet_state(float + 1, float, drip),
            HotWalletState::AboveApprovedFloat
        );
        assert_eq!(
            hot_wallet_state(drip, float, drip),
            HotWalletState::Serviceable
        );
        assert_eq!(
            hot_wallet_state(drip - 1, float, drip),
            HotWalletState::OutOfFunds
        );
        assert_eq!(hot_wallet_state(0, float, drip), HotWalletState::OutOfFunds);
        // An unset float reads as zero, so a funded wallet is never served.
        assert_eq!(
            hot_wallet_state(drip, 0, drip),
            HotWalletState::AboveApprovedFloat
        );
    }

    #[test]
    fn recipient_addresses_must_be_well_formed() {
        assert!(is_valid_recipient(FAUCET_ADDRESS));
        for bad in [
            "",
            "0x",
            "721c8dbd8208ca9dbdcc12ae9339225458608b81",
            "0x721c8dbd8208ca9dbdcc12ae9339225458608b8",
            "0x721c8dbd8208ca9dbdcc12ae9339225458608b811",
            "0xzzzc8dbd8208ca9dbdcc12ae9339225458608b81",
        ] {
            assert!(!is_valid_recipient(bad), "{bad:?} must be rejected");
        }
    }

    /// Independent leading-zero-bit count over SHA-256(challenge || nonce).
    fn leading_zero_bits(challenge: &str, nonce: &str) -> u32 {
        use sha2::{Digest, Sha256};
        let hash = Sha256::digest(format!("{challenge}{nonce}").as_bytes());
        let mut bits = 0;
        for byte in hash.iter() {
            if *byte == 0 {
                bits += 8;
            } else {
                bits += byte.leading_zeros();
                break;
            }
        }
        bits
    }

    #[test]
    fn proof_of_work_agrees_with_an_independent_count() {
        let challenge = "creg-faucet-test-challenge";
        for nonce in (0u32..2_000).map(|n| n.to_string()) {
            let bits = leading_zero_bits(challenge, &nonce);
            for difficulty in [0u8, 1, 4, 8, 12, 16] {
                assert_eq!(
                    pow::work_satisfies(challenge, &nonce, difficulty),
                    bits >= u32::from(difficulty),
                    "nonce {nonce} has {bits} leading zero bits, difficulty {difficulty}"
                );
            }
        }

        // A real solution at the production-style check, found by search.
        let solved = (0u32..200_000)
            .map(|n| n.to_string())
            .find(|nonce| leading_zero_bits(challenge, nonce) >= 12)
            .expect("a 12-bit solution exists within 200,000 attempts");
        assert!(pow::work_satisfies(challenge, &solved, 12));
        assert!(!pow::work_satisfies("another-challenge", &solved, 255));
    }

    fn headers_with_forwarded_for(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", value.parse().unwrap());
        headers
    }

    fn cidrs(values: &[&str]) -> Vec<IpNet> {
        values.iter().map(|value| value.parse().unwrap()).collect()
    }

    #[test]
    fn forwarded_for_from_an_untrusted_peer_is_ignored() {
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        let spoofed = headers_with_forwarded_for("198.51.100.1");
        assert_eq!(
            client_ip_from_request(peer, &spoofed, &cidrs(&["10.0.0.0/8"])),
            "203.0.113.9"
        );
        assert_eq!(client_ip_from_request(peer, &spoofed, &[]), "203.0.113.9");
    }

    #[test]
    fn a_trusted_proxy_reports_the_client_and_a_forged_prefix_is_ignored() {
        let proxy: IpAddr = "10.0.0.5".parse().unwrap();
        let trusted = cidrs(&["10.0.0.0/8"]);
        // The client forged 9.9.9.9; the proxy appended the real address.
        let headers = headers_with_forwarded_for("9.9.9.9, 203.0.113.7");
        assert_eq!(
            client_ip_from_request(proxy, &headers, &trusted),
            "203.0.113.7"
        );
    }

    #[test]
    fn chains_of_trusted_proxies_are_skipped() {
        let proxy: IpAddr = "10.0.0.5".parse().unwrap();
        let headers = headers_with_forwarded_for("198.51.100.20, 10.1.2.3");
        assert_eq!(
            client_ip_from_request(proxy, &headers, &cidrs(&["10.0.0.0/8"])),
            "198.51.100.20"
        );
    }

    #[test]
    fn a_trusted_peer_without_a_usable_header_is_the_client() {
        let proxy: IpAddr = "10.0.0.5".parse().unwrap();
        let trusted = cidrs(&["10.0.0.0/8"]);
        assert_eq!(
            client_ip_from_request(proxy, &HeaderMap::new(), &trusted),
            "10.0.0.5"
        );
        let garbage = headers_with_forwarded_for("not-an-ip, also-bad");
        assert_eq!(
            client_ip_from_request(proxy, &garbage, &trusted),
            "10.0.0.5"
        );
    }

    #[test]
    fn ipv6_clients_behind_a_trusted_proxy_are_supported() {
        let proxy: IpAddr = "fd00::1".parse().unwrap();
        let headers = headers_with_forwarded_for("2001:db8::7");
        assert_eq!(
            client_ip_from_request(proxy, &headers, &cidrs(&["fd00::/8"])),
            "2001:db8::7"
        );
    }

    fn address_topic(address: &str) -> String {
        format!("0x{:0>64}", address.trim_start_matches("0x"))
    }

    fn token_transfer_log(from: &str, to: &str, amount: u128) -> Value {
        json!({
            "address": TEST_TOKEN.to_ascii_uppercase().replacen("0X", "0x", 1),
            "topics": [ERC20_TRANSFER_TOPIC, address_topic(from), address_topic(to)],
            "data": abi_uint_word(amount),
            "transactionHash": "0xABCD",
            "blockHash": "0xBEEF",
            "blockNumber": "0xb3c568",
            "logIndex": "0x2",
            "removed": false
        })
    }

    #[test]
    fn transfer_logs_decode_to_normalised_chain_transfers() {
        let to = "0x1111111111111111111111111111111111111111";
        let log = token_transfer_log(FAUCET_ADDRESS, to, 100 * WEI);
        let transfer = decode_transfer_log(&log, TEST_TOKEN, Utc::now())
            .expect("a valid log decodes")
            .expect("a faucet token transfer is returned");
        assert_eq!(transfer.tx_hash, "0xabcd");
        assert_eq!(transfer.block_hash, "0xbeef");
        assert_eq!(transfer.block_number, 11_781_480);
        assert_eq!(transfer.log_index, 2);
        assert_eq!(transfer.from_address, FAUCET_ADDRESS);
        assert_eq!(transfer.to_address, to);
        assert_eq!(transfer.amount_wei, (100 * WEI).to_string());
    }

    #[test]
    fn unrelated_logs_are_skipped_not_misread() {
        let to = "0x1111111111111111111111111111111111111111";

        let mut other_token = token_transfer_log(FAUCET_ADDRESS, to, WEI);
        other_token["address"] = json!("0x2222222222222222222222222222222222222222");
        assert!(decode_transfer_log(&other_token, TEST_TOKEN, Utc::now())
            .unwrap()
            .is_none());

        // An ERC-721 Transfer has four topics and must not be read as ERC-20.
        let mut nft = token_transfer_log(FAUCET_ADDRESS, to, WEI);
        nft["topics"]
            .as_array_mut()
            .unwrap()
            .push(json!(address_topic("0x01")));
        assert!(decode_transfer_log(&nft, TEST_TOKEN, Utc::now())
            .unwrap()
            .is_none());

        let mut other_event = token_transfer_log(FAUCET_ADDRESS, to, WEI);
        other_event["topics"][0] = json!(format!("0x{}", "ab".repeat(32)));
        assert!(decode_transfer_log(&other_event, TEST_TOKEN, Utc::now())
            .unwrap()
            .is_none());
    }

    #[test]
    fn malformed_or_reorged_transfer_logs_are_errors() {
        let to = "0x1111111111111111111111111111111111111111";
        let valid = token_transfer_log(FAUCET_ADDRESS, to, WEI);

        let mut removed = valid.clone();
        removed["removed"] = json!(true);
        assert!(
            decode_transfer_log(&removed, TEST_TOKEN, Utc::now()).is_err(),
            "a removed log in finalized history must fail reconciliation"
        );

        for field in [
            "topics",
            "data",
            "transactionHash",
            "blockHash",
            "blockNumber",
            "logIndex",
        ] {
            let mut broken = valid.clone();
            broken.as_object_mut().unwrap().remove(field);
            assert!(
                decode_transfer_log(&broken, TEST_TOKEN, Utc::now()).is_err(),
                "a log without {field} must be an error"
            );
        }

        let mut short_topic = valid.clone();
        short_topic["topics"][1] = json!("0x1234");
        assert!(decode_transfer_log(&short_topic, TEST_TOKEN, Utc::now()).is_err());

        let mut huge_index = valid;
        huge_index["logIndex"] = json!("0xffffffffffffffff");
        assert!(
            decode_transfer_log(&huge_index, TEST_TOKEN, Utc::now()).is_err(),
            "values that do not fit a Postgres BIGINT must be rejected"
        );
    }

    #[test]
    fn address_topics_round_trip_and_reject_bad_input() {
        let topic = indexed_address_topic("0x721C8dBD8208CA9dBdcC12AE9339225458608B81").unwrap();
        assert_eq!(topic.len(), 66);
        assert_eq!(topic_address(&topic).unwrap(), FAUCET_ADDRESS);

        assert!(indexed_address_topic("0x1234").is_err());
        assert!(indexed_address_topic(&format!("0x{}", "g".repeat(40))).is_err());
        assert!(topic_address("0x1234").is_err());
        assert!(
            topic_address(&"11".repeat(32)).is_err(),
            "0x prefix required"
        );
    }

    #[test]
    fn hex_quantities_parse_strictly() {
        assert_eq!(
            parse_rpc_hex_u64(&json!("0xb3c568"), "n").unwrap(),
            11_781_480
        );
        assert_eq!(parse_rpc_hex_u64(&json!("ff"), "n").unwrap(), 255);
        assert!(parse_rpc_hex_u64(&json!(255), "n").is_err());
        assert!(parse_rpc_hex_u64(&json!("0x"), "n").is_err());
        assert!(parse_rpc_hex_u64(&json!("0x1ffffffffffffffff"), "n").is_err());

        assert_eq!(parse_rpc_hex_u128(&json!("0x"), "n").unwrap(), 0);
        assert_eq!(parse_rpc_hex_u128(&json!("0x64"), "n").unwrap(), 100);
        assert!(parse_rpc_hex_u128(&json!(null), "n").is_err());
        assert!(parse_rpc_hex_u128(&json!(format!("0x1{}", "0".repeat(32))), "n").is_err());
        let error = parse_rpc_hex_u64(&json!("zz"), "block number").unwrap_err();
        assert!(error.to_string().contains("block number"));
    }

    #[test]
    fn supply_holder_addresses_are_validated_and_lowercased() {
        assert_eq!(
            supply_holder_address("  0x721C8DBD8208CA9DBDCC12AE9339225458608B81 ", "treasury")
                .unwrap(),
            FAUCET_ADDRESS
        );
        let error = supply_holder_address("", "governance").unwrap_err();
        assert!(error.to_string().contains("governance"));
        assert!(supply_holder_address("0x1234", "staking").is_err());
    }

    #[test]
    fn parse_address_names_the_failing_field() {
        assert!(parse_address(FAUCET_ADDRESS, "recipient").is_ok());
        let error = parse_address("nope", "recipient").unwrap_err();
        assert!(error.starts_with("Invalid recipient:"), "{error}");
    }

    #[test]
    fn chain_names_cover_known_networks() {
        assert_eq!(
            chain_display_name(SEPOLIA_CHAIN_ID),
            "CREG Testnet (Sepolia)"
        );
        assert_eq!(chain_display_name(31337), "CREG Testnet (Anvil)");
        assert_eq!(chain_display_name(1), "CREG Testnet");
    }

    #[test]
    fn env_bool_accepts_only_true_or_false() {
        let key = "FAUCET_TEST_ENV_BOOL";
        std::env::remove_var(key);
        assert!(!env_bool(key, false).unwrap());
        assert!(env_bool(key, true).unwrap());
        std::env::set_var(key, "TRUE");
        assert!(env_bool(key, false).unwrap());
        std::env::set_var(key, "false");
        assert!(!env_bool(key, true).unwrap());
        std::env::set_var(key, "yes");
        let error = env_bool(key, false).unwrap_err();
        assert!(error.to_string().contains(key));
        std::env::remove_var(key);
    }

    #[test]
    fn optional_budgets_fail_loudly_on_bad_values() {
        let wei_key = "FAUCET_TEST_ENV_OPTIONAL_WEI";
        std::env::remove_var(wei_key);
        assert_eq!(env_optional_u128(wei_key).unwrap(), None);
        // Shipped empty in .env.example: unconfigured, not an error.
        std::env::set_var(wei_key, "");
        assert_eq!(env_optional_u128(wei_key).unwrap(), None);
        std::env::set_var(wei_key, "  ");
        assert_eq!(env_optional_u128(wei_key).unwrap(), None);
        std::env::set_var(wei_key, "100000000000000000000");
        assert_eq!(env_optional_u128(wei_key).unwrap(), Some(100 * WEI));
        std::env::set_var(wei_key, "-1");
        assert!(env_optional_u128(wei_key).is_err());
        std::env::set_var(wei_key, "1.5");
        assert!(env_optional_u128(wei_key).is_err());
        std::env::remove_var(wei_key);

        let block_key = "FAUCET_TEST_ENV_OPTIONAL_BLOCK";
        std::env::remove_var(block_key);
        assert_eq!(env_optional_u64(block_key).unwrap(), None);
        std::env::set_var(block_key, "  ");
        assert_eq!(env_optional_u64(block_key).unwrap(), None);
        std::env::set_var(block_key, "11781426");
        assert_eq!(env_optional_u64(block_key).unwrap(), Some(11_781_426));
        std::env::set_var(block_key, "latest");
        assert!(env_optional_u64(block_key).is_err());
        std::env::remove_var(block_key);
    }

    #[test]
    fn defaulted_env_numbers_fall_back_on_garbage() {
        let key = "FAUCET_TEST_ENV_NUMBER";
        std::env::remove_var(key);
        assert_eq!(env_u64(key, 60), 60);
        assert_eq!(env_u128(key, 7), 7);
        assert_eq!(env_u16(key, 8080), 8080);
        std::env::set_var(key, "42");
        assert_eq!(env_u64(key, 60), 42);
        assert_eq!(env_u128(key, 7), 42);
        assert_eq!(env_u16(key, 8080), 42);
        std::env::set_var(key, "not-a-number");
        assert_eq!(env_u64(key, 60), 60);
        std::env::remove_var(key);
    }

    #[test]
    fn trusted_proxy_cidrs_parse_and_name_the_bad_entry() {
        let key = "FAUCET_TEST_ENV_CIDRS";
        std::env::remove_var(key);
        assert!(env_ipnets(key).unwrap().is_empty());
        std::env::set_var(key, " 10.0.0.0/8 , ,172.16.0.0/12,fd00::/8 ");
        assert_eq!(env_ipnets(key).unwrap().len(), 3);
        std::env::set_var(key, "10.0.0.0/8,10.0.0.0/99");
        let error = env_ipnets(key).unwrap_err().to_string();
        assert!(
            error.contains(key) && error.contains("10.0.0.0/99"),
            "{error}"
        );
        std::env::remove_var(key);
    }

    #[test]
    fn admin_endpoints_need_the_configured_bearer_token() {
        let bearer = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert("authorization", value.parse().unwrap());
            headers
        };

        // No token configured: the admin surface is disabled, even for a
        // request that presents a bearer header.
        let (status, _) = check_admin_token(None, &bearer("Bearer secret")).unwrap_err();
        assert_eq!(status, StatusCode::FORBIDDEN);
        let empty = chain_registry_secrets::SecretString::new("");
        let (status, _) = check_admin_token(Some(&empty), &bearer("Bearer ")).unwrap_err();
        assert_eq!(status, StatusCode::FORBIDDEN);

        let token = chain_registry_secrets::SecretString::new("secret");
        assert!(check_admin_token(Some(&token), &bearer("Bearer secret")).is_ok());
        for wrong in ["Bearer other", "secret", "bearer secret", "Bearer secret "] {
            let (status, _) = check_admin_token(Some(&token), &bearer(wrong)).unwrap_err();
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{wrong:?}");
        }
        let (status, _) = check_admin_token(Some(&token), &HeaderMap::new()).unwrap_err();
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn secret_comparison_matches_only_identical_values() {
        assert!(secrets_match("Bearer secret", "Bearer secret"));
        assert!(secrets_match("", ""));
        for other in [
            "Bearer secreT",
            "Bearer secre",
            "Bearer secret ",
            "bearer secret",
            "",
        ] {
            assert!(
                !secrets_match(other, "Bearer secret"),
                "{other:?} must not match"
            );
        }
        // A prefix or an extension of the real value is not the real value.
        assert!(!secrets_match("Bearer secret-and-more", "Bearer secret"));
    }

    #[test]
    fn amounts_serialise_as_strings_so_javascript_keeps_precision() {
        let stats = FaucetStats {
            total_drips: 1,
            total_distributed: u128::MAX,
            total_native_distributed: 0,
            unique_addresses: 1,
            last_drip: None,
            unresolved_claims: 0,
        };
        let value = serde_json::to_value(&stats).unwrap();
        assert_eq!(
            value["total_distributed"],
            "340282366920938463463374607431768211455"
        );
        assert_eq!(value["total_native_distributed"], "0");
    }

    /// Start a stub that answers every request with `body` unchanged.
    async fn spawn_raw_stub(body: Value) -> String {
        let app = Router::new().route(
            "/",
            post(move || {
                let body = body.clone();
                async move { JsonResponse(body) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind raw stub");
        let address = listener.local_addr().expect("raw stub address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{address}/")
    }

    #[tokio::test]
    async fn rpc_errors_and_missing_results_are_failures_not_values() {
        let client = reqwest::Client::new();

        let pruned = spawn_raw_stub(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "error": { "code": 4444, "message": "pruned history unavailable" }
        }))
        .await;
        let error = rpc_request(&client, &pruned, "eth_getLogs", json!([]))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("eth_getLogs RPC error"), "{error}");
        assert!(error.contains("pruned history unavailable"), "{error}");

        let no_result = spawn_raw_stub(json!({ "jsonrpc": "2.0", "id": 1 })).await;
        assert!(
            rpc_request(&client, &no_result, "eth_call", json!([]))
                .await
                .is_err(),
            "a response with neither result nor error must not read as success"
        );

        let ok = spawn_raw_stub(json!({ "jsonrpc": "2.0", "id": 1, "result": "0x2a" })).await;
        assert_eq!(
            rpc_request(&client, &ok, "eth_blockNumber", json!([]))
                .await
                .unwrap(),
            json!("0x2a")
        );
    }
}

mod chain;
mod config;
mod handlers;
mod rate_limit;
mod rpc;
mod state;

pub(crate) use chain::*;
pub(crate) use config::*;
pub(crate) use handlers::*;
pub(crate) use rate_limit::*;
pub(crate) use rpc::*;
pub(crate) use state::*;
