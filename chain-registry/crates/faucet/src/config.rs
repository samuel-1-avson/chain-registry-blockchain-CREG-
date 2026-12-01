// config (moved verbatim from main.rs, WP-5.2).

use super::*;

/// Faucet configuration
#[derive(Clone)]
pub(crate) struct FaucetConfig {
    /// Amount to distribute per request (in wei/tCREG smallest unit)
    pub(crate) drip_amount: u128,
    /// Amount of native ETH/testnet ETH to distribute per request (wei)
    pub(crate) native_drip_amount: u128,
    /// Cooldown between requests per address
    pub(crate) cooldown_secs: u64,
    /// Cooldown between requests per IP
    pub(crate) ip_cooldown_secs: u64,
    /// Maximum balance a single address can have (prevent hoarding)
    pub(crate) max_balance: u128,
    /// Maximum native balance a single address can have before gas drip stops
    pub(crate) native_max_balance: u128,
    /// Ethereum RPC URL
    pub(crate) rpc_url: String,
    /// Comma-separated independent fallbacks for `rpc_url`. Balance reads
    /// then need a strict majority of all configured endpoints to agree.
    pub(crate) rpc_fallbacks: String,
    /// Initial R7 treasury holder, governance reserve, and staking contract.
    /// Public supply reporting is unavailable until these are configured.
    pub(crate) treasury_address: String,
    pub(crate) governance_address: String,
    pub(crate) staking_address: String,
    pub(crate) reconciliation_rpc_url: String,
    /// Comma-separated independent fallbacks for `reconciliation_rpc_url`.
    /// Ledger history reads then need a strict majority to agree.
    pub(crate) reconciliation_rpc_fallbacks: String,
    pub(crate) deployment_receipt_rpc_url: String,
    pub(crate) reconciliation_indexer_url: String,
    /// Test CREG token contract address
    pub(crate) token_contract: String,
    pub(crate) chain_id: u64,
    pub(crate) token_deployment_tx_hash: String,
    pub(crate) token_deployment_block: Option<u64>,
    pub(crate) reconciliation_confirmations: u64,
    /// Faucet Ethereum address
    pub(crate) faucet_address: String,
    /// Networks allowed to supply client IP headers. Configure only the edge
    /// proxy's actual source ranges; untrusted request headers are ignored.
    pub(crate) trusted_proxy_cidrs: Vec<IpNet>,
    /// Governance-approved tCREG allocation available to this faucet instance.
    /// These values are deliberately unset until policy is approved.
    pub(crate) token_allocation_wei: Option<u128>,
    pub(crate) token_daily_cap_wei: Option<u128>,
    pub(crate) token_address_lifetime_cap_wei: Option<u128>,
    pub(crate) token_hot_wallet_float_wei: Option<u128>,
    /// Explicit rollout gate. Configuring budgets must not open public claims.
    pub(crate) token_distribution_open: bool,
    /// Browser origins allowed by CORS (exact match). Required outside
    /// testnet (`ECA-32`).
    pub(crate) allowed_origins: Vec<String>,
}

impl FaucetConfig {
    /// Read configuration and the hot key. The key is returned separately in
    /// zeroizing memory and handed to the signer actor (`ECA-32`).
    pub(crate) async fn from_env() -> anyhow::Result<(
        Self,
        chain_registry_secrets::SecretsProvider,
        Zeroizing<String>,
    )> {
        let secrets = chain_registry_secrets::SecretsProvider::from_env()?;
        let faucet_key = secrets
            .signing_key_secret(chain_registry_secrets::HotKeyRole::Faucet)
            .await?;
        let faucet_key = Zeroizing::new(faucet_key.expose_secret().to_string());
        let faucet_address = std::env::var("FAUCET_ADDRESS")
            .map_err(|_| anyhow::anyhow!("FAUCET_ADDRESS must be set"))?;
        let signer: PrivateKeySigner = faucet_key
            .parse()
            .map_err(|_| anyhow::anyhow!("Invalid configured faucet signing key"))?;
        let configured_address: Address = faucet_address
            .parse()
            .map_err(|err| anyhow::anyhow!("Invalid FAUCET_ADDRESS: {err}"))?;
        if signer.address() != configured_address {
            anyhow::bail!("FAUCET_ADDRESS does not match the configured faucet signing key");
        }

        Ok((
            Self {
                drip_amount: env_u128("FAUCET_DRIP_AMOUNT", 1_000_000_000_000_000_000_000), // 1000 tCREG
                native_drip_amount: env_u128("FAUCET_NATIVE_DRIP_AMOUNT", 100_000_000_000_000_000), // 0.1 ETH
                cooldown_secs: env_u64("FAUCET_COOLDOWN_SECS", 60), // 1 minute
                ip_cooldown_secs: env_u64("FAUCET_IP_COOLDOWN_SECS", 60),
                max_balance: env_u128("FAUCET_MAX_BALANCE", 10_000_000_000_000_000_000_000), // 10k tCREG
                native_max_balance: env_u128(
                    "FAUCET_NATIVE_MAX_BALANCE",
                    1_000_000_000_000_000_000,
                ), // 1 ETH
                rpc_url: env_string("FAUCET_RPC_URL", "http://localhost:8545"),
                rpc_fallbacks: env_string("FAUCET_RPC_FALLBACKS", ""),
                treasury_address: env_string("FAUCET_TREASURY_ADDRESS", ""),
                governance_address: env_string("FAUCET_GOVERNANCE_ADDRESS", ""),
                staking_address: env_string("FAUCET_STAKING_ADDRESS", ""),
                reconciliation_rpc_url: env_string("FAUCET_RECONCILIATION_RPC_URL", ""),
                reconciliation_rpc_fallbacks: env_string("FAUCET_RECONCILIATION_RPC_FALLBACKS", ""),
                deployment_receipt_rpc_url: env_string("FAUCET_DEPLOYMENT_RECEIPT_RPC_URL", ""),
                reconciliation_indexer_url: env_string(
                    "FAUCET_RECONCILIATION_INDEXER_URL",
                    "https://api.routescan.io/v2/network/testnet/evm/11155111/etherscan/api",
                ),
                token_contract: std::env::var("FAUCET_TOKEN_CONTRACT")
                    .map_err(|_| anyhow::anyhow!("FAUCET_TOKEN_CONTRACT must be set"))?,
                chain_id: env_u64("FAUCET_CHAIN_ID", 31337),
                token_deployment_tx_hash: env_string("FAUCET_TOKEN_DEPLOYMENT_TX_HASH", ""),
                token_deployment_block: env_optional_u64("FAUCET_TOKEN_DEPLOYMENT_BLOCK")?,
                reconciliation_confirmations: env_u64("FAUCET_RECONCILIATION_CONFIRMATIONS", 64),
                faucet_address,
                trusted_proxy_cidrs: env_ipnets("FAUCET_TRUSTED_PROXY_CIDRS")?,
                token_allocation_wei: env_optional_u128("FAUCET_TOKEN_ALLOCATION_WEI")?,
                token_daily_cap_wei: env_optional_u128("FAUCET_TOKEN_DAILY_CAP_WEI")?,
                token_address_lifetime_cap_wei: env_optional_u128(
                    "FAUCET_TOKEN_ADDRESS_LIFETIME_CAP_WEI",
                )?,
                token_hot_wallet_float_wei: env_optional_u128("FAUCET_TOKEN_HOT_WALLET_FLOAT_WEI")?,
                token_distribution_open: env_bool("FAUCET_TOKEN_DISTRIBUTION_OPEN", false)?,
                allowed_origins: env_string("FAUCET_ALLOWED_ORIGINS", "")
                    .split(',')
                    .map(|origin| origin.trim().to_string())
                    .filter(|origin| !origin.is_empty())
                    .collect(),
            },
            secrets,
            faucet_key,
        ))
    }
}

impl FaucetConfig {
    pub(crate) fn token_claim_policy_ready(&self) -> bool {
        match (
            self.token_allocation_wei,
            self.token_daily_cap_wei,
            self.token_address_lifetime_cap_wei,
            self.token_hot_wallet_float_wei,
        ) {
            (Some(allocation), Some(daily), Some(address), Some(float)) => {
                self.drip_amount > 0
                    && allocation >= daily
                    && allocation >= float
                    && daily >= self.drip_amount
                    && address >= self.drip_amount
                    && float >= self.drip_amount
            }
            _ => false,
        }
    }

    pub(crate) fn history_rpc_url(&self) -> &str {
        if self.reconciliation_rpc_url.trim().is_empty() {
            &self.rpc_url
        } else {
            &self.reconciliation_rpc_url
        }
    }

    /// Endpoints for live balance reads: `FAUCET_RPC_URL` plus
    /// `FAUCET_RPC_FALLBACKS`.
    pub(crate) fn live_rpc_endpoints(&self) -> anyhow::Result<Vec<String>> {
        common::l1_rpc::parse_rpc_endpoints(
            &self.rpc_url,
            &self.rpc_fallbacks,
            "FAUCET_RPC_URL",
            "FAUCET_RPC_FALLBACKS",
        )
    }

    /// Endpoints for ledger reconciliation reads.
    pub(crate) fn history_rpc_endpoints(&self) -> anyhow::Result<Vec<String>> {
        history_rpc_endpoints(
            &self.rpc_url,
            &self.rpc_fallbacks,
            &self.reconciliation_rpc_url,
            &self.reconciliation_rpc_fallbacks,
        )
    }
}

/// History reads use the reconciliation endpoint set when
/// `FAUCET_RECONCILIATION_RPC_URL` is configured, and otherwise the live
/// endpoint set, matching `FaucetConfig::history_rpc_url`.
pub(crate) fn history_rpc_endpoints(
    rpc_url: &str,
    rpc_fallbacks: &str,
    reconciliation_rpc_url: &str,
    reconciliation_rpc_fallbacks: &str,
) -> anyhow::Result<Vec<String>> {
    if reconciliation_rpc_url.trim().is_empty() {
        common::l1_rpc::parse_rpc_endpoints(
            rpc_url,
            rpc_fallbacks,
            "FAUCET_RPC_URL",
            "FAUCET_RPC_FALLBACKS",
        )
    } else {
        common::l1_rpc::parse_rpc_endpoints(
            reconciliation_rpc_url,
            reconciliation_rpc_fallbacks,
            "FAUCET_RECONCILIATION_RPC_URL",
            "FAUCET_RECONCILIATION_RPC_FALLBACKS",
        )
    }
}

pub(crate) fn parse_wei_text(text: &str, what: &str) -> anyhow::Result<u128> {
    text.parse::<u128>()
        .with_context(|| format!("parse durable {what}"))
}

/// Recipient addresses are lowercased by the caller before this check.
pub(crate) fn is_valid_recipient(address: &str) -> bool {
    address.starts_with("0x") && address.len() == 42 && address.parse::<Address>().is_ok()
}

/// The admin listener must stay on loopback unless the operator explicitly
/// accepts exposing it.
pub(crate) fn admin_bind_address(
    raw: &str,
    allow_non_loopback: bool,
) -> anyhow::Result<SocketAddr> {
    let address: SocketAddr = raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("FAUCET_ADMIN_BIND must be an IP:port address"))?;
    if !address.ip().is_loopback() && !allow_non_loopback {
        anyhow::bail!(
            "FAUCET_ADMIN_BIND must be a loopback address; set FAUCET_ADMIN_ALLOW_NON_LOOPBACK=true to override"
        );
    }
    Ok(address)
}

/// Exact-origin CORS for the public listener. Outside testnet an allowlist
/// is mandatory (`ECA-32`).
pub(crate) fn build_public_cors(
    allowed_origins: &[String],
    testnet: bool,
    allow_any_origin: bool,
) -> anyhow::Result<CorsLayer> {
    let base = CorsLayer::new().allow_methods(Any).allow_headers(Any);
    let origins: Vec<HeaderValue> = allowed_origins
        .iter()
        .filter_map(|origin| origin.parse::<HeaderValue>().ok())
        .collect();
    if origins.is_empty() {
        // Outside testnet an allowlist is mandatory. Inside testnet, accepting
        // any origin now needs an explicit opt-in (WP-3.4 / AUD-13).
        if !testnet || !allow_any_origin {
            anyhow::bail!(
                "FAUCET_ALLOWED_ORIGINS must list the allowed browser origins; \
                 set FAUCET_ALLOW_ANY_ORIGIN=true only on a testnet that accepts any origin"
            );
        }
        warn!(
            "FAUCET_ALLOWED_ORIGINS is empty; allowing any origin (FAUCET_ALLOW_ANY_ORIGIN=true)"
        );
        return Ok(base.allow_origin(Any));
    }
    Ok(base.allow_origin(AllowOrigin::list(origins)))
}

pub(crate) fn env_string(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

pub(crate) fn env_bool(key: &str, default: bool) -> anyhow::Result<bool> {
    match std::env::var(key) {
        Ok(value) if value.eq_ignore_ascii_case("true") => Ok(true),
        Ok(value) if value.eq_ignore_ascii_case("false") => Ok(false),
        Ok(_) => anyhow::bail!("{key} must be true or false"),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(error) => Err(error).with_context(|| format!("read {key}")),
    }
}

pub(crate) fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

pub(crate) fn env_optional_u64(key: &str) -> anyhow::Result<Option<u64>> {
    match std::env::var(key) {
        Ok(value) if value.trim().is_empty() => Ok(None),
        Ok(value) => value
            .parse::<u64>()
            .map(Some)
            .with_context(|| format!("{key} must be a non-negative integer")),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(error).with_context(|| format!("read {key}")),
    }
}

pub(crate) fn env_u128(key: &str, default: u128) -> u128 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

pub(crate) fn env_optional_u128(key: &str) -> anyhow::Result<Option<u128>> {
    match std::env::var(key) {
        // An empty value means "not configured", exactly like an unset one and
        // like `env_optional_u64`. `.env.example` and the compose files ship
        // these budgets empty until governance approves them, and that must
        // keep token claims disabled rather than stop the service starting.
        Ok(value) if value.trim().is_empty() => Ok(None),
        Ok(value) => value
            .parse::<u128>()
            .map(Some)
            .with_context(|| format!("{key} must be an unsigned integer in wei")),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(err) => Err(anyhow::anyhow!("Could not read {key}: {err}")),
    }
}

pub(crate) fn env_u16(key: &str, default: u16) -> u16 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

pub(crate) fn env_ipnets(key: &str) -> anyhow::Result<Vec<IpNet>> {
    let value = std::env::var(key).unwrap_or_default();
    value
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            entry
                .parse::<IpNet>()
                .map_err(|err| anyhow::anyhow!("invalid CIDR in {key}: {entry}: {err}"))
        })
        .collect()
}
