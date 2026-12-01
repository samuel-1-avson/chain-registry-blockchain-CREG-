// state (moved verbatim from main.rs, WP-5.2).

use super::*;

#[derive(Clone)]
pub(crate) struct ChainTransfer {
    pub(crate) tx_hash: String,
    pub(crate) log_index: i64,
    pub(crate) block_number: i64,
    pub(crate) block_hash: String,
    pub(crate) from_address: String,
    pub(crate) to_address: String,
    pub(crate) amount_wei: String,
    pub(crate) block_time: DateTime<Utc>,
}

/// Application state
pub(crate) struct AppState {
    pub(crate) config: FaucetConfig,
    pub(crate) rate_limiter: PersistentRateLimiter,
    /// Set only after the on-chain transfer history is verified against the
    /// deployed token, safe chain watermark, and historical faucet balance.
    pub(crate) ledger_reconciled: AtomicBool,
    /// Prevent a public page load from generating repeated indexer requests.
    pub(crate) supply_cache: Mutex<Option<(Instant, Option<serde_json::Value>)>>,
    /// Stateless proof-of-work challenges (`ECA-31`).
    pub(crate) pow: pow::PowIssuer,
    /// The only path that signs with the faucet key (`ECO-INV-07`).
    pub(crate) signer: SignerHandle,
    /// Operator token for the loopback admin listener, resolved once through
    /// `chain-registry-secrets` (`ECA-32`). `None` disables admin routes.
    pub(crate) admin_token: Option<chain_registry_secrets::SecretString>,
    /// Operator pause flag — set via POST /admin/pause, cleared via POST /admin/resume.
    pub(crate) is_paused: Arc<AtomicBool>,
}

impl AppState {
    pub(crate) fn ledger_reconciled(&self) -> bool {
        self.ledger_reconciled.load(Ordering::Acquire)
    }

    pub(crate) fn token_claims_enabled(&self) -> bool {
        token_claims_gate(
            self.config.token_distribution_open,
            self.config.token_claim_policy_ready(),
            self.ledger_reconciled(),
            self.is_paused.load(Ordering::Acquire),
        )
    }
}

/// Every condition must hold before a claim can move tokens: the operator has
/// opened distribution, the governed budget is complete and consistent, the
/// ledger reconciled against on-chain history, and the faucet is not paused.
pub(crate) fn token_claims_gate(
    distribution_open: bool,
    policy_ready: bool,
    ledger_reconciled: bool,
    paused: bool,
) -> bool {
    distribution_open && policy_ready && ledger_reconciled && !paused
}

/// A drip must not carry a recipient over the cap, so the balance *after* the
/// transfer is checked. Arithmetic overflow counts as over the cap.
pub(crate) fn post_balance_within_cap(balance: u128, drip: u128, cap: u128) -> bool {
    balance
        .checked_add(drip)
        .is_some_and(|post_balance| post_balance <= cap)
}

/// Whether the faucet's own wallet can serve a token claim.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HotWalletState {
    /// Within the approved float and able to pay one drip.
    Serviceable,
    /// Holds more than the governed hot-wallet float; reconcile before serving.
    AboveApprovedFloat,
    /// Cannot pay one drip.
    OutOfFunds,
}

pub(crate) fn hot_wallet_state(balance: u128, approved_float: u128, drip: u128) -> HotWalletState {
    if balance > approved_float {
        HotWalletState::AboveApprovedFloat
    } else if balance >= drip {
        HotWalletState::Serviceable
    } else {
        HotWalletState::OutOfFunds
    }
}

/// Serialize a u128 as a JSON string so large amounts survive the JavaScript
/// 53-bit Number precision limit without truncation.
pub(crate) fn serialize_u128_as_string<S: serde::Serializer>(
    val: &u128,
    s: S,
) -> Result<S::Ok, S::Error> {
    s.serialize_str(&val.to_string())
}

#[derive(Serialize)]
pub(crate) struct FaucetStats {
    pub(crate) total_drips: u64,
    /// Total tCREG distributed in wei (serialised as string for JS compatibility).
    #[serde(serialize_with = "serialize_u128_as_string")]
    pub(crate) total_distributed: u128,
    /// Total native ETH distributed in wei (serialised as string).
    #[serde(serialize_with = "serialize_u128_as_string")]
    pub(crate) total_native_distributed: u128,
    pub(crate) unique_addresses: usize,
    pub(crate) last_drip: Option<DateTime<Utc>>,
    pub(crate) unresolved_claims: u64,
}

/// Request to drip tokens
#[derive(Deserialize)]
pub(crate) struct DripRequest {
    pub(crate) address: String,
    /// The PoW challenge string returned by /api/challenge.
    pub(crate) challenge: Option<String>,
    /// The nonce the client found such that SHA256(challenge||nonce) has N leading zero bits.
    pub(crate) nonce: Option<String>,
}

/// PoW challenge response
#[derive(Serialize)]
pub(crate) struct ChallengeResponse {
    pub(crate) challenge: String,
    pub(crate) difficulty: u8,
    pub(crate) ttl_secs: u64,
}

/// Drip response
#[derive(Serialize)]
pub(crate) struct DripResponse {
    pub(crate) success: bool,
    pub(crate) message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) tx_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) amount: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) retry_after_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) cooldown_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) token_tx_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) native_tx_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) token_amount: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) native_amount: Option<String>,
}

impl DripResponse {
    pub(crate) fn error(message: impl Into<String>) -> Self {
        let msg = message.into();
        Self {
            success: false,
            message: msg.clone(),
            error: Some(msg),
            tx_hash: None,
            amount: None,
            retry_after_seconds: None,
            cooldown_seconds: None,
            token_tx_hash: None,
            native_tx_hash: None,
            token_amount: None,
            native_amount: None,
        }
    }
}
