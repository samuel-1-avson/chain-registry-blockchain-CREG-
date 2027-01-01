// crates/node/src/config.rs

use alloy::primitives::Address;
use axum::http::{HeaderValue, Method};
use std::path::PathBuf;
use uuid::Uuid;

/// Floor applied when overlaying chain-spec `vote_timeout_ms` onto
/// `vote_timeout_secs`. Matches the behavioural-sandbox wall clock so a
/// 10s spec timeout cannot expire while analysis is still running. Time spent
/// queueing for a separate sandbox container is added by the vote round.
pub(crate) const MIN_SPEC_VOTE_TIMEOUT_SECS: u64 = 120;

/// Empty/zero staking means chain-authoritative validator-set sync is off.
/// A malformed address is never treated as zero.
pub fn parse_staking_contract_address(raw: &str) -> Result<Option<Address>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("0x0000000000000000000000000000000000000000")
    {
        return Ok(None);
    }
    trimmed
        .parse::<Address>()
        .map(Some)
        .map_err(|error| format!("CREG_STAKING_ADDR is invalid ({trimmed}): {error}"))
}

fn address_is_unset(raw: &str) -> bool {
    matches!(parse_staking_contract_address(raw), Ok(None))
}

/// Which ML-DSA-44 seed a validator signs with after
/// [`NodeConfig::select_validator_pq_seed`] (ADR-017 key rotation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqSeedSelection {
    /// The current seed derives the certified key, or none is certified.
    Current,
    /// The next seed derives the certified key and is now the current one.
    SwitchedToNext,
    /// Neither seed derives the certified key.
    NoMatch,
}

/// The validator's signing keys: the Ed25519 key used before hybrid
/// activation, and the hybrid Ed25519 + ML-DSA-44 key (`ADR-017`) when the
/// ML-DSA-44 seed is configured.
pub struct ValidatorSigningKeys {
    pub ed25519: common::crypto::SigningKey,
    pub hybrid: Option<common::crypto::SigningKey>,
}

impl ValidatorSigningKeys {
    /// Key to sign with at `height`: hybrid from activation on.
    pub fn for_height(
        &self,
        vote_v4_activation_height: Option<u64>,
        height: u64,
    ) -> Option<&common::crypto::SigningKey> {
        if vote_v4_activation_height.is_some_and(|activation| height >= activation) {
            self.hybrid.as_ref()
        } else {
            Some(&self.ed25519)
        }
    }

    fn key_at(
        &self,
        activation_height: Option<u64>,
        height: u64,
    ) -> anyhow::Result<&common::crypto::SigningKey> {
        self.for_height(activation_height, height).ok_or_else(|| {
            anyhow::anyhow!(
                "refusing to sign at height {height}: ADR-017 hybrid signatures are required from height {} and CREG_VALIDATOR_PQ_KEY is not loaded",
                activation_height.unwrap_or_default()
            )
        })
    }

    /// Sign a consensus message that governs `height`: Ed25519 before hybrid
    /// activation, hybrid Ed25519 + ML-DSA-44 from it. Returns the Ed25519
    /// signature hex and the ML-DSA-44 component. A validator without its
    /// ML-DSA-44 seed refuses to sign after activation instead of signing
    /// Ed25519-only (ADR-017 §4).
    pub fn sign_at(
        &self,
        activation_height: Option<u64>,
        height: u64,
        message: &[u8],
    ) -> anyhow::Result<(String, Option<String>)> {
        Ok(common::validator_signature::sign_validator_message(
            self.key_at(activation_height, height)?,
            message,
        ))
    }

    /// [`Self::sign_at`] for messages with a single signature field
    /// (view-change votes, re-proposal envelopes).
    pub fn sign_combined_at(
        &self,
        activation_height: Option<u64>,
        height: u64,
        message: &[u8],
    ) -> anyhow::Result<String> {
        let key = self.key_at(activation_height, height)?;
        Ok(common::validator_signature::sign_validator_message_combined(key, message))
    }

    /// PBFT PREPARE or COMMIT signature for `block_hash` at `height`.
    pub fn pbft_signature_at(
        &self,
        activation_height: Option<u64>,
        height: u64,
        validator_id: &str,
        phase: &str,
        block_hash: &str,
    ) -> anyhow::Result<common::BlockSignature> {
        let message = consensus::pbft::pbft_signature_message(phase, block_hash);
        let (signature, pq_signature) =
            self.sign_at(activation_height, height, message.as_bytes())?;
        Ok(common::BlockSignature {
            validator_id: validator_id.to_owned(),
            pubkey: self.pubkey_hex(),
            signature,
            pq_signature,
        })
    }

    /// The Ed25519 public key that identifies this validator in both schemes.
    pub fn pubkey_hex(&self) -> String {
        common::validator_signature::validator_ed25519_pubkey_hex(&self.ed25519)
    }
}

fn decode_seed(
    secret: &chain_registry_secrets::SecretString,
    name: &str,
) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
    let raw = secret.expose_secret().trim();
    let raw = raw.strip_prefix("0x").unwrap_or(raw);
    let bytes =
        zeroize::Zeroizing::new(hex::decode(raw).map_err(|_| format!("{name} is not valid hex"))?);
    let seed: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        format!(
            "{name} must be 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        )
    })?;
    Ok(zeroize::Zeroizing::new(seed))
}

fn same_evm_address(left: &str, right: &str) -> bool {
    match (
        left.trim().parse::<Address>(),
        right.trim().parse::<Address>(),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => left.trim().eq_ignore_ascii_case(right.trim()),
    }
}

/// Adopt the spec address when env is empty/zero. When the spec is signature
/// verified, a non-zero env that disagrees is a hard error (stale TESTNET_* /
/// CREG_*_ADDR must not silently override the signed contracts).
fn adopt_or_reject_spec_contract(
    current: &mut String,
    spec_addr: Option<&String>,
    env_name: &str,
    signature_verified: bool,
    errors: &mut Vec<String>,
) {
    let Some(spec_addr) = spec_addr else {
        return;
    };
    if address_is_unset(spec_addr) {
        return;
    }
    if address_is_unset(current) {
        *current = spec_addr.clone();
        return;
    }
    if same_evm_address(current, spec_addr) {
        return;
    }
    if signature_verified {
        errors.push(format!(
            "{env_name}={current} does not match the signed chain spec ({spec_addr})"
        ));
    }
}

#[derive(Debug, Clone)]
pub struct CorsConfig {
    pub allowed_origins: Vec<String>,
    pub allowed_methods: Vec<String>,
    pub allow_credentials: bool,
}

impl Default for CorsConfig {
    fn default() -> Self {
        Self {
            allowed_origins: Vec::new(),
            allowed_methods: default_cors_methods(),
            allow_credentials: false,
        }
    }
}

impl CorsConfig {
    pub fn from_env() -> Self {
        Self::from_env_values(
            &std::env::var("CREG_CORS_ALLOWED_ORIGINS").unwrap_or_default(),
            &std::env::var("CREG_CORS_ALLOWED_METHODS")
                .unwrap_or_else(|_| default_cors_methods().join(",")),
            env("CREG_CORS_ALLOW_CREDENTIALS", "false") == "true",
        )
    }

    fn from_env_values(origins_raw: &str, methods_raw: &str, allow_credentials: bool) -> Self {
        let allowed_origins = parse_csv(origins_raw)
            .into_iter()
            .map(|origin| normalize_cors_origin(&origin))
            .collect();

        let allowed_methods = {
            let parsed = parse_csv(methods_raw)
                .into_iter()
                .map(|method| method.to_ascii_uppercase())
                .collect::<Vec<_>>();
            if parsed.is_empty() {
                default_cors_methods()
            } else {
                parsed
            }
        };

        Self {
            allowed_origins,
            allowed_methods,
            allow_credentials,
        }
    }

    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();

        let has_wildcard = self.allowed_origins.iter().any(|origin| origin == "*");
        if has_wildcard && self.allowed_origins.len() > 1 {
            errors
                .push("CREG_CORS_ALLOWED_ORIGINS cannot combine `*` with explicit origins.".into());
        }

        if self.allow_credentials && self.allowed_origins.is_empty() {
            errors.push(
                "CREG_CORS_ALLOW_CREDENTIALS=true requires at least one explicit origin in CREG_CORS_ALLOWED_ORIGINS.".into(),
            );
        }

        if self.allow_credentials && has_wildcard {
            errors.push(
                "CREG_CORS_ALLOW_CREDENTIALS=true cannot be used with wildcard CREG_CORS_ALLOWED_ORIGINS=*; configure explicit origins instead.".into(),
            );
        }

        for origin in &self.allowed_origins {
            if origin == "*" {
                continue;
            }
            if !origin.starts_with("http://") && !origin.starts_with("https://") {
                errors.push(format!(
                    "CORS origin `{}` must start with http:// or https://",
                    origin
                ));
                continue;
            }
            if HeaderValue::from_str(origin).is_err() {
                errors.push(format!(
                    "CORS origin `{}` is not a valid header value",
                    origin
                ));
            }
        }

        for method in &self.allowed_methods {
            if Method::from_bytes(method.as_bytes()).is_err() {
                errors.push(format!(
                    "CORS method `{}` is not a valid HTTP method",
                    method
                ));
            }
        }

        errors
    }
}

#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// Logical chain identifier (e.g. "creg-testnet-1"). Used as part of the
    /// network identity hash so a node configured for one chain cannot
    /// silently join another.
    pub chain_id: String,
    /// Canonical 64-character network genesis identity used in all new
    /// namespace-authority signatures.
    pub network_genesis_hash: String,
    /// Consensus-committed activation height for proof-retaining namespace
    /// ownership transactions. `None` keeps compatibility mode enabled.
    pub namespace_authority_activation_height: Option<u64>,
    /// `hybrid_signature_activation_height` from the signed chain spec
    /// (ADR-017/018/019). Below it, v4-only wire data (committee QCs,
    /// quarantine transactions, `status_root`) is invalid. It is consensus
    /// data, so it is taken only from the verified spec, never the env.
    /// It comes from the genesis `consensus_params` or from a signed
    /// `consensus_upgrades` entry (ADR-017 decision 6).
    pub vote_v4_activation_height: Option<u64>,
    /// Where `vote_v4_activation_height` came from; `None` when unscheduled.
    pub hybrid_activation_source: Option<common::ActivationSource>,
    /// ADR-017 §10.11: `publisher_ed25519_sunset_height` from the signed
    /// spec's `consensus_upgrades`, the first height at which publisher,
    /// controller and revocation signatures must be hybrid. Unset by
    /// default; consensus data, so never taken from the env.
    pub publisher_ed25519_sunset_height: Option<u64>,
    /// G-06 publisher allowlist: lower-case 64-hex Ed25519 publisher public
    /// keys. `None` disables the allowlist (pre-allowlist behaviour).
    pub publisher_allowlist: Option<Vec<String>>,
    /// Populated when `CREG_PUBLISHER_ALLOWLIST` is malformed; surfaced by
    /// `validate()` so the node refuses to start.
    pub publisher_allowlist_config_errors: Vec<String>,
    pub namespace_authority_policies: Vec<common::NamespaceAuthorityPolicySpec>,
    /// Startup-only provenance for consensus-critical authority policy pins.
    /// Activation is rejected unless these values came from a signature-
    /// verified chain spec.
    pub namespace_authority_policy_source_verified: bool,
    /// Retains fail-closed parsing errors instead of silently disabling CR-07.
    pub namespace_authority_config_errors: Vec<String>,
    /// Retains fail-closed secrets backend / Vault exclusivity errors (`VNA-25`).
    pub secrets_config_errors: Vec<String>,
    /// HTTP bind address for the REST API.
    pub listen_addr: String,
    /// Optional dedicated loopback/admin bind address for `/metrics`,
    /// `/api-docs`, and operator routes (`VNA-32`).
    pub admin_listen_addr: Option<String>,
    /// Whether `/metrics`, `/api-docs`, and `/v1/openapi.json` are served
    /// unauthenticated on the primary public HTTP port (`VNA-32`).
    pub expose_public_metrics_docs: bool,
    /// Whether the gRPC service is enabled (`CREG_GRPC_ENABLED`, default false; `VNA-04`).
    pub grpc_enabled: bool,
    /// gRPC bind address (`CREG_GRPC_LISTEN`, default `127.0.0.1:50051`; `VNA-04`).
    pub grpc_listen_addr: String,
    /// Persistent data directory (chain + pending pool).
    pub data_dir: PathBuf,
    /// P2P listen address (Multiaddr format).
    pub p2p_listen: String,
    /// Bootstrap peers for Kademlia discovery.
    pub p2p_seeds: Vec<String>,
    /// Ethereum RPC URL for the bridge.
    pub eth_rpc_url: String,
    /// Registry contract address on Ethereum.
    pub registry_addr: String,
    /// Governance contract address used to execute privileged registry actions.
    pub governance_addr: String,
    /// Test token contract address used by wallet and faucet flows.
    pub token_addr: String,
    /// Staking contract address used by publisher and validator staking.
    pub staking_addr: String,
    /// ValidatorRewards contract address on Ethereum for analysis work rewards.
    pub validator_rewards_addr: String,
    /// Treasury address (from ValidatorRewards or CregToken) used to fund rewards.
    /// Exposed for monitoring (see §9.12 and §15). Optional; set via CREG_TREASURY_ADDR if known.
    pub treasury_addr: Option<String>,
    /// Optional PinningRewards contract address for storage incentives.
    pub pinning_rewards_addr: Option<String>,
    /// Unique ID for this node (hex-encoded public key in production).
    pub node_id: String,
    /// This node's Ed25519 private key (hex), zeroizing & redacted in `Debug` (`VNA-25`).
    pub validator_privkey: Option<chain_registry_secrets::SecretString>,
    /// Consensus parameters from the signature-verified chain spec (`None`
    /// in legacy env-only mode). Source of the v4 quorum rules (ADR-019).
    pub consensus_params: Option<common::ConsensusParams>,
    /// 32-byte ML-DSA-44 seed (hex) completing the hybrid validator key
    /// (`ADR-017`, `CREG_VALIDATOR_PQ_KEY`). Required for a validator once
    /// `hybrid_signature_activation_height` is scheduled.
    pub validator_pq_seed: Option<chain_registry_secrets::SecretString>,
    /// ADR-017 key rotation: the next ML-DSA-44 seed
    /// (`CREG_VALIDATOR_PQ_KEY_NEXT`). The node signs with whichever of the
    /// two seeds derives the key the certified validator set names for it,
    /// and swaps them when a certified rotation takes effect
    /// ([`NodeConfig::select_validator_pq_seed`]).
    pub validator_pq_seed_next: Option<chain_registry_secrets::SecretString>,
    /// Separate secp256k1 private key for Ethereum bridge operations, zeroizing & redacted (`VNA-25`).
    pub bridge_privkey: Option<chain_registry_secrets::SecretString>,
    /// Whether this node is a validator (votes on packages).
    pub is_validator: bool,
    /// Peer node URLs for gossip and consensus message forwarding.
    pub peers: Vec<String>,
    /// How often the block producer ticks (seconds).
    pub block_interval_secs: u64,
    /// How long the validator pipeline waits for PBFT vote quorum (seconds).
    pub vote_timeout_secs: u64,
    /// IPFS API base URL.
    pub ipfs_url: String,
    /// The set of active validators (JSON-encoded).
    pub validator_set: common::ValidatorSet,
    /// Max peers for low-bandwidth environments
    pub max_peers: usize,
    /// Browser CORS policy for the REST API.
    pub cors: CorsConfig,
    /// Testnet mode: allows multiple nodes per machine.
    /// Mainnet (false) enforces a single node per data directory via PID lock.
    pub is_testnet: bool,
    /// Chain-spec `feature_flags.zk_validation`. Sepolia stays false; this
    /// field cannot be turned on from env. When true, production nodes refuse
    /// missing package-circuit keys at startup (ISSUE-005).
    pub zk_validation: bool,
    /// Chain-spec `feature_flags.threshold_encryption`. When true, shielded
    /// packages must be decrypted with t-of-n shares — single-node X25519 is
    /// refused. Sepolia keeps this false until share distribution ships.
    pub threshold_encryption: bool,
    /// When true on a candidate node, the node starts in observer mode until
    /// its identity appears in a certified validator-set transition anchored
    /// to the local canonical chain, then activates PBFT voting automatically.
    pub admission_auto_activate: bool,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            chain_id: String::new(),
            network_genesis_hash: String::new(),
            namespace_authority_activation_height: None,
            vote_v4_activation_height: None,
            hybrid_activation_source: None,
            publisher_ed25519_sunset_height: None,
            publisher_allowlist: None,
            publisher_allowlist_config_errors: Vec::new(),
            namespace_authority_policies: Vec::new(),
            namespace_authority_policy_source_verified: false,
            namespace_authority_config_errors: Vec::new(),
            secrets_config_errors: Vec::new(),
            listen_addr: String::new(),
            admin_listen_addr: None,
            expose_public_metrics_docs: true,
            grpc_enabled: false,
            grpc_listen_addr: "127.0.0.1:50051".to_string(),
            data_dir: PathBuf::new(),
            p2p_listen: String::new(),
            p2p_seeds: Vec::new(),
            eth_rpc_url: String::new(),
            registry_addr: String::new(),
            governance_addr: String::new(),
            token_addr: String::new(),
            staking_addr: String::new(),
            validator_rewards_addr: String::new(),
            treasury_addr: None,
            pinning_rewards_addr: None,
            node_id: String::new(),
            validator_privkey: None,
            consensus_params: None,
            validator_pq_seed: None,
            validator_pq_seed_next: None,
            bridge_privkey: None,
            is_validator: false,
            peers: Vec::new(),
            block_interval_secs: 0,
            vote_timeout_secs: 0,
            ipfs_url: String::new(),
            validator_set: common::ValidatorSet::default(),
            max_peers: 0,
            cors: CorsConfig::default(),
            is_testnet: false,
            zk_validation: false,
            threshold_encryption: false,
            admission_auto_activate: false,
        }
    }
}

impl NodeConfig {
    /// ADR-017 §10.11: which publisher, controller and revocation signatures
    /// a block at `height` accepts.
    pub fn publisher_signature_policy_at(
        &self,
        height: u64,
    ) -> common::publisher_signature::PublisherSignaturePolicy {
        common::publisher_signature::PublisherSignaturePolicy::at(
            self.vote_v4_activation_height,
            self.publisher_ed25519_sunset_height,
            height,
        )
    }

    pub async fn load() -> Self {
        let max_peers = env("CREG_MAX_PEERS", "15").parse().unwrap_or(15);

        let mut namespace_authority_config_errors = Vec::new();
        let namespace_authority_activation_height =
            match std::env::var("CREG_NAMESPACE_AUTHORITY_ACTIVATION_HEIGHT") {
                Ok(value) => match value.parse::<u64>() {
                    Ok(height) => Some(height),
                    Err(_) => {
                        namespace_authority_config_errors.push(
                            "CREG_NAMESPACE_AUTHORITY_ACTIVATION_HEIGHT must be an unsigned integer"
                                .to_owned(),
                        );
                        None
                    }
                },
                Err(std::env::VarError::NotPresent) => None,
                Err(std::env::VarError::NotUnicode(_)) => {
                    namespace_authority_config_errors.push(
                        "CREG_NAMESPACE_AUTHORITY_ACTIVATION_HEIGHT is not valid Unicode"
                            .to_owned(),
                    );
                    None
                }
            };
        let namespace_authority_policies_raw = env("CREG_NAMESPACE_AUTHORITY_POLICIES", "[]");
        let namespace_authority_policies =
            match serde_json::from_str(&namespace_authority_policies_raw) {
                Ok(policies) => policies,
                Err(error) => {
                    namespace_authority_config_errors.push(format!(
                        "CREG_NAMESPACE_AUTHORITY_POLICIES is invalid JSON: {error}"
                    ));
                    Vec::new()
                }
            };

        let admin_listen_addr = nonempty_env("CREG_ADMIN_LISTEN");
        let expose_public_metrics_docs = match nonempty_env("CREG_EXPOSE_PUBLIC_METRICS_DOCS") {
            Some(raw) => common::is_truthy_flag(&raw),
            None => !creg_public_validator() && admin_listen_addr.is_none(),
        };
        let grpc_enabled = common::parse_env_bool("CREG_GRPC_ENABLED");
        let grpc_listen_addr = env("CREG_GRPC_LISTEN", "127.0.0.1:50051");

        let (publisher_allowlist, publisher_allowlist_config_errors) =
            parse_publisher_allowlist_env();

        let mut config = Self {
            chain_id: env("CREG_CHAIN_ID", ""),
            network_genesis_hash: env("CREG_GENESIS_HASH", "")
                .trim()
                .trim_start_matches("0x")
                .to_ascii_lowercase(),
            namespace_authority_activation_height,
            vote_v4_activation_height: None,
            hybrid_activation_source: None,
            publisher_ed25519_sunset_height: None,
            publisher_allowlist,
            publisher_allowlist_config_errors,
            namespace_authority_policies,
            namespace_authority_policy_source_verified: false,
            namespace_authority_config_errors,
            secrets_config_errors: Vec::new(),
            listen_addr: env("CREG_LISTEN", "0.0.0.0:8080"),
            admin_listen_addr,
            expose_public_metrics_docs,
            grpc_enabled,
            grpc_listen_addr,
            data_dir: PathBuf::from(env("CREG_DATA_DIR", "./data")),
            node_id: env("CREG_NODE_ID", &Uuid::new_v4().to_string()),
            validator_privkey: None,
            consensus_params: None,
            validator_pq_seed: None,
            validator_pq_seed_next: None,
            bridge_privkey: None,
            is_validator: common::parse_env_bool("CREG_IS_VALIDATOR"),
            peers: std::env::var("CREG_PEERS")
                .unwrap_or_default()
                .split(',')
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect(),
            p2p_listen: env("CREG_P2P_LISTEN", "/ip4/0.0.0.0/tcp/4001"),
            p2p_seeds: p2p_seeds_from_env(),
            eth_rpc_url: eth_rpc_from_env(),
            registry_addr: env(
                "CREG_REGISTRY_ADDR",
                "0x0000000000000000000000000000000000000000",
            ),
            governance_addr: env(
                "CREG_GOVERNANCE_ADDR",
                "0x0000000000000000000000000000000000000000",
            ),
            token_addr: env(
                "CREG_TOKEN_ADDR",
                "0x0000000000000000000000000000000000000000",
            ),
            staking_addr: env(
                "CREG_STAKING_ADDR",
                "0x0000000000000000000000000000000000000000",
            ),
            validator_rewards_addr: env(
                "CREG_VALIDATOR_REWARDS_ADDR",
                "0x0000000000000000000000000000000000000000",
            ),
            treasury_addr: std::env::var("CREG_TREASURY_ADDR").ok(),
            pinning_rewards_addr: std::env::var("CREG_PINNING_REWARDS_ADDR").ok(),
            block_interval_secs: env("CREG_BLOCK_INTERVAL", "5").parse().unwrap_or(5),
            // NOTE: At large validator counts (thousands), the original 10s default is
            // unrealistic. We default higher for public testnets and allow override.
            // See scaling discussion in docs and validator_pipeline.
            vote_timeout_secs: env("CREG_VOTE_TIMEOUT_SECS", "120").parse().unwrap_or(120),
            ipfs_url: env("CREG_IPFS_URL", "http://127.0.0.1:5001"),
            validator_set: serde_json::from_str(&env("CREG_VALIDATOR_SET", "{\"validators\":[]}"))
                .unwrap_or_else(|_| common::ValidatorSet::new(vec![])),
            max_peers,
            cors: CorsConfig::from_env(),
            is_testnet: common::parse_env_bool("CREG_TESTNET"),
            zk_validation: false,
            threshold_encryption: false,
            admission_auto_activate: common::parse_env_bool("CREG_ADMISSION_AUTO_ACTIVATE"),
        };

        match chain_registry_secrets::SecretsProvider::from_env() {
            Ok(secrets) => {
                config.secrets_config_errors.extend(
                    chain_registry_secrets::validate_vault_exclusivity(secrets.backend()),
                );
                match secrets
                    .try_signing_key_secret(chain_registry_secrets::HotKeyRole::Bridge)
                    .await
                {
                    Ok(Some(bk)) => config.bridge_privkey = Some(bk),
                    Ok(None) => {}
                    Err(err) => config.secrets_config_errors.push(format!(
                        "failed to load bridge key from secrets backend: {err}"
                    )),
                }
                match secrets
                    .try_signing_key_secret(chain_registry_secrets::HotKeyRole::ValidatorEd25519)
                    .await
                {
                    Ok(Some(vk)) => config.validator_privkey = Some(vk),
                    Ok(None) => {}
                    Err(err) => config.secrets_config_errors.push(format!(
                        "failed to load validator key from secrets backend: {err}"
                    )),
                }
                if let Some(key_file) = nonempty_env("CREG_VALIDATOR_KEY_FILE") {
                    if matches!(
                        secrets.backend(),
                        chain_registry_secrets::SecretsBackend::Vault
                    ) {
                        config.secrets_config_errors.push(
                            "CREG_VALIDATOR_KEY_FILE must not be set when CREG_SECRETS_BACKEND=vault"
                                .to_string(),
                        );
                    } else if config.validator_privkey.is_none() {
                        match std::fs::read_to_string(&key_file) {
                            Ok(raw) => {
                                let trimmed = raw.trim().to_string();
                                if trimmed.is_empty() {
                                    config.secrets_config_errors.push(format!(
                                        "CREG_VALIDATOR_KEY_FILE ({key_file}) is empty"
                                    ));
                                } else {
                                    config.validator_privkey = Some(trimmed.into());
                                }
                            }
                            Err(err) => config.secrets_config_errors.push(format!(
                                "failed to read CREG_VALIDATOR_KEY_FILE ({key_file}): {err}"
                            )),
                        }
                    }
                }
                match secrets
                    .try_signing_key_secret(chain_registry_secrets::HotKeyRole::ValidatorMlDsa44)
                    .await
                {
                    Ok(Some(seed)) => config.validator_pq_seed = Some(seed),
                    Ok(None) => {}
                    Err(err) => config.secrets_config_errors.push(format!(
                        "failed to load validator ML-DSA-44 seed from secrets backend: {err}"
                    )),
                }
                // ADR-017: the ML-DSA-44 seed file that `creg validator
                // onboard` writes next to the Ed25519 key (`validator.pq.key`),
                // mounted the same way as `CREG_VALIDATOR_KEY_FILE`.
                if let Some(pq_key_file) = nonempty_env("CREG_VALIDATOR_PQ_KEY_FILE") {
                    if matches!(
                        secrets.backend(),
                        chain_registry_secrets::SecretsBackend::Vault
                    ) {
                        config.secrets_config_errors.push(
                            "CREG_VALIDATOR_PQ_KEY_FILE must not be set when CREG_SECRETS_BACKEND=vault"
                                .to_string(),
                        );
                    } else if config.validator_pq_seed.is_none() {
                        match std::fs::read_to_string(&pq_key_file) {
                            Ok(raw) => {
                                let trimmed = raw.trim().to_string();
                                if trimmed.is_empty() {
                                    config.secrets_config_errors.push(format!(
                                        "CREG_VALIDATOR_PQ_KEY_FILE ({pq_key_file}) is empty"
                                    ));
                                } else {
                                    config.validator_pq_seed = Some(trimmed.into());
                                }
                            }
                            Err(err) => config.secrets_config_errors.push(format!(
                                "failed to read CREG_VALIDATOR_PQ_KEY_FILE ({pq_key_file}): {err}"
                            )),
                        }
                    }
                }
                // ADR-017 key rotation: the next ML-DSA-44 seed, loaded the
                // same way (`validator.pq.next.key`).
                match secrets
                    .try_signing_key_secret(
                        chain_registry_secrets::HotKeyRole::ValidatorMlDsa44Next,
                    )
                    .await
                {
                    Ok(Some(seed)) => config.validator_pq_seed_next = Some(seed),
                    Ok(None) => {}
                    Err(err) => config.secrets_config_errors.push(format!(
                        "failed to load the next validator ML-DSA-44 seed from secrets backend: {err}"
                    )),
                }
                if let Some(next_file) = nonempty_env("CREG_VALIDATOR_PQ_KEY_NEXT_FILE") {
                    if matches!(
                        secrets.backend(),
                        chain_registry_secrets::SecretsBackend::Vault
                    ) {
                        config.secrets_config_errors.push(
                            "CREG_VALIDATOR_PQ_KEY_NEXT_FILE must not be set when CREG_SECRETS_BACKEND=vault"
                                .to_string(),
                        );
                    } else if config.validator_pq_seed_next.is_none() {
                        match std::fs::read_to_string(&next_file) {
                            Ok(raw) if raw.trim().is_empty() => {
                                config.secrets_config_errors.push(format!(
                                    "CREG_VALIDATOR_PQ_KEY_NEXT_FILE ({next_file}) is empty"
                                ))
                            }
                            Ok(raw) => {
                                config.validator_pq_seed_next = Some(raw.trim().to_string().into())
                            }
                            Err(err) => config.secrets_config_errors.push(format!(
                                "failed to read CREG_VALIDATOR_PQ_KEY_NEXT_FILE ({next_file}): {err}"
                            )),
                        }
                    }
                }
            }
            Err(err) => {
                config
                    .secrets_config_errors
                    .push(format!("CREG_SECRETS_BACKEND initialization failed: {err}"));
            }
        }

        config
    }

    /// Ed25519 and (when the ML-DSA-44 seed is configured) hybrid validator
    /// signing keys; `None` for a node without a validator key.
    pub fn validator_signing_keys(&self) -> Result<Option<ValidatorSigningKeys>, String> {
        let Some(ed_secret) = &self.validator_privkey else {
            return Ok(None);
        };
        let ed_seed = decode_seed(ed_secret, "CREG_VALIDATOR_KEY")?;
        let hybrid = self
            .validator_pq_seed
            .as_ref()
            .map(|pq_secret| {
                decode_seed(pq_secret, "CREG_VALIDATOR_PQ_KEY").map(|pq_seed| {
                    common::crypto::SigningKey::hybrid_from_seeds(&ed_seed, &pq_seed)
                })
            })
            .transpose()?;
        Ok(Some(ValidatorSigningKeys {
            ed25519: common::crypto::SigningKey::from_ed25519_seed(&ed_seed),
            hybrid,
        }))
    }

    /// The ML-DSA-44 public keys (lowercase hex) that the current and the
    /// next seed derive; `(None, None)` for a node without a validator key.
    pub fn validator_mldsa44_pubkeys(&self) -> Result<(Option<String>, Option<String>), String> {
        let Some(ed_secret) = &self.validator_privkey else {
            return Ok((None, None));
        };
        let ed_seed = decode_seed(ed_secret, "CREG_VALIDATOR_KEY")?;
        let derive = |secret: Option<&chain_registry_secrets::SecretString>, name: &str| {
            secret
                .map(|secret| {
                    decode_seed(secret, name).map(|pq_seed| {
                        let key = common::crypto::SigningKey::hybrid_from_seeds(&ed_seed, &pq_seed);
                        common::validator_signature::validator_mldsa44_pubkey_hex(&key)
                            .unwrap_or_default()
                    })
                })
                .transpose()
        };
        Ok((
            derive(self.validator_pq_seed.as_ref(), "CREG_VALIDATOR_PQ_KEY")?,
            derive(
                self.validator_pq_seed_next.as_ref(),
                "CREG_VALIDATOR_PQ_KEY_NEXT",
            )?,
        ))
    }

    /// ADR-017 key rotation: make the seed that derives
    /// `certified_pq_pubkey`, the key the certified validator set names for
    /// this validator, the one it signs with. The two seeds swap, so the
    /// previous key stays available until the operator removes it.
    pub fn select_validator_pq_seed(
        &mut self,
        certified_pq_pubkey: Option<&str>,
    ) -> Result<PqSeedSelection, String> {
        let Some(certified) = certified_pq_pubkey else {
            return Ok(PqSeedSelection::Current);
        };
        let (current, next) = self.validator_mldsa44_pubkeys()?;
        let matches = |key: &Option<String>| {
            key.as_deref()
                .is_some_and(|key| key.eq_ignore_ascii_case(certified))
        };
        if matches(&current) {
            Ok(PqSeedSelection::Current)
        } else if matches(&next) {
            std::mem::swap(
                &mut self.validator_pq_seed,
                &mut self.validator_pq_seed_next,
            );
            Ok(PqSeedSelection::SwitchedToNext)
        } else {
            Ok(PqSeedSelection::NoMatch)
        }
    }

    /// Validate the configuration and return a list of human-readable errors.
    /// Call this at startup before opening any resources.
    pub fn validate(&self) -> Vec<String> {
        self.validate_with(&PolicyEnv::from_env())
    }

    /// Policy form of [`Self::validate`] with explicit environment switches,
    /// shared with the fail-closed pre-vote gate.
    pub(crate) fn validate_with(&self, env: &PolicyEnv) -> Vec<String> {
        let mut errors = self.namespace_authority_config_errors.clone();
        errors.extend(self.secrets_config_errors.iter().cloned());
        errors.extend(self.publisher_allowlist_config_errors.iter().cloned());

        let is_zero_like = |value: &str| {
            let trimmed = value.trim();
            trimmed.is_empty()
                || trimmed.eq_ignore_ascii_case("0x0000000000000000000000000000000000000000")
        };

        if self.namespace_authority_activation_height.is_some() {
            let genesis_is_valid = self.network_genesis_hash.len() == 64
                && self
                    .network_genesis_hash
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit())
                && self.network_genesis_hash == self.network_genesis_hash.to_ascii_lowercase();
            if self.chain_id.trim().is_empty()
                || !genesis_is_valid
                || is_zero_like(&self.staking_addr)
                || self.namespace_authority_policies.is_empty()
            {
                errors.push(
                    "Authoritative namespace activation requires a chain ID, canonical genesis hash, non-zero staking contract, and pinned adapter policies"
                        .into(),
                );
            }
            if !self.namespace_authority_policy_source_verified {
                errors.push(
                    "Authoritative namespace activation requires policy pins from a signature-verified chain spec"
                        .into(),
                );
            }
            for policy in &self.namespace_authority_policies {
                let lower_sha256 = |value: &str| {
                    value.len() == 64
                        && value == value.to_ascii_lowercase()
                        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
                };
                if !common::is_canonical_single_line(&policy.adapter_id)
                    || !common::is_canonical_single_line(&policy.adapter_version)
                    || !lower_sha256(&policy.verifier_sha256)
                    || !lower_sha256(&policy.policy_sha256)
                    || !lower_sha256(&policy.trust_root_sha256)
                {
                    errors.push(
                        "Authoritative namespace adapter policy pins are not canonical".into(),
                    );
                }
            }
        }

        // A validator node (or auto-activating candidate) must have a signing key.
        if self.is_validator && self.validator_privkey.is_none() {
            errors.push(
                "CREG_IS_VALIDATOR=true but CREG_VALIDATOR_KEY is not set. \
                 Generate a key with `creg keygen` and set CREG_VALIDATOR_KEY."
                    .into(),
            );
        } else if self.admission_auto_activate && self.validator_privkey.is_none() {
            errors.push(
                "CREG_ADMISSION_AUTO_ACTIVATE=true requires CREG_VALIDATOR_KEY or CREG_VALIDATOR_KEY_FILE."
                    .into(),
            );
        }

        // Validate the key is proper hex if set (strip optional 0x prefix).
        if let Some(key) = &self.validator_privkey {
            let raw = key
                .expose_secret()
                .strip_prefix("0x")
                .unwrap_or(key.expose_secret());
            match hex::decode(raw) {
                Ok(bytes) if bytes.len() == 32 => {}
                Ok(bytes) => errors.push(format!(
                    "CREG_VALIDATOR_KEY must be 32 bytes (64 hex chars), got {} bytes",
                    bytes.len()
                )),
                Err(_) => errors.push("CREG_VALIDATOR_KEY is not valid hex".into()),
            }
        }

        // ADR-017 hybrid key: a validator must hold its ML-DSA-44 seed once
        // hybrid activation is scheduled. Which key the seed must derive is
        // decided by the certified validator-set history, not the bootstrap
        // spec: keys are enrolled and rotated on chain, so the node checks
        // its seeds against that record once the chain store is open.
        if let Some(seed) = &self.validator_pq_seed {
            if let Err(error) = decode_seed(seed, "CREG_VALIDATOR_PQ_KEY") {
                errors.push(error);
            }
        }
        if let Some(seed) = &self.validator_pq_seed_next {
            if let Err(error) = decode_seed(seed, "CREG_VALIDATOR_PQ_KEY_NEXT") {
                errors.push(error);
            }
            if self.validator_pq_seed.is_none() {
                errors.push(
                    "CREG_VALIDATOR_PQ_KEY_NEXT is set without CREG_VALIDATOR_PQ_KEY; a rotation needs the current seed too"
                        .into(),
                );
            }
        }
        if self.is_validator && self.vote_v4_activation_height.is_some() {
            match self.validator_signing_keys() {
                Ok(Some(ValidatorSigningKeys {
                    hybrid: Some(_), ..
                })) => {}
                Ok(Some(ValidatorSigningKeys { hybrid: None, .. })) => errors.push(
                    "hybrid_signature_activation_height is scheduled but CREG_VALIDATOR_PQ_KEY is not set; a validator needs its ML-DSA-44 seed to sign after activation (ADR-017)"
                        .into(),
                ),
                // A missing or malformed key is reported by the checks above.
                Ok(None) | Err(_) => {}
            }
        }

        // Validate the dedicated bridge key if set (I4). Strip optional 0x prefix.
        if let Some(key) = &self.bridge_privkey {
            let raw = key
                .expose_secret()
                .strip_prefix("0x")
                .unwrap_or(key.expose_secret());
            match hex::decode(raw) {
                Ok(bytes) if bytes.len() == 32 => {}
                Ok(bytes) => errors.push(format!(
                    "CREG_BRIDGE_KEY must be 32 bytes (64 hex chars), got {} bytes",
                    bytes.len()
                )),
                Err(_) => errors.push("CREG_BRIDGE_KEY is not valid hex".into()),
            }
        }

        // Warn if using the null registry address (bridge will not work).
        if is_zero_like(&self.registry_addr) {
            errors.push(
                "CREG_REGISTRY_ADDR is the zero address. \
                 Deploy Registry.sol and set CREG_REGISTRY_ADDR for Ethereum bridging."
                    .into(),
            );
        }

        if self.bridge_privkey.is_some() && is_zero_like(&self.governance_addr) {
            errors.push(
                "CREG_GOVERNANCE_ADDR is the zero address. \
                 Set CREG_GOVERNANCE_ADDR only for retired legacy batch-settlement research via Governance.sol."
                    .into(),
            );
        }

        if is_zero_like(&self.token_addr) {
            errors.push(
                "CREG_TOKEN_ADDR is not set. Wallet balances, faucet wiring, and staking UI will be unavailable until testnet artifacts are synced."
                    .into(),
            );
        }

        match parse_staking_contract_address(&self.staking_addr) {
            Err(error) => errors.push(error),
            Ok(None) if self.is_validator => errors.push(
                "CREG_IS_VALIDATOR=true requires a non-zero parseable CREG_STAKING_ADDR so validator-set sync cannot fall back to the static spec set."
                    .into(),
            ),
            Ok(None) => errors.push(
                "CREG_STAKING_ADDR is not set. Validator and publisher staking flows will be unavailable until testnet artifacts are synced."
                    .into(),
            ),
            Ok(Some(_)) => {}
        }

        if let Some(error) = self.validator_missing_p2p_seeds_error(env) {
            errors.push(error);
        }

        // Validate IPFS URL is a parseable HTTP endpoint.
        if self.ipfs_url.is_empty() {
            errors.push(
                "CREG_IPFS_URL is empty. Set it to the IPFS API endpoint \
                 (e.g. http://127.0.0.1:5001) for package pinning and validation."
                    .into(),
            );
        } else if !self.ipfs_url.starts_with("http://") && !self.ipfs_url.starts_with("https://") {
            errors.push(format!(
                "CREG_IPFS_URL ({}) must start with http:// or https://",
                self.ipfs_url
            ));
        }

        // ISSUE-004: reject malformed L1 RPC URLs at startup instead of
        // panicking later in the bridge retry loop.
        match self.eth_rpc_url.parse::<reqwest::Url>() {
            Ok(url) if matches!(url.scheme(), "http" | "https") => {}
            Ok(_) => errors.push(format!(
                "CREG_ETH_RPC is invalid ({}): must be an http:// or https:// URL",
                self.eth_rpc_url
            )),
            Err(error) => errors.push(format!(
                "CREG_ETH_RPC is invalid ({}): {error}",
                self.eth_rpc_url
            )),
        }

        errors.extend(self.cors.validate());

        // Block interval sanity check.
        if self.block_interval_secs == 0 {
            errors.push("CREG_BLOCK_INTERVAL must be > 0 seconds".into());
        }

        if self.grpc_enabled {
            match self.grpc_listen_addr.parse::<std::net::SocketAddr>() {
                Ok(addr) => {
                    if env.public_validator && !addr.ip().is_loopback() && !env.allow_public_grpc {
                        errors.push(format!(
                            "CREG_GRPC_LISTEN={} exposes plaintext gRPC on a public validator; bind to 127.0.0.1 or set CREG_GRPC_ALLOW_PUBLIC=true behind mTLS",
                            self.grpc_listen_addr
                        ));
                    }
                }
                Err(err) => errors.push(format!(
                    "CREG_GRPC_LISTEN is invalid ({}): {err}",
                    self.grpc_listen_addr
                )),
            }
        }

        if let Some(ref admin_addr) = self.admin_listen_addr {
            if let Err(err) = admin_addr.parse::<std::net::SocketAddr>() {
                errors.push(format!(
                    "CREG_ADMIN_LISTEN is invalid ({admin_addr}): {err}"
                ));
            }
        }

        // Validator-set pubkey sanity. An entry with an empty / zero pubkey can
        // never have its votes verified, so it would silently disable quorum
        // for that validator and skew the active count. Reject at boot.
        for v in &self.validator_set.validators {
            let trimmed = v.pubkey.trim().trim_start_matches("0x");
            if trimmed.is_empty() || trimmed.chars().all(|c| c == '0') {
                errors.push(format!(
                    "CREG_VALIDATOR_SET entry id='{}' has empty/zero pubkey — \
                     this validator could never be verified by peers. Fix the validator-set \
                     entry or remove it.",
                    v.id
                ));
                continue;
            }
            match hex::decode(trimmed) {
                Ok(bytes) if bytes.len() == 32 => {}
                Ok(bytes) => errors.push(format!(
                    "CREG_VALIDATOR_SET entry id='{}' pubkey must be 32 bytes (64 hex chars), got {} bytes",
                    v.id,
                    bytes.len()
                )),
                Err(_) => errors.push(format!(
                    "CREG_VALIDATOR_SET entry id='{}' pubkey is not valid hex",
                    v.id
                )),
            }
        }

        if self.zk_validation {
            errors.push(
                "zk_validation is retired (ADR-018 / VNA-22) and cannot be enabled in node runtime"
                    .to_string(),
            );
        }

        errors
    }

    fn validator_missing_p2p_seeds_error(&self, env: &PolicyEnv) -> Option<String> {
        if !self.is_validator || !self.p2p_seeds.is_empty() {
            return None;
        }
        if env.allows_isolated_validator(self.is_testnet) {
            return None;
        }
        Some(
            "CREG_IS_VALIDATOR=true requires at least one dialable P2P seed \
             (CREG_P2P_SEEDS or CREG_VALIDATOR_P2P_SEEDS). Isolated lab nodes may set \
             CREG_TESTNET=true and CREG_ALLOW_EMPTY_P2P_SEEDS=true."
                .into(),
        )
    }

    /// MAL-001: public validators (CREG_PUBLIC_VALIDATOR=true) must not run the
    /// behavioural-sandbox dev bypass and must use an isolated engine (nsjail, etc.).
    pub fn validate_mal001_public_validator(&self) -> Vec<String> {
        self.mal001_public_validator_errors(
            creg_public_validator(),
            env_flag_sandbox("CREG_DEV_SANDBOX"),
        )
    }

    /// Policy form of [`Self::validate_mal001_public_validator`] with explicit
    /// inputs, shared with the fail-closed pre-vote gate so both activation
    /// paths evaluate the same MAL-001 rule.
    pub(crate) fn mal001_public_validator_errors(
        &self,
        public_validator: bool,
        dev_sandbox_requested: bool,
    ) -> Vec<String> {
        if !self.is_validator || !public_validator || !dev_sandbox_requested {
            return Vec::new();
        }
        vec![
            "MAL-001: CREG_DEV_SANDBOX=true is forbidden when CREG_PUBLIC_VALIDATOR=true — \
             public validators must run a real sandbox (nsjail). Use docker-compose.fleet-sandbox.yml \
             or unset CREG_PUBLIC_VALIDATOR for local-only dev."
                .into(),
        ]
    }

    /// SBX-01 (P0-02): a validator must not hold the host Docker socket. The
    /// node never uses it (the sandbox is nsjail/Firecracker, not Docker), but
    /// anyone who reaches it owns the host. Refuse to start when the socket
    /// exists in this mount namespace, unless this is an explicit testnet lab
    /// opt-out (`CREG_TESTNET=true` and `CREG_ALLOW_DOCKER_SOCKET=true`).
    pub fn validate_no_docker_socket(&self) -> Vec<String> {
        self.no_docker_socket_errors(
            std::path::Path::new("/var/run/docker.sock").exists(),
            &std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default(),
            env_flag_sandbox("CREG_ALLOW_DOCKER_SOCKET"),
        )
    }

    /// Policy form of [`Self::validate_no_docker_socket`] with explicit mount
    /// facts, shared with the fail-closed pre-vote gate.
    pub(crate) fn no_docker_socket_errors(
        &self,
        docker_socket_present: bool,
        mountinfo: &str,
        allow_docker_socket_opt_out: bool,
    ) -> Vec<String> {
        if !self.is_validator {
            return Vec::new();
        }
        if self.is_testnet && allow_docker_socket_opt_out {
            return Vec::new();
        }
        if docker_socket_present || mountinfo_has_docker_socket(mountinfo) {
            return vec![
                "SBX-01: the host Docker socket is present in this validator's mount \
                 namespace (/var/run/docker.sock). Remove the socket mount and the docker \
                 group from the launch configuration; the sandbox does not need it. \
                 Isolated testnet labs may set CREG_TESTNET=true and \
                 CREG_ALLOW_DOCKER_SOCKET=true."
                    .into(),
            ];
        }
        Vec::new()
    }

    /// Reject unsafe configuration. The wildcard-CORS check applies to
    /// validators on any network; the remaining checks apply when
    /// `CREG_TESTNET` is not true.
    pub fn validate_production_security(&self) -> Vec<String> {
        self.validate_production_security_with(&PolicyEnv::from_env())
    }

    /// Policy form of [`Self::validate_production_security`] with explicit
    /// environment switches, shared with the fail-closed pre-vote gate.
    pub(crate) fn validate_production_security_with(&self, env: &PolicyEnv) -> Vec<String> {
        let mut errors = Vec::new();

        // A validator that answers any browser origin is reachable by any page
        // the operator's browser loads. This applies on testnet too: the
        // validator key is live there as well. Observers are unaffected.
        if self.is_validator && env.wildcard_cors && !env.allow_wildcard_cors {
            errors.push(
                "CREG_CORS_ALLOWED_ORIGINS=* on a validator is not allowed - any web page can call \
                 the validator API. List explicit origins or set CREG_ALLOW_WILDCARD_CORS=true to accept it."
                    .into(),
            );
        }

        if self.is_testnet {
            return errors;
        }

        if env.dev_sandbox {
            errors.push(
                "CREG_DEV_SANDBOX=true is not allowed when CREG_TESTNET=false — \
                 behavioural sandbox bypass must not run on production networks."
                    .into(),
            );
        }

        if env.small_cluster_quorum {
            errors.push(
                "CREG_PBFT_ALLOW_SMALL_CLUSTER_QUORUM=true is not allowed when CREG_TESTNET=false — \
                 relaxed PBFT quorum weakens BFT guarantees. Use a full validator set or enable testnet mode."
                    .into(),
            );
        }

        errors.extend(env.production_secrets_errors.iter().cloned());

        errors
    }

    /// SHA-256 over a canonical encoding of the node's network-identity inputs:
    ///   chain_id | registry | governance | staking | token | (id:pubkey)*
    ///
    /// Two nodes with the same hash agree on what network they are joining.
    /// Mutable state (stake, reputation, online status) is intentionally NOT
    /// included — we want this hash stable across the lifetime of the chain.
    /// All addresses and pubkeys are lower-cased before hashing so case
    /// differences in env files do not produce false mismatches.
    pub fn compute_network_identity_hash(&self) -> String {
        let mut validators: Vec<&common::Validator> =
            self.validator_set.validators.iter().collect();
        validators.sort_by(|a, b| a.id.cmp(&b.id));

        let mut buf = String::new();
        buf.push_str(self.chain_id.trim());
        buf.push('|');
        buf.push_str(
            &self
                .namespace_authority_activation_height
                .map(|height| height.to_string())
                .unwrap_or_else(|| "disabled".to_string()),
        );
        buf.push('|');
        buf.push_str(&self.registry_addr.trim().to_lowercase());
        buf.push('|');
        buf.push_str(&self.governance_addr.trim().to_lowercase());
        buf.push('|');
        buf.push_str(&self.staking_addr.trim().to_lowercase());
        buf.push('|');
        buf.push_str(&self.token_addr.trim().to_lowercase());
        let mut authority_policies = self.namespace_authority_policies.clone();
        authority_policies.sort_by(|left, right| {
            left.authority
                .ecosystem()
                .cmp(right.authority.ecosystem())
                .then_with(|| left.adapter_id.cmp(&right.adapter_id))
                .then_with(|| left.adapter_version.cmp(&right.adapter_version))
                .then_with(|| left.verifier_sha256.cmp(&right.verifier_sha256))
                .then_with(|| left.policy_sha256.cmp(&right.policy_sha256))
                .then_with(|| left.trust_root_sha256.cmp(&right.trust_root_sha256))
        });
        for policy in authority_policies {
            buf.push('|');
            buf.push_str(policy.authority.ecosystem());
            buf.push(':');
            buf.push_str(&policy.adapter_id);
            buf.push(':');
            buf.push_str(&policy.adapter_version);
            buf.push(':');
            buf.push_str(&policy.verifier_sha256.to_ascii_lowercase());
            buf.push(':');
            buf.push_str(&policy.policy_sha256.to_ascii_lowercase());
            buf.push(':');
            buf.push_str(&policy.trust_root_sha256.to_ascii_lowercase());
        }
        for v in validators {
            buf.push('|');
            buf.push_str(v.id.trim());
            buf.push(':');
            buf.push_str(
                v.pubkey
                    .trim()
                    .trim_start_matches("0x")
                    .to_lowercase()
                    .as_str(),
            );
        }
        common::sha256_hex(buf.as_bytes())
    }

    /// Pure helper: verify `expected` matches `compute_network_identity_hash()`.
    /// `None` (or an empty/whitespace value) skips the check. Case-insensitive,
    /// `0x` prefix optional. Always returns the computed hash so callers can
    /// log it.
    pub fn validate_genesis_hash_value(&self, expected: Option<&str>) -> Result<String, String> {
        let computed = self.compute_network_identity_hash();
        let expected = match expected.map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => v,
            None => return Ok(computed),
        };
        let normalized = expected.trim_start_matches("0x").to_lowercase();
        if normalized != computed {
            return Err(format!(
                "genesis hash mismatch — CREG_GENESIS_HASH={} but computed network identity hash is {}. \
                 Refusing to start; this node is configured for a different chain than expected. \
                 Re-check CREG_CHAIN_ID, contract addresses, and CREG_VALIDATOR_SET against your chain spec.",
                expected, computed
            ));
        }
        Ok(computed)
    }

    /// Reads `CREG_GENESIS_HASH` from the environment and delegates to
    /// `validate_genesis_hash_value`. Always returns the computed hash so the
    /// caller can log it at startup.
    pub fn validate_genesis_hash(&self) -> Result<String, String> {
        let raw = std::env::var("CREG_GENESIS_HASH").ok();
        self.validate_genesis_hash_value(raw.as_deref())
    }

    /// Apply a resolved chain spec, with env vars taking precedence unless the
    /// spec is signature-verified and a non-zero env address disagrees.
    pub fn apply_chain_spec(
        &mut self,
        spec: &common::ChainSpec,
        signature_verified: bool,
    ) -> Vec<String> {
        let mut errors = Vec::new();
        if self.chain_id.is_empty() {
            self.chain_id = spec.chain_id.clone();
        }
        self.namespace_authority_activation_height =
            spec.consensus_params.namespace_authority_activation_height;
        // ADR-017 decision 6: the activation may come from genesis or from a
        // signed upgrade; every rule reads the effective parameters.
        let activation = spec.hybrid_activation();
        self.vote_v4_activation_height = activation.map(|(height, _)| height);
        self.hybrid_activation_source = activation.map(|(_, source)| source);
        self.publisher_ed25519_sunset_height = spec.publisher_ed25519_sunset_height();
        if let Err(error) = spec.consensus_params.vote_v4_quorum().validate() {
            errors.push(error);
        }
        self.consensus_params = Some(spec.effective_consensus_params());
        self.namespace_authority_policies =
            spec.consensus_params.namespace_authority_policies.clone();
        self.namespace_authority_policy_source_verified = signature_verified;
        if let Ok(hash) = spec.compute_genesis_hash() {
            self.network_genesis_hash = hash.trim_start_matches("0x").to_ascii_lowercase();
        }
        if self.p2p_seeds.is_empty() {
            self.p2p_seeds = spec.p2p_seeds();
        }
        adopt_or_reject_spec_contract(
            &mut self.registry_addr,
            spec.contract("registry"),
            "CREG_REGISTRY_ADDR",
            signature_verified,
            &mut errors,
        );
        adopt_or_reject_spec_contract(
            &mut self.staking_addr,
            spec.contract("staking"),
            "CREG_STAKING_ADDR",
            signature_verified,
            &mut errors,
        );
        adopt_or_reject_spec_contract(
            &mut self.governance_addr,
            spec.contract("governance"),
            "CREG_GOVERNANCE_ADDR",
            signature_verified,
            &mut errors,
        );
        adopt_or_reject_spec_contract(
            &mut self.token_addr,
            spec.contract("creg_token"),
            "CREG_TOKEN_ADDR",
            signature_verified,
            &mut errors,
        );
        // Block interval from spec (unless env override is non-default)
        if self.block_interval_secs == 5 && spec.consensus_params.block_time_seconds != 5 {
            self.block_interval_secs = spec.consensus_params.block_time_seconds;
        }
        if std::env::var("CREG_VOTE_TIMEOUT_SECS").is_err()
            && spec.consensus_params.vote_timeout_ms > 0
        {
            self.vote_timeout_secs = spec
                .consensus_params
                .vote_timeout_ms
                .div_ceil(1000)
                .max(MIN_SPEC_VOTE_TIMEOUT_SECS);
        }
        // Validator set from spec (unless env override is non-empty)
        if self.validator_set.validators.is_empty() {
            self.validator_set = spec.to_runtime_validator_set();
        }
        // Spec is source of truth: env cannot turn ZK qualification or
        // threshold encryption on.
        self.zk_validation = spec.feature_flags.zk_validation;
        self.threshold_encryption = spec.feature_flags.threshold_encryption;
        errors
    }
}

fn default_cors_methods() -> Vec<String> {
    vec!["GET", "POST", "DELETE", "OPTIONS"]
        .into_iter()
        .map(str::to_string)
        .collect()
}

fn parse_csv(raw: &str) -> Vec<String> {
    let mut values = Vec::new();
    for value in raw
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if !values.iter().any(|existing| existing == value) {
            values.push(value.to_string());
        }
    }
    values
}

fn env_flag_true(name: &str) -> bool {
    common::parse_env_bool(name)
        || std::env::var(name)
            .ok()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("on"))
}

/// Matches `common::parse_env_bool` so MAL-001 and production checks accept
/// identical truthy spellings (`true`, `1`, `yes` case-insensitively).
fn env_flag_sandbox(name: &str) -> bool {
    common::parse_env_bool(name)
}

pub(crate) fn creg_public_validator() -> bool {
    env_flag_sandbox("CREG_PUBLIC_VALIDATOR")
}

/// True when `/proc/self/mountinfo` content shows a `docker.sock` mount in
/// this namespace (either the mount point or the bind source names it).
pub(crate) fn mountinfo_has_docker_socket(mountinfo: &str) -> bool {
    mountinfo.lines().any(|line| line.contains("docker.sock"))
}

/// Environment switches that the validator policy checks read. Plain data, so
/// the pre-vote gate can be tested without changing the process environment.
#[derive(Debug, Clone, Default)]
pub(crate) struct PolicyEnv {
    pub public_validator: bool,
    pub dev_sandbox: bool,
    pub small_cluster_quorum: bool,
    pub wildcard_cors: bool,
    pub allow_wildcard_cors: bool,
    pub allow_empty_p2p_seeds: bool,
    pub allow_public_grpc: bool,
    /// What the secrets policy for `CREG_TESTNET=false` finds wrong.
    pub production_secrets_errors: Vec<String>,
}

impl PolicyEnv {
    pub(crate) fn from_env() -> Self {
        Self {
            public_validator: creg_public_validator(),
            dev_sandbox: common::parse_env_bool("CREG_DEV_SANDBOX"),
            small_cluster_quorum: common::parse_env_bool("CREG_PBFT_ALLOW_SMALL_CLUSTER_QUORUM"),
            wildcard_cors: std::env::var("CREG_CORS_ALLOWED_ORIGINS")
                .is_ok_and(|raw| raw.split(',').any(|origin| origin.trim() == "*")),
            allow_wildcard_cors: common::parse_env_bool("CREG_ALLOW_WILDCARD_CORS"),
            allow_empty_p2p_seeds: env_flag_true("CREG_ALLOW_EMPTY_P2P_SEEDS"),
            allow_public_grpc: common::parse_env_bool("CREG_GRPC_ALLOW_PUBLIC"),
            production_secrets_errors: chain_registry_secrets::validate_production_secrets_policy(
                false,
            ),
        }
    }

    /// An isolated lab validator may run without P2P seeds and sync peers.
    pub(crate) fn allows_isolated_validator(&self, is_testnet: bool) -> bool {
        is_testnet && self.allow_empty_p2p_seeds && !self.public_validator
    }
}

/// Split [`NodeConfig::validate`] errors into notices about optional L1
/// integrations and errors that must stop the node.
pub(crate) fn partition_config_errors(
    errors: &[String],
    is_validator: bool,
) -> (Vec<String>, Vec<String>) {
    let mut warnings = Vec::new();
    let mut hard_errors = Vec::new();
    for err in errors {
        let is_optional_l1_notice = err.starts_with("CREG_REGISTRY_ADDR is the zero address")
            || err.starts_with("CREG_GOVERNANCE_ADDR is the zero address")
            || err.starts_with("CREG_TOKEN_ADDR is not set")
            || (!is_validator && err.starts_with("CREG_STAKING_ADDR is not set"));
        if is_optional_l1_notice {
            warnings.push(err.clone());
        } else {
            hard_errors.push(err.clone());
        }
    }
    (warnings, hard_errors)
}

/// Gossip delivers votes; it cannot rebuild a block we never received.
///
/// Block backfill (`sync.rs`) is the only recovery path for a node that fell
/// behind, and it is driven by `CREG_PEERS`. A validator without HTTP peers
/// wedges at its own tip the first time it misses a commit — and keeps
/// reporting `lag_blocks: 0`, because with no peers to compare against it
/// cannot see the gap. Fail fast instead, with the same escape hatch as the
/// P2P seed guard in `main.rs`.
// The binary target compiles this module separately from the library, so the
// library copy of this function has no caller.
#[allow(dead_code)]
pub(crate) fn validate_sync_peers_for_validator(config: &NodeConfig) -> anyhow::Result<()> {
    match missing_sync_peers_error(config, &PolicyEnv::from_env()) {
        Some(error) => Err(anyhow::anyhow!(error)),
        None => Ok(()),
    }
}

/// Policy form of [`validate_sync_peers_for_validator`] with explicit
/// environment switches, shared with the fail-closed pre-vote gate.
pub(crate) fn missing_sync_peers_error(config: &NodeConfig, env: &PolicyEnv) -> Option<String> {
    if !config.is_validator
        || !config.peers.is_empty()
        || env.allows_isolated_validator(config.is_testnet)
    {
        return None;
    }
    Some(
        "CREG_IS_VALIDATOR=true requires at least one HTTP sync peer (CREG_PEERS), \
         or the node cannot backfill blocks it missed. Isolated lab nodes may set \
         CREG_TESTNET=true and CREG_ALLOW_EMPTY_P2P_SEEDS=true."
            .into(),
    )
}

fn nonempty_env(name: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(value) if !value.trim().is_empty() => Some(value),
        _ => None,
    }
}

/// Parse `CREG_PUBLISHER_ALLOWLIST` (G-06, invite-only publishing).
///
/// Comma-separated Ed25519 publisher public keys, lower-case 64-hex (an
/// optional `0x` prefix is accepted and normalised away). Unset or blank
/// disables the allowlist, which is the pre-allowlist behaviour. Anything
/// else is a fatal configuration error: publishing must fail closed.
fn parse_publisher_allowlist_env() -> (Option<Vec<String>>, Vec<String>) {
    let raw = match nonempty_env("CREG_PUBLISHER_ALLOWLIST") {
        Some(raw) => raw,
        None => return (None, Vec::new()),
    };
    let mut keys: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for (index, entry) in raw.split(',').enumerate() {
        let entry = entry.trim();
        if entry.is_empty() {
            errors.push(format!(
                "CREG_PUBLISHER_ALLOWLIST has an empty entry at position {}",
                index + 1
            ));
            continue;
        }
        let normalised = entry.strip_prefix("0x").unwrap_or(entry);
        let canonical = normalised.len() == 64
            && normalised.bytes().all(|byte| byte.is_ascii_hexdigit())
            && normalised == normalised.to_ascii_lowercase();
        if !canonical {
            errors.push(format!(
                "CREG_PUBLISHER_ALLOWLIST entry {} is not a lower-case 64-hex Ed25519 public key",
                index + 1
            ));
            continue;
        }
        let key = normalised.to_string();
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    if keys.is_empty() && errors.is_empty() {
        errors.push("CREG_PUBLISHER_ALLOWLIST is set but lists no publisher keys".to_string());
    }
    (Some(keys), errors)
}

fn p2p_seeds_from_env() -> Vec<String> {
    nonempty_env("CREG_P2P_SEEDS")
        .or_else(|| nonempty_env("CREG_VALIDATOR_P2P_SEEDS"))
        .map(|raw| parse_csv(&raw))
        .unwrap_or_default()
}

fn eth_rpc_from_env() -> String {
    nonempty_env("CREG_ETH_RPC")
        .or_else(|| nonempty_env("CREG_ETH_RPC_URL"))
        .unwrap_or_else(|| "http://127.0.0.1:8545".to_string())
}

fn normalize_cors_origin(origin: &str) -> String {
    let trimmed = origin.trim();
    if trimmed == "*" {
        return "*".to_string();
    }

    trimmed.trim_end_matches('/').to_string()
}

fn env(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

#[cfg(test)]
pub(crate) fn global_test_env_lock() -> &'static tokio::sync::Mutex<()> {
    static GLOBAL_ENV_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> =
        std::sync::OnceLock::new();
    GLOBAL_ENV_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hold the crate-wide env mutex from sync tests so env-mutating unit tests
    /// in `config`, `api`, and `package_admission` never race across threads.
    fn env_guard() -> tokio::sync::MutexGuard<'static, ()> {
        super::global_test_env_lock().blocking_lock()
    }

    fn base_config() -> NodeConfig {
        NodeConfig {
            chain_id: "creg-test-1".into(),
            network_genesis_hash: String::new(),
            namespace_authority_activation_height: None,
            vote_v4_activation_height: None,
            hybrid_activation_source: None,
            publisher_ed25519_sunset_height: None,
            publisher_allowlist: None,
            publisher_allowlist_config_errors: vec![],
            namespace_authority_policies: vec![],
            namespace_authority_policy_source_verified: false,
            namespace_authority_config_errors: vec![],
            secrets_config_errors: vec![],
            listen_addr: "127.0.0.1:8080".into(),
            admin_listen_addr: None,
            expose_public_metrics_docs: true,
            grpc_enabled: false,
            grpc_listen_addr: "127.0.0.1:50051".into(),
            data_dir: PathBuf::from("./data"),
            p2p_listen: "/ip4/0.0.0.0/tcp/4001".into(),
            p2p_seeds: vec![],
            eth_rpc_url: "http://127.0.0.1:8545".into(),
            registry_addr: "0x0165878A594ca255338adfa4d48449f69242Eb8F".into(),
            governance_addr: "0x5FbDB2315678afecb367f032d93F642f64180aa3".into(),
            token_addr: "0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9".into(),
            staking_addr: "0xDc64a140Aa3E981100a9becA4E685f962f0cF6C9".into(),
            validator_rewards_addr: "0x0000000000000000000000000000000000000000".into(),
            treasury_addr: None,
            pinning_rewards_addr: None,
            node_id: "node-test".into(),
            validator_privkey: None,
            consensus_params: None,
            validator_pq_seed: None,
            validator_pq_seed_next: None,
            bridge_privkey: None,
            is_validator: false,
            peers: vec![],
            block_interval_secs: 5,
            vote_timeout_secs: 10,
            ipfs_url: "http://127.0.0.1:5001".into(),
            validator_set: common::ValidatorSet::new(vec![]),
            max_peers: 15,
            cors: CorsConfig::default(),
            is_testnet: true,
            zk_validation: false,
            threshold_encryption: false,
            admission_auto_activate: false,
        }
    }

    fn validator(id: &str, pubkey: &str) -> common::Validator {
        common::Validator {
            id: id.into(),
            alias: id.into(),
            pubkey: pubkey.into(),
            eth_address: String::new(),
            stake: 100,
            reputation: 100,
            status: "online".into(),
            performance_score: 500,
            contribution_count: 0,
            pq_pubkey: None,
        }
    }

    #[test]
    fn validator_wildcard_cors_is_rejected() {
        let _env = env_guard();
        std::env::set_var("CREG_CORS_ALLOWED_ORIGINS", "*");
        std::env::remove_var("CREG_ALLOW_WILDCARD_CORS");

        let mut validator = base_config();
        validator.is_validator = true;
        let errors = validator.validate_production_security();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("CREG_CORS_ALLOWED_ORIGINS")),
            "{errors:?}"
        );

        std::env::set_var("CREG_ALLOW_WILDCARD_CORS", "true");
        assert!(validator.validate_production_security().is_empty());
        std::env::remove_var("CREG_ALLOW_WILDCARD_CORS");

        let mut observer = base_config();
        observer.is_validator = false;
        assert!(observer.validate_production_security().is_empty());

        std::env::remove_var("CREG_CORS_ALLOWED_ORIGINS");
    }

    #[test]
    fn production_security_env_guards() {
        let _env = env_guard();
        std::env::set_var("CREG_DEV_SANDBOX", "true");
        std::env::set_var("CREG_PBFT_ALLOW_SMALL_CLUSTER_QUORUM", "true");
        std::env::set_var("CREG_SECRETS_BACKEND", "env");

        let mut prod = base_config();
        prod.is_testnet = false;
        let prod_errors = prod.validate_production_security();
        assert!(
            prod_errors.iter().any(|e| e.contains("CREG_DEV_SANDBOX")),
            "{prod_errors:?}"
        );
        assert!(
            prod_errors
                .iter()
                .any(|e| e.contains("CREG_PBFT_ALLOW_SMALL_CLUSTER_QUORUM")),
            "{prod_errors:?}"
        );
        assert!(
            prod_errors
                .iter()
                .any(|e| e.contains("CREG_SECRETS_BACKEND")),
            "{prod_errors:?}"
        );

        let testnet = base_config();
        assert!(!testnet.threshold_encryption);
        assert!(
            testnet.validate_production_security().is_empty(),
            "testnet should allow dev bypass env vars"
        );

        std::env::remove_var("CREG_DEV_SANDBOX");
        std::env::remove_var("CREG_PBFT_ALLOW_SMALL_CLUSTER_QUORUM");
        std::env::remove_var("CREG_SECRETS_BACKEND");
    }

    #[test]
    fn mal001_public_validator_rejects_dev_sandbox() {
        let _env = env_guard();
        std::env::set_var("CREG_DEV_SANDBOX", "true");
        std::env::set_var("CREG_PUBLIC_VALIDATOR", "true");

        let mut validator = base_config();
        validator.is_validator = true;
        let errors = validator.validate_mal001_public_validator();
        assert!(errors.iter().any(|e| e.contains("MAL-001")), "{errors:?}");

        std::env::remove_var("CREG_PUBLIC_VALIDATOR");
        assert!(
            validator.validate_mal001_public_validator().is_empty(),
            "without CREG_PUBLIC_VALIDATOR local dev bypass is allowed"
        );

        let observer = base_config();
        assert!(observer.validate_mal001_public_validator().is_empty());

        std::env::remove_var("CREG_DEV_SANDBOX");
    }

    #[test]
    fn mal001_public_validator_accepts_sandbox_truthy_spellings() {
        let _env = env_guard();
        std::env::set_var("CREG_DEV_SANDBOX", "1");
        std::env::set_var("CREG_PUBLIC_VALIDATOR", "1");

        let mut validator = base_config();
        validator.is_validator = true;
        let errors = validator.validate_mal001_public_validator();
        assert!(
            errors.iter().any(|e| e.contains("MAL-001")),
            "CREG_PUBLIC_VALIDATOR=1 must trigger MAL-001, got {errors:?}"
        );

        std::env::set_var("CREG_PUBLIC_VALIDATOR", "TRUE");
        let errors = validator.validate_mal001_public_validator();
        assert!(
            errors.iter().any(|e| e.contains("MAL-001")),
            "CREG_PUBLIC_VALIDATOR=TRUE must trigger MAL-001, got {errors:?}"
        );

        std::env::remove_var("CREG_PUBLIC_VALIDATOR");
        std::env::remove_var("CREG_DEV_SANDBOX");
    }

    #[test]
    fn cors_interval_ipfs_and_secrets_errors_are_always_fatal() {
        let sample = vec![
            "CREG_TOKEN_ADDR is not set. Wallet balances...".to_string(),
            "CREG_CORS_ALLOW_CREDENTIALS=true cannot be used with wildcard".to_string(),
            "CREG_BLOCK_INTERVAL must be > 0 seconds".to_string(),
            "CREG_IPFS_URL is empty.".to_string(),
            "CREG_VALIDATOR_KEY must not be set when CREG_SECRETS_BACKEND=vault".to_string(),
        ];
        let (warnings, hard) = partition_config_errors(&sample, false);
        assert_eq!(warnings.len(), 1);
        assert_eq!(hard.len(), 4);
    }

    #[test]
    fn rejects_invalid_validator_key_hex() {
        let mut cfg = base_config();
        cfg.is_validator = true;
        cfg.validator_privkey = Some("not-hex".into());
        let errors = cfg.validate();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("CREG_VALIDATOR_KEY") && e.contains("valid hex")),
            "expected invalid hex error, got: {:?}",
            errors
        );
    }

    #[test]
    fn rejects_short_validator_key() {
        let mut cfg = base_config();
        cfg.is_validator = true;
        cfg.validator_privkey = Some("deadbeef".into());
        let errors = cfg.validate();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("CREG_VALIDATOR_KEY") && e.contains("32 bytes")),
            "expected length error, got: {:?}",
            errors
        );
    }

    #[test]
    fn rejects_missing_validator_key_when_validator_mode() {
        let mut cfg = base_config();
        cfg.is_validator = true;
        cfg.validator_privkey = None;
        let errors = cfg.validate();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("CREG_IS_VALIDATOR=true") && e.contains("not set")),
            "expected missing key error, got: {:?}",
            errors
        );
    }

    #[test]
    fn mountinfo_detects_docker_socket_mounts() {
        // Real mountinfo shapes: bind mount of the host socket (validator
        // containers before SBX-01) and ordinary container mounts.
        let with_socket = "36 25 0:31 / / rw,relatime shared:1 - overlay overlay rw\n\
             45 36 0:38 /var/run/docker.sock /var/run/docker.sock rw,relatime shared:20 - tmpfs tmpfs rw\n\
             46 36 0:39 / /proc rw,nosuid,nodev,noexec,relatime shared:21 - proc proc rw\n";
        assert!(mountinfo_has_docker_socket(with_socket));
        let without_socket = "36 25 0:31 / / rw,relatime shared:1 - overlay overlay rw\n\
             46 36 0:39 / /proc rw,nosuid,nodev,noexec,relatime shared:21 - proc proc rw\n\
             47 36 0:40 /data /data rw,relatime shared:22 - ext4 /dev/sda1 rw\n";
        assert!(!mountinfo_has_docker_socket(without_socket));
        assert!(!mountinfo_has_docker_socket(""));
    }

    #[test]
    fn docker_socket_guard_ignores_observers() {
        let mut cfg = base_config();
        cfg.is_validator = false;
        assert!(cfg.validate_no_docker_socket().is_empty());
    }

    #[test]
    fn scheduled_hybrid_activation_requires_the_matching_ml_dsa_seed() {
        let pq_error = |errors: &[String]| {
            errors
                .iter()
                .any(|error| error.contains("CREG_VALIDATOR_PQ_KEY"))
        };
        let mut cfg = base_config();
        cfg.is_validator = true;
        cfg.validator_privkey = Some("11".repeat(32).into());
        // Not scheduled: no ML-DSA seed is needed.
        assert!(!pq_error(&cfg.validate()));

        cfg.vote_v4_activation_height = Some(100);
        assert!(pq_error(&cfg.validate()), "seed required once scheduled");

        cfg.validator_pq_seed = Some("22".repeat(31).into());
        assert!(pq_error(&cfg.validate()), "seed must be 32 bytes");

        cfg.validator_pq_seed = Some("22".repeat(32).into());
        let keys = cfg
            .validator_signing_keys()
            .expect("valid keys")
            .expect("validator keys");
        let hybrid = keys.hybrid.as_ref().expect("hybrid key");
        let (_, pq) = hybrid.public_key().hybrid_parts().expect("hybrid parts");
        let registered = |pq_pubkey: String| common::Validator {
            id: "node-test".into(),
            pubkey: keys.ed25519.public_key().to_hex(),
            pq_pubkey: Some(pq_pubkey),
            status: "active".into(),
            ..common::Validator::default()
        };
        cfg.validator_set = common::ValidatorSet::new(vec![registered(hex::encode(&pq))]);
        assert!(!pq_error(&cfg.validate()), "matching registration");
        // Keys are enrolled and rotated on chain, so the bootstrap entry is
        // not authoritative: a missing or different bootstrap key is checked
        // later, against the certified validator-set history.
        cfg.validator_set = common::ValidatorSet::new(vec![registered("ab".repeat(1312))]);
        assert!(!pq_error(&cfg.validate()), "rotated since genesis");
        cfg.validator_set = common::ValidatorSet::new(vec![common::Validator {
            pq_pubkey: None,
            ..registered(String::new())
        }]);
        assert!(
            !pq_error(&cfg.validate()),
            "enrolled on chain, not at genesis"
        );

        // The hybrid key signs exactly from activation.
        assert!(std::ptr::eq(
            keys.for_height(Some(100), 99).expect("ed25519"),
            &keys.ed25519
        ));
        assert!(std::ptr::eq(
            keys.for_height(Some(100), 100).expect("hybrid"),
            hybrid
        ));
    }

    #[test]
    fn the_certified_key_picks_the_ml_dsa_seed_a_validator_signs_with() {
        let mut cfg = base_config();
        cfg.is_validator = true;
        cfg.validator_privkey = Some("11".repeat(32).into());
        cfg.validator_pq_seed = Some("22".repeat(32).into());
        cfg.validator_pq_seed_next = Some("33".repeat(32).into());
        let (current, next) = cfg.validator_mldsa44_pubkeys().unwrap();
        let (current, next) = (current.unwrap(), next.unwrap());
        assert_ne!(current, next);

        // Nothing certified, or the current key certified: no change.
        assert_eq!(
            cfg.select_validator_pq_seed(None).unwrap(),
            PqSeedSelection::Current
        );
        assert_eq!(
            cfg.select_validator_pq_seed(Some(&current)).unwrap(),
            PqSeedSelection::Current
        );
        // The certified set rotated to the next key: the seeds swap.
        assert_eq!(
            cfg.select_validator_pq_seed(Some(&next)).unwrap(),
            PqSeedSelection::SwitchedToNext
        );
        let signing = cfg.validator_signing_keys().unwrap().unwrap();
        assert_eq!(
            common::validator_signature::validator_mldsa44_pubkey_hex(
                signing.hybrid.as_ref().unwrap()
            ),
            Some(next.clone())
        );
        assert_eq!(cfg.validator_mldsa44_pubkeys().unwrap().1, Some(current));
        assert_eq!(
            cfg.select_validator_pq_seed(Some(&"ab".repeat(1312)))
                .unwrap(),
            PqSeedSelection::NoMatch
        );

        // A next seed needs the current one and must be a 32-byte seed.
        let mut lone = base_config();
        lone.validator_privkey = Some("11".repeat(32).into());
        lone.validator_pq_seed_next = Some("33".repeat(32).into());
        assert!(lone
            .validate()
            .iter()
            .any(|error| error.contains("CREG_VALIDATOR_PQ_KEY_NEXT is set without")));
        cfg.validator_pq_seed_next = Some("33".repeat(31).into());
        assert!(cfg
            .validate()
            .iter()
            .any(|error| error.contains("CREG_VALIDATOR_PQ_KEY_NEXT must be 32 bytes")));
    }

    #[test]
    fn malformed_staking_addr_is_never_treated_as_zero() {
        assert!(parse_staking_contract_address("not-an-address").is_err());
        assert!(parse_staking_contract_address("0x1234").is_err());
        assert_eq!(parse_staking_contract_address("").unwrap(), None);
        assert_eq!(
            parse_staking_contract_address("0x0000000000000000000000000000000000000000").unwrap(),
            None
        );
        assert!(
            parse_staking_contract_address("0xDc64a140Aa3E981100a9becA4E685f962f0cF6C9")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn validator_requires_parseable_staking_addr() {
        let mut cfg = base_config();
        cfg.is_validator = true;
        cfg.validator_privkey =
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into());
        cfg.staking_addr = String::new();
        let errors = cfg.validate();
        assert!(
            errors.iter().any(|e| e.contains(
                "CREG_IS_VALIDATOR=true requires a non-zero parseable CREG_STAKING_ADDR"
            )),
            "expected fail-closed staking error, got: {errors:?}"
        );

        cfg.staking_addr = "not-an-address".into();
        let errors = cfg.validate();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("CREG_STAKING_ADDR is invalid")),
            "expected invalid staking address error, got: {errors:?}"
        );
    }

    #[test]
    fn observer_may_start_without_staking_addr() {
        let mut cfg = base_config();
        cfg.is_validator = false;
        cfg.staking_addr = String::new();
        let errors = cfg.validate();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("CREG_STAKING_ADDR is not set")),
            "expected advisory unset warning, got: {errors:?}"
        );
        assert!(
            errors
                .iter()
                .all(|e| !e.contains("CREG_STAKING_ADDR is invalid")
                    && !e.contains("CREG_IS_VALIDATOR=true requires a non-zero parseable")),
            "observer must not fail-closed on missing staking, got: {errors:?}"
        );
    }

    #[test]
    fn malformed_eth_rpc_url_is_a_hard_config_error() {
        let mut cfg = base_config();
        cfg.eth_rpc_url = "not-a-url".into();
        let errors = cfg.validate();
        assert!(
            errors.iter().any(|e| e.contains("CREG_ETH_RPC is invalid")),
            "expected invalid RPC URL error, got: {errors:?}"
        );
    }

    #[test]
    fn default_eth_rpc_url_is_accepted() {
        let cfg = base_config();
        assert!(
            cfg.validate()
                .iter()
                .all(|e| !e.contains("CREG_ETH_RPC is invalid")),
            "default RPC URL must parse, got: {:?}",
            cfg.validate()
        );
    }

    #[test]
    fn rejects_empty_pubkey() {
        let mut cfg = base_config();
        cfg.validator_set = common::ValidatorSet::new(vec![validator("node-1", "")]);
        let errors = cfg.validate();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("node-1") && e.contains("empty/zero pubkey")),
            "expected empty-pubkey error, got: {:?}",
            errors
        );
    }

    #[test]
    fn rejects_zero_pubkey() {
        let mut cfg = base_config();
        cfg.validator_set = common::ValidatorSet::new(vec![validator(
            "node-zero",
            "0000000000000000000000000000000000000000000000000000000000000000",
        )]);
        let errors = cfg.validate();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("node-zero") && e.contains("empty/zero pubkey")),
            "expected zero-pubkey error, got: {:?}",
            errors
        );
    }

    #[test]
    fn rejects_short_pubkey() {
        let mut cfg = base_config();
        cfg.validator_set = common::ValidatorSet::new(vec![validator("node-short", "deadbeef")]);
        let errors = cfg.validate();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("node-short") && e.contains("32 bytes")),
            "expected length error, got: {:?}",
            errors
        );
    }

    #[test]
    fn accepts_valid_pubkey() {
        let mut cfg = base_config();
        cfg.validator_set = common::ValidatorSet::new(vec![validator(
            "node-ok",
            "808704b7245921ce7fa3d923bccd0cc30cea91885bc639e92ba4e4c20fcfe6bd",
        )]);
        let errors = cfg.validate();
        assert!(
            !errors.iter().any(|e| e.contains("node-ok")),
            "expected no errors for valid pubkey, got: {:?}",
            errors
        );
    }

    fn pk(prefix: &str) -> String {
        // Build a 32-byte hex string by repeating the prefix and zero-padding.
        let mut s = String::from(prefix);
        while s.len() < 64 {
            s.push('0');
        }
        s.truncate(64);
        s
    }

    #[test]
    fn identity_hash_is_deterministic() {
        let cfg = base_config();
        let h1 = cfg.compute_network_identity_hash();
        let h2 = cfg.compute_network_identity_hash();
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64, "sha256 hex must be 64 chars, got {}", h1);
    }

    #[test]
    fn identity_hash_orders_validators_by_id() {
        let mut cfg_a = base_config();
        cfg_a.validator_set = common::ValidatorSet::new(vec![
            validator("alpha", &pk("aa")),
            validator("beta", &pk("bb")),
        ]);
        let mut cfg_b = base_config();
        cfg_b.validator_set = common::ValidatorSet::new(vec![
            validator("beta", &pk("bb")),
            validator("alpha", &pk("aa")),
        ]);
        assert_eq!(
            cfg_a.compute_network_identity_hash(),
            cfg_b.compute_network_identity_hash(),
            "validator order in CREG_VALIDATOR_SET must not affect the network identity hash"
        );
    }

    #[test]
    fn identity_hash_is_case_insensitive_for_addrs_and_keys() {
        let mut cfg_lower = base_config();
        cfg_lower.registry_addr = "0xdc64a140aa3e981100a9beca4e685f962f0cf6c9".into();
        cfg_lower.validator_set =
            common::ValidatorSet::new(vec![validator("node-1", &pk("aabb").to_lowercase())]);
        let mut cfg_upper = base_config();
        cfg_upper.registry_addr = "0xDC64A140AA3E981100A9BECA4E685F962F0CF6C9".into();
        cfg_upper.validator_set =
            common::ValidatorSet::new(vec![validator("node-1", &pk("AABB").to_uppercase())]);
        assert_eq!(
            cfg_lower.compute_network_identity_hash(),
            cfg_upper.compute_network_identity_hash()
        );
    }

    #[test]
    fn identity_hash_changes_with_chain_id() {
        let mut cfg = base_config();
        let h1 = cfg.compute_network_identity_hash();
        cfg.chain_id = "creg-mainnet".into();
        let h2 = cfg.compute_network_identity_hash();
        assert_ne!(h1, h2, "different chain_id must produce a different hash");
    }

    #[test]
    fn identity_hash_changes_when_validator_pubkey_changes() {
        let mut cfg = base_config();
        cfg.validator_set = common::ValidatorSet::new(vec![validator("node-1", &pk("11"))]);
        let h1 = cfg.compute_network_identity_hash();
        cfg.validator_set = common::ValidatorSet::new(vec![validator("node-1", &pk("22"))]);
        let h2 = cfg.compute_network_identity_hash();
        assert_ne!(h1, h2);
    }

    #[test]
    fn validate_genesis_hash_value_passes_when_unset() {
        let cfg = base_config();
        let computed = cfg
            .validate_genesis_hash_value(None)
            .expect("None should pass");
        assert_eq!(computed, cfg.compute_network_identity_hash());
        assert_eq!(
            cfg.validate_genesis_hash_value(Some("")).unwrap(),
            cfg.validate_genesis_hash_value(Some("   ")).unwrap()
        );
    }

    #[test]
    fn validate_genesis_hash_value_passes_on_match() {
        let cfg = base_config();
        let computed = cfg.compute_network_identity_hash();
        // Pass with and without 0x prefix, mixed case.
        cfg.validate_genesis_hash_value(Some(&computed))
            .expect("exact match");
        cfg.validate_genesis_hash_value(Some(&format!("0x{}", computed)))
            .expect("0x-prefixed match");
        cfg.validate_genesis_hash_value(Some(&computed.to_uppercase()))
            .expect("uppercase match");
    }

    #[test]
    fn validate_genesis_hash_value_rejects_mismatch() {
        let cfg = base_config();
        let bogus = "0".repeat(64);
        let err = cfg
            .validate_genesis_hash_value(Some(&bogus))
            .expect_err("mismatch must error");
        assert!(err.contains("genesis hash mismatch"));
        assert!(err.contains(&bogus));
    }

    #[test]
    fn cors_defaults_are_safe() {
        let cfg = base_config();
        assert!(cfg.cors.allowed_origins.is_empty());
        assert!(!cfg.cors.allow_credentials);
        assert_eq!(
            cfg.cors.allowed_methods,
            vec!["GET", "POST", "DELETE", "OPTIONS"]
        );
        assert!(cfg.cors.validate().is_empty());
    }

    #[test]
    fn cors_rejects_wildcard_with_credentials() {
        let mut cfg = base_config();
        cfg.cors = CorsConfig {
            allowed_origins: vec!["*".into()],
            allowed_methods: default_cors_methods(),
            allow_credentials: true,
        };

        let errors = cfg.validate();
        assert!(
            errors
                .iter()
                .any(|error| error.contains("cannot be used with wildcard")),
            "expected wildcard+credentials validation error, got: {:?}",
            errors
        );
    }

    #[test]
    fn cors_from_env_values_normalizes_origins_and_methods() {
        let cors = CorsConfig::from_env_values(
            " https://explorer.example.com/ , http://localhost:4173 ",
            "get,post,options",
            true,
        );

        assert_eq!(
            cors.allowed_origins,
            vec![
                "https://explorer.example.com".to_string(),
                "http://localhost:4173".to_string()
            ]
        );
        assert_eq!(cors.allowed_methods, vec!["GET", "POST", "OPTIONS"]);
        assert!(cors.allow_credentials);
        assert!(cors.validate().is_empty());
    }

    #[test]
    fn apply_chain_spec_adopts_threshold_encryption_flag() {
        let mut spec: common::ChainSpec =
            serde_json::from_str(include_str!("../../../testnet/chain-spec.example.json"))
                .expect("example chain spec parses");
        assert!(!spec.feature_flags.threshold_encryption);

        let mut cfg = base_config();
        cfg.threshold_encryption = true;
        cfg.apply_chain_spec(&spec, false);
        assert!(
            !cfg.threshold_encryption,
            "spec false must clear a stale true"
        );

        spec.feature_flags.threshold_encryption = true;
        cfg.apply_chain_spec(&spec, false);
        assert!(cfg.threshold_encryption);
    }

    #[test]
    fn apply_chain_spec_adopts_zk_validation_flag_and_env_cannot_enable_it() {
        let mut spec: common::ChainSpec =
            serde_json::from_str(include_str!("../../../testnet/chain-spec.example.json"))
                .expect("example chain spec parses");
        assert!(!spec.feature_flags.zk_validation);

        let mut cfg = base_config();
        cfg.zk_validation = true;
        cfg.apply_chain_spec(&spec, false);
        assert!(
            !cfg.zk_validation,
            "spec false must clear a stale true; env must not enable ZK"
        );

        spec.feature_flags.zk_validation = true;
        cfg.apply_chain_spec(&spec, false);
        assert!(
            cfg.zk_validation,
            "apply_chain_spec must copy a true spec flag (does not change signed Sepolia)"
        );
    }

    #[test]
    fn production_zk_validation_requires_package_key_files() {
        let mut cfg = base_config();
        assert!(cfg
            .validate()
            .iter()
            .all(|e| !e.contains("zk_validation is retired")));
        cfg.zk_validation = true;
        let errors = cfg.validate();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("zk_validation is retired")),
            "retired zk_validation must fail closed, got {:?}",
            errors
        );
    }

    #[test]
    fn sepolia_like_config_does_not_require_zk_keys() {
        let cfg = base_config();
        assert!(!cfg.zk_validation);
        assert!(
            cfg.validate()
                .iter()
                .all(|error| !error.contains("ZK package key files")),
            "zk_validation false must not demand keys, got {:?}",
            cfg.validate()
        );
    }

    #[test]
    fn apply_chain_spec_floors_vote_timeout_to_sandbox_wall_clock() {
        let _env = env_guard();
        let previous = std::env::var("CREG_VOTE_TIMEOUT_SECS").ok();
        std::env::remove_var("CREG_VOTE_TIMEOUT_SECS");

        let spec: common::ChainSpec =
            serde_json::from_str(include_str!("../../../testnet/chain-spec.example.json"))
                .expect("example chain spec parses");
        assert_eq!(spec.consensus_params.vote_timeout_ms, 10_000);

        let mut cfg = base_config();
        cfg.vote_timeout_secs = 10;
        cfg.apply_chain_spec(&spec, false);
        assert_eq!(cfg.vote_timeout_secs, MIN_SPEC_VOTE_TIMEOUT_SECS);

        match previous {
            Some(value) => std::env::set_var("CREG_VOTE_TIMEOUT_SECS", value),
            None => std::env::remove_var("CREG_VOTE_TIMEOUT_SECS"),
        }
    }

    #[test]
    fn explicit_vote_timeout_env_is_not_overwritten_by_spec() {
        let _env = env_guard();
        std::env::set_var("CREG_VOTE_TIMEOUT_SECS", "15");
        let spec: common::ChainSpec =
            serde_json::from_str(include_str!("../../../testnet/chain-spec.example.json"))
                .expect("example chain spec parses");
        let mut cfg = base_config();
        cfg.vote_timeout_secs = 15;
        cfg.apply_chain_spec(&spec, false);
        assert_eq!(cfg.vote_timeout_secs, 15);
        std::env::remove_var("CREG_VOTE_TIMEOUT_SECS");
    }

    #[test]
    fn signed_spec_rejects_stale_env_contract_overrides() {
        let spec: common::ChainSpec =
            serde_json::from_str(include_str!("../../../testnet/chain-spec.sepolia.json"))
                .expect("signed sepolia spec parses");
        let spec_staking = spec.contract("staking").expect("staking").clone();
        let spec_registry = spec.contract("registry").expect("registry").clone();

        let mut cfg = base_config();
        cfg.staking_addr = "0xf28C63C4Aafd27025E535Ab9ab7B4daC18C96Bc2".into();
        cfg.registry_addr = String::new();
        cfg.governance_addr.clear();
        cfg.token_addr.clear();
        let errors = cfg.apply_chain_spec(&spec, true);
        assert!(
            errors.iter().any(|e| e.contains("CREG_STAKING_ADDR")
                && e.contains("does not match the signed chain spec")),
            "stale staking env must fail closed, got {errors:?}"
        );
        assert_eq!(cfg.registry_addr, spec_registry);

        let mut matching = base_config();
        matching.staking_addr = spec_staking.to_ascii_lowercase();
        matching.registry_addr = spec_registry.to_ascii_lowercase();
        matching.governance_addr = spec.contract("governance").unwrap().to_ascii_lowercase();
        matching.token_addr = spec.contract("creg_token").unwrap().to_ascii_lowercase();
        let errors = matching.apply_chain_spec(&spec, true);
        assert!(
            errors.is_empty(),
            "checksum-insensitive match must be accepted, got {errors:?}"
        );

        let mut unsigned = base_config();
        unsigned.staking_addr = "0xf28C63C4Aafd27025E535Ab9ab7B4daC18C96Bc2".into();
        let errors = unsigned.apply_chain_spec(&spec, false);
        assert!(
            errors.is_empty(),
            "unsigned overlay keeps env, got {errors:?}"
        );
        assert_eq!(
            unsigned.staking_addr,
            "0xf28C63C4Aafd27025E535Ab9ab7B4daC18C96Bc2"
        );
    }

    #[test]
    fn p2p_seeds_prefer_primary_env_then_validator_alias() {
        let _env = env_guard();
        std::env::remove_var("CREG_P2P_SEEDS");
        std::env::remove_var("CREG_VALIDATOR_P2P_SEEDS");
        assert!(p2p_seeds_from_env().is_empty());

        std::env::set_var(
            "CREG_VALIDATOR_P2P_SEEDS",
            "/ip4/1.1.1.1/tcp/1, /ip4/2.2.2.2/tcp/2",
        );
        assert_eq!(
            p2p_seeds_from_env(),
            vec![
                "/ip4/1.1.1.1/tcp/1".to_string(),
                "/ip4/2.2.2.2/tcp/2".to_string()
            ]
        );

        std::env::set_var("CREG_P2P_SEEDS", "/ip4/9.9.9.9/tcp/9");
        assert_eq!(p2p_seeds_from_env(), vec!["/ip4/9.9.9.9/tcp/9".to_string()]);

        std::env::remove_var("CREG_P2P_SEEDS");
        std::env::remove_var("CREG_VALIDATOR_P2P_SEEDS");
    }

    #[test]
    fn eth_rpc_prefers_primary_env_then_url_alias() {
        let _env = env_guard();
        std::env::remove_var("CREG_ETH_RPC");
        std::env::remove_var("CREG_ETH_RPC_URL");
        assert_eq!(eth_rpc_from_env(), "http://127.0.0.1:8545");

        std::env::set_var("CREG_ETH_RPC_URL", "https://sepolia.example/rpc");
        assert_eq!(eth_rpc_from_env(), "https://sepolia.example/rpc");

        std::env::set_var("CREG_ETH_RPC", "https://archive.example/rpc");
        assert_eq!(eth_rpc_from_env(), "https://archive.example/rpc");

        std::env::remove_var("CREG_ETH_RPC");
        std::env::remove_var("CREG_ETH_RPC_URL");
    }

    fn validator_config_with_key() -> NodeConfig {
        let mut cfg = base_config();
        cfg.is_validator = true;
        cfg.validator_privkey =
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into());
        cfg
    }

    #[test]
    fn validator_without_p2p_seeds_is_rejected_except_isolated_lab() {
        let _env = env_guard();
        std::env::remove_var("CREG_ALLOW_EMPTY_P2P_SEEDS");
        std::env::remove_var("CREG_PUBLIC_VALIDATOR");

        let cfg = validator_config_with_key();
        assert!(
            cfg.validate().iter().any(|error| error
                .contains("CREG_IS_VALIDATOR=true requires at least one dialable P2P seed")),
            "expected empty-seed hard error, got {:?}",
            cfg.validate()
        );

        std::env::set_var("CREG_ALLOW_EMPTY_P2P_SEEDS", "true");
        assert!(
            cfg.validate()
                .iter()
                .all(|error| !error.contains("dialable P2P seed")),
            "isolated lab hatch should allow empty seeds, got {:?}",
            cfg.validate()
        );

        std::env::set_var("CREG_PUBLIC_VALIDATOR", "true");
        assert!(
            cfg.validate()
                .iter()
                .any(|error| error.contains("dialable P2P seed")),
            "public validators must not use the empty-seed hatch, got {:?}",
            cfg.validate()
        );

        std::env::remove_var("CREG_ALLOW_EMPTY_P2P_SEEDS");
        std::env::remove_var("CREG_PUBLIC_VALIDATOR");
    }

    #[test]
    fn observer_may_start_without_p2p_seeds() {
        let _env = env_guard();
        std::env::remove_var("CREG_ALLOW_EMPTY_P2P_SEEDS");
        let cfg = base_config();
        assert!(!cfg.is_validator);
        assert!(
            cfg.validate()
                .iter()
                .all(|error| !error.contains("dialable P2P seed")),
            "observers may start with empty seeds, got {:?}",
            cfg.validate()
        );
    }

    #[test]
    fn production_security_rejects_numeric_and_uppercase_truthy_bypass_spellings() {
        let _env = env_guard();
        std::env::set_var("CREG_DEV_SANDBOX", "1");
        std::env::set_var("CREG_PBFT_ALLOW_SMALL_CLUSTER_QUORUM", "YES");
        std::env::set_var("CREG_SECRETS_BACKEND", "vault");

        let mut prod = base_config();
        prod.is_testnet = false;
        let errors = prod.validate_production_security();

        std::env::remove_var("CREG_DEV_SANDBOX");
        std::env::remove_var("CREG_PBFT_ALLOW_SMALL_CLUSTER_QUORUM");
        std::env::remove_var("CREG_SECRETS_BACKEND");

        assert!(errors.iter().any(|e| e.contains("CREG_DEV_SANDBOX")));
        assert!(errors
            .iter()
            .any(|e| e.contains("CREG_PBFT_ALLOW_SMALL_CLUSTER_QUORUM")));
    }

    #[test]
    fn node_config_debug_redacts_secrets_and_rejects_public_grpc_without_allow() {
        let _env = env_guard();
        let mut cfg = validator_config_with_key();
        cfg.bridge_privkey =
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into());
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("aaaaaaaaaaaaaaaa"));
        assert!(!debug.contains("bbbbbbbbbbbbbbbb"));
        assert!(debug.contains("[REDACTED]"));

        std::env::set_var("CREG_PUBLIC_VALIDATOR", "true");
        cfg.grpc_enabled = true;
        cfg.grpc_listen_addr = "0.0.0.0:50051".into();
        let errors = cfg.validate();
        std::env::remove_var("CREG_PUBLIC_VALIDATOR");
        assert!(
            errors.iter().any(|e| e.contains("CREG_GRPC_LISTEN")),
            "expected public gRPC bind error, got {errors:?}"
        );
    }

    #[tokio::test]
    async fn load_fails_closed_when_vault_backend_has_plaintext_env_override() {
        let _env = super::global_test_env_lock().lock().await;
        let prev_backend = std::env::var("CREG_SECRETS_BACKEND").ok();
        let prev_key = std::env::var("CREG_VALIDATOR_KEY").ok();
        let prev_addr = std::env::var("VAULT_ADDR").ok();
        let prev_tok = std::env::var("VAULT_TOKEN").ok();

        std::env::set_var("CREG_SECRETS_BACKEND", "vault");
        std::env::set_var("VAULT_ADDR", "http://127.0.0.1:18200");
        std::env::set_var("VAULT_TOKEN", "test-token");
        std::env::set_var("CREG_VALIDATOR_KEY", "11".repeat(32));

        let loaded = NodeConfig::load().await;
        let errors = loaded.validate();

        match prev_backend {
            Some(v) => std::env::set_var("CREG_SECRETS_BACKEND", v),
            None => std::env::remove_var("CREG_SECRETS_BACKEND"),
        }
        match prev_key {
            Some(v) => std::env::set_var("CREG_VALIDATOR_KEY", v),
            None => std::env::remove_var("CREG_VALIDATOR_KEY"),
        }
        match prev_addr {
            Some(v) => std::env::set_var("VAULT_ADDR", v),
            None => std::env::remove_var("VAULT_ADDR"),
        }
        match prev_tok {
            Some(v) => std::env::set_var("VAULT_TOKEN", v),
            None => std::env::remove_var("VAULT_TOKEN"),
        }

        assert!(
            errors.iter().any(|e| e.contains("CREG_VALIDATOR_KEY")),
            "expected Vault exclusivity error, got {errors:?}"
        );
    }

    #[test]
    fn a_validator_without_http_sync_peers_is_refused() {
        let _guard = env_guard();
        let mut config = base_config();
        config.is_validator = true;
        config.is_testnet = false;
        config.peers = Vec::new();
        let error = validate_sync_peers_for_validator(&config)
            .expect_err("a validator that cannot backfill must not start")
            .to_string();
        assert!(error.contains("CREG_PEERS"), "got: {error}");
    }

    #[test]
    fn a_validator_with_an_http_sync_peer_is_allowed() {
        let _guard = env_guard();
        let mut config = base_config();
        config.is_validator = true;
        config.is_testnet = false;
        config.peers = vec!["http://10.0.0.2:8080".into()];
        validate_sync_peers_for_validator(&config).expect("one peer is enough to backfill");
    }

    #[test]
    fn an_observer_needs_no_http_sync_peers() {
        let _guard = env_guard();
        let mut config = base_config();
        config.is_validator = false;
        config.is_testnet = false;
        config.peers = Vec::new();
        validate_sync_peers_for_validator(&config).expect("observers are not voting");
    }
}

#[cfg(test)]
mod publisher_allowlist_tests {
    use super::{global_test_env_lock, parse_publisher_allowlist_env};

    fn parse_with(value: Option<&str>) -> (Option<Vec<String>>, Vec<String>) {
        let previous = std::env::var("CREG_PUBLISHER_ALLOWLIST").ok();
        match value {
            Some(v) => std::env::set_var("CREG_PUBLISHER_ALLOWLIST", v),
            None => std::env::remove_var("CREG_PUBLISHER_ALLOWLIST"),
        }
        let parsed = parse_publisher_allowlist_env();
        match previous {
            Some(v) => std::env::set_var("CREG_PUBLISHER_ALLOWLIST", v),
            None => std::env::remove_var("CREG_PUBLISHER_ALLOWLIST"),
        }
        parsed
    }

    #[tokio::test]
    async fn unset_or_blank_disables_the_allowlist() {
        let _guard = global_test_env_lock().lock().await;
        assert_eq!(parse_with(None).0, None);
        assert_eq!(parse_with(Some("   ")).0, None);
    }

    #[tokio::test]
    async fn canonical_keys_are_accepted_and_deduplicated() {
        let _guard = global_test_env_lock().lock().await;
        let first = "a".repeat(64);
        let second = "b".repeat(64);
        let raw = format!("{}, 0x{}, {}", first, second, first);
        let (parsed, errors) = parse_with(Some(&raw));
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(parsed, Some(vec![first, second]));
    }

    #[tokio::test]
    async fn malformed_entries_are_fatal() {
        let _guard = global_test_env_lock().lock().await;

        let short = "a".repeat(63);
        let (parsed, errors) = parse_with(Some(&short));
        assert!(parsed.is_some());
        assert!(
            errors.iter().any(|e| e.contains("64-hex")),
            "short key must be reported: {errors:?}"
        );

        let upper = "A".repeat(64);
        let (_, errors) = parse_with(Some(&upper));
        assert!(
            errors.iter().any(|e| e.contains("64-hex")),
            "upper-case key must be reported: {errors:?}"
        );

        let first = "a".repeat(64);
        let second = "b".repeat(64);
        let with_gap = format!("{},,{}", first, second);
        let (_, errors) = parse_with(Some(&with_gap));
        assert!(
            errors.iter().any(|e| e.contains("empty entry")),
            "gap must be reported: {errors:?}"
        );
    }
}
