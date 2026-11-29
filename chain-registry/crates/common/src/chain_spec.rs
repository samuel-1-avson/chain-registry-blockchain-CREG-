// crates/common/src/chain_spec.rs
// Chain Spec — single source of truth for network identity.
//
// Fetched over HTTPS at boot, Ed25519-signed, JCS-canonicalized.
// See docs/CHAIN_SPEC_DESIGN.md for the full specification.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Schema version. Node refuses unknown versions.
///
/// CR-07 extends the v1 consensus payload with optional, signed policy fields.
/// Keeping the version and signature domain stable lets pre-activation specs
/// retain their existing signatures; activating CR-07 still changes the
/// canonical payload and therefore requires an intentional re-sign.
pub const CURRENT_SPEC_VERSION: i32 = 1;

/// Domain separator for spec signature verification.
pub const SPEC_SIGNATURE_DOMAIN: &str = "creg-chain-spec-v1";

/// Suffix of the detached ADR-017 hybrid spec signature, published next to
/// the Ed25519 `.sig` (`chain-spec.json.sig` → `chain-spec.json.hybrid.sig`).
pub const HYBRID_SPEC_SIGNATURE_SUFFIX: &str = ".hybrid.sig";

/// Where the hybrid signature lives, derived from the Ed25519 signature's
/// location (a URL or a path): a trailing `.sig` becomes `.hybrid.sig`,
/// otherwise `.hybrid.sig` is appended. The spec does not name the hybrid
/// signature or key, so its signed bytes stay unchanged (section 10.10).
pub fn hybrid_spec_signature_location(classical_signature_location: &str) -> String {
    match classical_signature_location.strip_suffix(".sig") {
        Some(stem) => format!("{stem}{HYBRID_SPEC_SIGNATURE_SUFFIX}"),
        None => format!("{classical_signature_location}{HYBRID_SPEC_SIGNATURE_SUFFIX}"),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub struct ChainSpec {
    pub spec_version: i32,
    pub chain_id: String,
    pub network: Network,
    pub phase: Phase,
    pub genesis_time: String, // RFC3339
    pub genesis_hash: String, // 0x-hex(32)
    pub consensus_params: ConsensusParams,
    pub feature_flags: FeatureFlags,
    pub l1: L1Config,
    pub contracts: BTreeMap<String, String>, // name → address
    pub bootnodes: Vec<Bootnode>,
    pub validator_set: ValidatorSetSpec,
    pub services: Services,
    #[serde(default, skip_serializing_if = "Support::is_empty")]
    pub support: Support,
    pub signing: Signing,
    /// ADR-017 decision 6: consensus upgrades scheduled on a running chain.
    /// The spec signature covers them (it signs the whole spec), but the
    /// genesis hash does not, so scheduling one keeps the chain's identity and
    /// history. A binary that predates this field drops it when parsing, so
    /// the signature no longer verifies and that binary refuses the spec
    /// rather than silently ignoring the upgrade. Read the rules in force
    /// through [`ChainSpec::effective_consensus_params`].
    #[serde(default, skip_serializing_if = "ConsensusUpgrades::is_empty")]
    pub consensus_upgrades: ConsensusUpgrades,
}

/// Signed consensus upgrades outside the genesis hash (ADR-017 decision 6).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConsensusUpgrades {
    /// First height whose consensus signatures are hybrid Ed25519 +
    /// ML-DSA-44, for a chain whose genesis `consensus_params` did not
    /// schedule it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hybrid_signature_activation_height: Option<u64>,
    /// ADR-017 decision 3 (section 10.11): first height at which publisher,
    /// namespace-controller and revocation signatures must be hybrid. From
    /// the hybrid activation height until this one, both Ed25519-only and
    /// hybrid signatures are accepted. Unset by default; it must be above the
    /// hybrid activation height. Historical verification keeps Ed25519.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_ed25519_sunset_height: Option<u64>,
}

impl ConsensusUpgrades {
    pub fn is_empty(&self) -> bool {
        self.hybrid_signature_activation_height.is_none()
            && self.publisher_ed25519_sunset_height.is_none()
    }
}

/// Where a scheduled hybrid activation height comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivationSource {
    /// The genesis `consensus_params`, part of the chain's identity.
    Genesis,
    /// A signed `consensus_upgrades` entry added to a running chain.
    Upgrade,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    Testnet,
    Staging,
    Mainnet,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Alpha,
    Beta,
    #[serde(rename = "gA")]
    GA,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConsensusParams {
    /// Signed consensus payload encoding. Omitted only for historical chains.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consensus_encoding: Option<String>,
    pub block_time_seconds: u64,
    pub vote_timeout_ms: u64,
    pub quorum_percentage: u8,
    pub min_validator_stake_wei: String,
    pub min_publisher_stake_wei: String,
    pub unbonding_period_seconds: u64,
    pub slash_penalty_low_bp: u16,
    pub slash_penalty_medium_bp: u16,
    pub slash_penalty_critical_bp: u16,
    pub max_validators: u32,
    /// First block that requires proof-retaining authoritative namespace
    /// transactions. Because consensus parameters are part of the signed
    /// genesis payload, operators cannot activate this independently and
    /// accidentally split the network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace_authority_activation_height: Option<u64>,
    /// Exact adapter/policy/trust-root combinations validators may certify.
    /// These pins are consensus data and therefore part of the genesis hash.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub namespace_authority_policies: Vec<NamespaceAuthorityPolicySpec>,
    /// First canonical block height where `creg-vote-v4`, `TriggerWitnessV1`,
    /// and ADR-017 `HybridEd25519MlDsa44V1` signatures become mandatory.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "vote_v4_activation_height"
    )]
    pub hybrid_signature_activation_height: Option<u64>,
    /// ADR-019: `creg-vote-v4` committee quorum rules. Omitted (the default)
    /// means no model-family requirement, which behaves like the v3 evidence
    /// quorum; raise it once two or more LLM model families run across the
    /// fleet. Omitted when unset, so existing specs and genesis hashes keep
    /// their bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vote_v4_quorum: Option<VoteV4QuorumSpec>,
}

impl ConsensusParams {
    pub fn vote_v4_active_at(&self, height: u64) -> bool {
        self.hybrid_signature_activation_height
            .is_some_and(|activation| height >= activation)
    }

    /// Effective v4 quorum rules (defaults when the spec omits them).
    pub fn vote_v4_quorum(&self) -> VoteV4QuorumSpec {
        self.vote_v4_quorum.unwrap_or_default()
    }
}

/// Upper bound on `VoteV4QuorumSpec::min_model_families`.
pub const MAX_VOTE_V4_MODEL_FAMILIES: u8 = 8;

/// Class C committee rules for `creg-vote-v4` aggregation (ADR-018/ADR-019).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VoteV4QuorumSpec {
    /// Distinct LLM model families required among approving votes before an
    /// approval is accepted; below it the outcome is a Class C hold. 0
    /// disables the requirement.
    #[serde(default)]
    pub min_model_families: u8,
    /// Count an approval only when it carries a semantic vote.
    #[serde(default)]
    pub require_semantic_vote_for_approval: bool,
}

impl VoteV4QuorumSpec {
    pub fn validate(&self) -> Result<(), String> {
        if self.min_model_families > MAX_VOTE_V4_MODEL_FAMILIES {
            return Err(format!(
                "vote_v4_quorum.min_model_families must be at most {MAX_VOTE_V4_MODEL_FAMILIES}"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NamespaceAuthorityPolicySpec {
    /// Upstream ecosystem whose registry statements this policy verifies.
    pub authority: crate::OwnershipAuthority,
    pub adapter_id: String,
    pub adapter_version: String,
    /// SHA-256 of the exact verifier executable validators must invoke.
    pub verifier_sha256: String,
    pub policy_sha256: String,
    pub trust_root_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FeatureFlags {
    pub zk_validation: bool,
    pub ml_validation: bool,
    pub wasm_sandbox: bool,
    pub private_registries: bool,
    pub cross_chain: bool,
    pub insurance: bool,
    pub threshold_encryption: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct L1Config {
    pub name: String,
    pub chain_id: u64,
    pub block_explorer: String,
    pub min_finality_blocks: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Bootnode {
    pub id: String,
    pub operator: String,
    pub region: String,
    pub multiaddr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ValidatorSetSpec {
    pub version: u64,
    pub last_updated: String,
    pub epoch_block_height: u64,
    pub validators: Vec<ValidatorSpecEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ValidatorSpecEntry {
    pub id: String,
    pub alias: String,
    pub pubkey: String,      // Ed25519 pubkey hex
    pub eth_address: String, // secp256k1 address
    pub stake: u64,
    pub reputation: u32,
    pub status: String, // active | pending | jailed
    /// ADR-017 ML-DSA-44 public key (2,624 lowercase hex chars). When set,
    /// `pq_binding_signature` must prove possession of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_pubkey: Option<String>,
    /// Compact `creg-pq-binding-v1` hybrid signature (4,968 lowercase hex
    /// chars) by both of this validator's keys over its `id`, `pubkey`,
    /// `pq_pubkey` and the spec's `chain_id`. Signed spec data, but not part
    /// of the genesis or validator-set hash: those commit to `pq_pubkey`, and
    /// hedged ML-DSA signatures differ on every signing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_binding_signature: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Services {
    pub ipfs_gateway: String,
    pub ipfs_api: String,
    pub faucet: String,
    pub explorer: String,
    pub metrics: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Support {
    pub matrix: Option<String>,
    pub discord: Option<String>,
    pub issues: Option<String>,
    pub security: Option<String>,
}

impl Support {
    pub fn is_empty(&self) -> bool {
        self.matrix.is_none()
            && self.discord.is_none()
            && self.issues.is_none()
            && self.security.is_none()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Signing {
    pub signature_algorithm: String,
    pub signing_key_pubkey_hex: String,
    pub detached_signature_url: String,
}

// ── Genesis hash computation ─────────────────────────────────────────────────

impl ChainSpec {
    /// Reject a signed spec that this build cannot safely interpret. Genesis
    /// must match the embedded declaration even when no environment pin exists.
    pub fn validate_consensus_identity(&self) -> anyhow::Result<()> {
        self.validate_consensus_identity_inner(true)
    }

    /// Reject a signed spec that a client cannot safely interpret, without
    /// requiring the binary's compile-time `phase-c-canonical-transactions`
    /// feature to match the spec (`ECA-08`).
    pub fn validate_consensus_identity_for_client(&self) -> anyhow::Result<()> {
        self.validate_consensus_identity_inner(false)
    }

    fn validate_consensus_identity_inner(
        &self,
        require_compiled_match: bool,
    ) -> anyhow::Result<()> {
        if self.spec_version != CURRENT_SPEC_VERSION {
            anyhow::bail!(
                "unsupported chain-spec schema version {}",
                self.spec_version
            );
        }
        let phase_c = if require_compiled_match {
            if self.consensus_params.consensus_encoding.as_deref()
                != crate::compiled_consensus_encoding()
            {
                anyhow::bail!(
                    "signed consensus encoding {:?} does not match this build {:?}",
                    self.consensus_params.consensus_encoding,
                    crate::compiled_consensus_encoding()
                );
            }
            crate::compiled_consensus_encoding().is_some()
        } else {
            match self.consensus_params.consensus_encoding.as_deref() {
                None => false,
                Some(crate::PHASE_C_CONSENSUS_ENCODING) => true,
                Some(other) => anyhow::bail!("unsupported signed consensus encoding {other:?}"),
            }
        };
        if !crate::is_canonical_single_line(&self.chain_id) || self.chain_id.is_empty() {
            anyhow::bail!("signed chain ID is not canonical");
        }
        if self.genesis_hash != self.compute_genesis_hash()? {
            anyhow::bail!("signed spec's declared genesis does not match its consensus payload");
        }
        self.validate_consensus_upgrades()?;
        let bootstrap = self.to_runtime_validator_set();
        crate::validate_validator_identities(&bootstrap).map_err(anyhow::Error::msg)?;
        self.validate_pq_key_bindings()?;
        if phase_c
            && bootstrap
                .validators
                .iter()
                .filter(|v| crate::validator_status_is_active(&v.status))
                .count()
                < 4
        {
            anyhow::bail!("Phase C requires at least four distinct active validator identities");
        }
        if phase_c {
            let mut addresses = std::collections::HashSet::new();
            for validator in &bootstrap.validators {
                let address = validator.eth_address.to_ascii_lowercase();
                if address.len() != 42
                    || !address.starts_with("0x")
                    || !address[2..].bytes().all(|byte| byte.is_ascii_hexdigit())
                    || address[2..].bytes().all(|byte| byte == b'0')
                    || !addresses.insert(address)
                {
                    anyhow::bail!("Phase C bootstrap requires distinct, nonzero EVM identities");
                }
                if crate::validator_status_is_active(&validator.status) && validator.stake == 0 {
                    anyhow::bail!("active Phase C validator has no stake");
                }
            }
        }
        Ok(())
    }

    /// A hybrid activation height comes from exactly one place, and an
    /// upgrade cannot activate at genesis.
    fn validate_consensus_upgrades(&self) -> anyhow::Result<()> {
        match (
            self.consensus_params.hybrid_signature_activation_height,
            self.consensus_upgrades.hybrid_signature_activation_height,
        ) {
            (Some(_), Some(_)) => anyhow::bail!(
                "hybrid_signature_activation_height is set both in consensus_params and in consensus_upgrades"
            ),
            (_, Some(0)) => anyhow::bail!(
                "consensus_upgrades.hybrid_signature_activation_height must be above genesis"
            ),
            _ => {}
        }
        if let Some(sunset) = self.consensus_upgrades.publisher_ed25519_sunset_height {
            match self.hybrid_signature_activation_height() {
                None => anyhow::bail!(
                    "consensus_upgrades.publisher_ed25519_sunset_height needs a hybrid activation height"
                ),
                Some(activation) if sunset <= activation => anyhow::bail!(
                    "consensus_upgrades.publisher_ed25519_sunset_height must be above the hybrid activation height"
                ),
                Some(_) => {}
            }
            // From the sunset the legacy Ed25519-only transaction kinds are
            // refused; only CR-07 transactions carry hybrid signatures.
            if self
                .consensus_params
                .namespace_authority_activation_height
                .is_none_or(|cr07| cr07 > sunset)
            {
                anyhow::bail!(
                    "consensus_upgrades.publisher_ed25519_sunset_height needs namespace authority (CR-07) activation at or below it"
                );
            }
        }
        Ok(())
    }

    /// ADR-017 section 10.11: the height from which publisher-side
    /// signatures must be hybrid, if scheduled.
    pub fn publisher_ed25519_sunset_height(&self) -> Option<u64> {
        self.consensus_upgrades.publisher_ed25519_sunset_height
    }

    /// The scheduled hybrid signature activation height and where it comes
    /// from (ADR-017).
    pub fn hybrid_activation(&self) -> Option<(u64, ActivationSource)> {
        match (
            self.consensus_params.hybrid_signature_activation_height,
            self.consensus_upgrades.hybrid_signature_activation_height,
        ) {
            (Some(height), _) => Some((height, ActivationSource::Genesis)),
            (None, Some(height)) => Some((height, ActivationSource::Upgrade)),
            (None, None) => None,
        }
    }

    /// The scheduled hybrid signature activation height, from genesis or a
    /// signed upgrade.
    pub fn hybrid_signature_activation_height(&self) -> Option<u64> {
        self.hybrid_activation().map(|(height, _)| height)
    }

    /// The consensus parameters in force: the genesis parameters with the
    /// signed upgrades applied. Every rule decision uses these;
    /// `consensus_params` stays the record that the genesis hash commits to.
    pub fn effective_consensus_params(&self) -> ConsensusParams {
        let mut params = self.consensus_params.clone();
        params.hybrid_signature_activation_height = self.hybrid_signature_activation_height();
        params
    }

    /// Every bootstrap `pq_pubkey` must carry a `creg-pq-binding-v1` proof
    /// signed by both of that validator's keys for this chain (ADR-017 §4),
    /// and a binding signature without a key is rejected as unsigned data.
    fn validate_pq_key_bindings(&self) -> anyhow::Result<()> {
        for entry in &self.validator_set.validators {
            match (&entry.pq_pubkey, &entry.pq_binding_signature) {
                (None, None) => {}
                (Some(pq_pubkey), Some(signature)) => crate::verify_pq_key_binding(
                    &entry.id,
                    &entry.pubkey,
                    pq_pubkey,
                    &self.chain_id,
                    signature,
                )
                .map_err(|error| {
                    anyhow::anyhow!(
                        "validator {} has an invalid ML-DSA-44 key binding: {error:#}",
                        entry.id
                    )
                })?,
                (Some(_), None) => anyhow::bail!(
                    "validator {} has a pq_pubkey without a pq_binding_signature",
                    entry.id
                ),
                (None, Some(_)) => anyhow::bail!(
                    "validator {} has a pq_binding_signature without a pq_pubkey",
                    entry.id
                ),
            }
        }
        Ok(())
    }

    /// Derive the real block-zero value after the caller authenticates this spec.
    pub fn canonical_genesis_block(&self) -> anyhow::Result<crate::Block> {
        self.validate_consensus_identity()?;
        if self.consensus_params.consensus_encoding.is_some() {
            crate::Block::genesis_for_phase_c(&self.genesis_hash)
        } else {
            Ok(crate::Block::genesis())
        }
    }

    /// Derive the real block-zero value for a standalone client without gating on
    /// `phase-c-canonical-transactions`.
    pub fn canonical_genesis_block_for_client(&self) -> anyhow::Result<crate::Block> {
        self.validate_consensus_identity_for_client()?;
        if self.consensus_params.consensus_encoding.is_some() {
            crate::Block::genesis_for_phase_c(&self.genesis_hash)
        } else {
            Ok(crate::Block::genesis())
        }
    }
    /// Compute the genesis hash per the design doc:
    /// sha256( canonical_json( { chain_id, genesis_time, consensus_params,
    ///                            feature_flags, l1.chain_id, contracts,
    ///                            validator_set } ) )
    ///
    /// canonical_json = JCS (RFC 8785): keys sorted, no whitespace, UTF-8 NFC.
    pub fn compute_genesis_hash(&self) -> anyhow::Result<String> {
        let canonical = GenesisHashPayload {
            chain_id: &self.chain_id,
            genesis_time: &self.genesis_time,
            consensus_params: &self.consensus_params,
            feature_flags: &self.feature_flags,
            l1: L1HashPayload {
                chain_id: self.l1.chain_id,
            },
            contracts: &self.contracts,
            validator_set: ValidatorSetHashPayload {
                version: self.validator_set.version,
                validators: self
                    .validator_set
                    .validators
                    .iter()
                    .map(|v| {
                        (
                            v.id.clone(),
                            v.pubkey.clone(),
                            v.eth_address.clone(),
                            v.stake,
                        )
                    })
                    .collect(),
            },
            // Legacy genesis bytes remain unchanged. The new scheme also
            // commits to status/reputation and all other authority fields.
            authority_hash: self
                .consensus_params
                .consensus_encoding
                .as_ref()
                .map(|_| crate::canonical_validator_set_hash(&self.to_runtime_validator_set())),
        };

        let jcs = to_jcs_canonical_json(&canonical)?;
        let hash = Sha256::digest(&jcs);
        Ok(format!("0x{}", hex::encode(hash)))
    }

    /// Verify the spec's Ed25519 signature.
    pub fn verify_signature(&self, signature_hex: &str, pubkey_hex: &str) -> anyhow::Result<()> {
        use crate::crypto::{PublicKey, Signature, SignatureScheme, VerifyMode};

        let scheme = match SignatureScheme::from_id(&self.signing.signature_algorithm) {
            Some(SignatureScheme::Ed25519) => SignatureScheme::Ed25519,
            Some(SignatureScheme::HybridEd25519MlDsa44V1) | None => {
                anyhow::bail!("unsupported spec signature algorithm");
            }
        };

        let pubkey_bytes = hex::decode(pubkey_hex.trim_start_matches("0x"))
            .map_err(|_| anyhow::anyhow!("invalid pubkey hex"))?;
        if pubkey_bytes.len() != scheme.public_key_len() {
            anyhow::bail!("pubkey must be {} bytes", scheme.public_key_len());
        }
        let pubkey = PublicKey::from_bytes(scheme, &pubkey_bytes)
            .map_err(|e| anyhow::anyhow!("invalid verifying key: {}", e))?;

        let sig_bytes = hex::decode(signature_hex.trim_start_matches("0x"))
            .map_err(|_| anyhow::anyhow!("invalid signature hex"))?;
        let signature = Signature::from_bytes(scheme, &sig_bytes)
            .map_err(|_| anyhow::anyhow!("signature must be {} bytes", scheme.signature_len()))?;

        pubkey
            .verify(
                self.signing_message()?.as_bytes(),
                &signature,
                VerifyMode::Strict,
            )
            .map_err(|_| anyhow::anyhow!("spec signature verification failed"))
    }

    /// The message both spec signatures cover:
    /// `creg-chain-spec-v1|<JCS of the whole spec>`.
    pub fn signing_message(&self) -> anyhow::Result<String> {
        Ok(format!(
            "{}|{}",
            SPEC_SIGNATURE_DOMAIN,
            self.canonical_json_for_signing()?
        ))
    }

    /// Verify the ADR-017 hybrid spec signature (`.hybrid.sig`) under a
    /// binary-pinned hybrid key (1,344 bytes, hex).
    ///
    /// It covers the same message as the Ed25519 `.sig`, which stays
    /// required. The spec names neither this key nor this signature, so a
    /// binary built before the hybrid key existed keeps verifying `.sig`
    /// alone. The hybrid key must be generated independently of the spec's
    /// Ed25519 key: a hybrid key whose Ed25519 half is that key is refused.
    pub fn verify_hybrid_signature(
        &self,
        signature_hex: &str,
        hybrid_pubkey_hex: &str,
    ) -> anyhow::Result<()> {
        use crate::crypto::{PublicKey, Signature, SignatureScheme, VerifyMode};

        let scheme = SignatureScheme::HybridEd25519MlDsa44V1;
        let pubkey_bytes = hex::decode(hybrid_pubkey_hex.trim())
            .map_err(|_| anyhow::anyhow!("invalid hybrid spec key hex"))?;
        if pubkey_bytes.len() != scheme.public_key_len() {
            anyhow::bail!(
                "the hybrid spec key must be {} bytes",
                scheme.public_key_len()
            );
        }
        let pubkey = PublicKey::from_bytes(scheme, &pubkey_bytes)
            .map_err(|error| anyhow::anyhow!("invalid hybrid spec key: {error}"))?;
        let classical = hex::decode(
            self.signing
                .signing_key_pubkey_hex
                .trim()
                .trim_start_matches("0x"),
        )
        .unwrap_or_default();
        if pubkey_bytes[..crate::crypto::ED25519_PUBLIC_KEY_LEN] == classical[..] {
            anyhow::bail!(
                "the hybrid spec key reuses the spec's Ed25519 key; it must be generated independently"
            );
        }

        let signature_bytes = hex::decode(signature_hex.trim())
            .map_err(|_| anyhow::anyhow!("invalid hybrid spec signature hex"))?;
        let signature = Signature::from_bytes(scheme, &signature_bytes).map_err(|_| {
            anyhow::anyhow!(
                "the hybrid spec signature must be {} bytes",
                scheme.signature_len()
            )
        })?;
        pubkey
            .verify(
                self.signing_message()?.as_bytes(),
                &signature,
                VerifyMode::Strict,
            )
            .map_err(|_| anyhow::anyhow!("hybrid spec signature verification failed"))
    }

    /// Sign the spec with a hybrid key, producing the `.hybrid.sig` hex.
    /// The result is verified before it is returned.
    pub fn sign_hybrid(&self, key: &crate::crypto::SigningKey) -> anyhow::Result<String> {
        if key.scheme() != crate::crypto::SignatureScheme::HybridEd25519MlDsa44V1 {
            anyhow::bail!("the hybrid spec signature needs a hybrid-ed25519-mldsa44-v1 key");
        }
        let signature = key.sign(self.signing_message()?.as_bytes()).to_hex();
        self.verify_hybrid_signature(&signature, &key.public_key().to_hex())?;
        Ok(signature)
    }

    /// Return a JCS-canonicalized JSON string of the full spec (for signing).
    fn canonical_json_for_signing(&self) -> anyhow::Result<String> {
        let bytes = to_jcs_canonical_json(self)?;
        String::from_utf8(bytes)
            .map_err(|e| anyhow::anyhow!("JCS output is not valid UTF-8: {}", e))
    }

    /// Convert the spec's validator set to the runtime `common::ValidatorSet`.
    pub fn to_runtime_validator_set(&self) -> crate::ValidatorSet {
        let validators = self
            .validator_set
            .validators
            .iter()
            .map(|v| crate::Validator {
                id: v.id.clone(),
                alias: v.alias.clone(),
                pubkey: v.pubkey.clone(),
                eth_address: v.eth_address.clone(),
                stake: v.stake,
                reputation: v.reputation,
                status: v.status.clone(),
                // Performance/resource proxy fields (default for spec-loaded sets)
                performance_score: 500,
                contribution_count: 0,
                pq_pubkey: v.pq_pubkey.clone(),
            })
            .collect();
        crate::ValidatorSet::new(validators)
    }

    /// Extract p2p seed multiaddrs from bootnodes.
    pub fn p2p_seeds(&self) -> Vec<String> {
        self.bootnodes.iter().map(|b| b.multiaddr.clone()).collect()
    }

    /// Get a contract address by name, or default if missing.
    pub fn contract(&self, name: &str) -> Option<&String> {
        self.contracts.get(name)
    }
}

// ── Internal helper structs for hash computation ─────────────────────────────

#[derive(Serialize)]
struct GenesisHashPayload<'a> {
    chain_id: &'a str,
    genesis_time: &'a str,
    consensus_params: &'a ConsensusParams,
    feature_flags: &'a FeatureFlags,
    l1: L1HashPayload,
    contracts: &'a BTreeMap<String, String>,
    validator_set: ValidatorSetHashPayload,
    #[serde(skip_serializing_if = "Option::is_none")]
    authority_hash: Option<String>,
}

#[derive(Serialize)]
struct L1HashPayload {
    chain_id: u64,
}

#[derive(Serialize)]
struct ValidatorSetHashPayload {
    version: u64,
    validators: Vec<(String, String, String, u64)>, // (id, pubkey, eth_address, stake)
}

// ── Manual JCS canonicalization ──────────────────────────────────────────────
//
// JCS (RFC 8785) requires: keys sorted lexicographically, no whitespace,
// compact JSON encoding. We implement this manually via serde_json::Value
// to avoid depending on the unmaintained serde_jcs crate.

pub fn to_jcs_canonical_json<T: Serialize>(value: &T) -> anyhow::Result<Vec<u8>> {
    let value = serde_json::to_value(value)
        .map_err(|e| anyhow::anyhow!("serialization to Value failed: {}", e))?;
    let mut output = Vec::new();
    write_jcs_value(&mut output, &value)?;
    Ok(output)
}

fn write_jcs_value(w: &mut Vec<u8>, value: &serde_json::Value) -> anyhow::Result<()> {
    use serde_json::Value;
    match value {
        Value::Null => w.extend_from_slice(b"null"),
        Value::Bool(b) => w.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Number(n) => {
            let s = n.to_string();
            w.extend_from_slice(s.as_bytes());
        }
        Value::String(s) => write_jcs_string(w, s),
        Value::Array(arr) => {
            w.push(b'[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    w.push(b',');
                }
                write_jcs_value(w, item)?;
            }
            w.push(b']');
        }
        Value::Object(map) => {
            w.push(b'{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    w.push(b',');
                }
                write_jcs_string(w, key);
                w.push(b':');
                write_jcs_value(w, &map[*key])?;
            }
            w.push(b'}');
        }
    }
    Ok(())
}

fn write_jcs_string(w: &mut Vec<u8>, s: &str) {
    w.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => w.extend_from_slice(b"\\\""),
            '\\' => w.extend_from_slice(b"\\\\"),
            '\u{0008}' => w.extend_from_slice(b"\\b"),
            '\u{000C}' => w.extend_from_slice(b"\\f"),
            '\n' => w.extend_from_slice(b"\\n"),
            '\r' => w.extend_from_slice(b"\\r"),
            '\t' => w.extend_from_slice(b"\\t"),
            c if c < '\u{0010}' => {
                w.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                w.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    w.push(b'"');
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn test_spec() -> ChainSpec {
        ChainSpec {
            spec_version: CURRENT_SPEC_VERSION,
            chain_id: "creg-testnet-1".into(),
            network: Network::Testnet,
            phase: Phase::Alpha,
            genesis_time: "2026-05-01T00:00:00Z".into(),
            genesis_hash: "0x0000000000000000000000000000000000000000000000000000000000000000"
                .into(),
            consensus_params: ConsensusParams {
                consensus_encoding: None,
                block_time_seconds: 5,
                // 120s (was 10s). At 10k+ validators the old value causes mass timeouts.
                vote_timeout_ms: 120_000,
                quorum_percentage: 67,
                min_validator_stake_wei: "100000000000000000000".into(),
                min_publisher_stake_wei: "1000000000000000000".into(),
                unbonding_period_seconds: 86400,
                slash_penalty_low_bp: 200,
                slash_penalty_medium_bp: 1000,
                slash_penalty_critical_bp: 3000,
                max_validators: 50,
                namespace_authority_activation_height: None,
                namespace_authority_policies: vec![],
                hybrid_signature_activation_height: None,
                vote_v4_quorum: None,
            },
            feature_flags: FeatureFlags {
                zk_validation: false,
                ml_validation: true,
                wasm_sandbox: true,
                private_registries: true,
                cross_chain: false,
                insurance: false,
                threshold_encryption: false,
            },
            l1: L1Config {
                name: "sepolia".into(),
                chain_id: 11155111,
                block_explorer: "https://sepolia.etherscan.io".into(),
                min_finality_blocks: 6,
            },
            contracts: {
                let mut m = BTreeMap::new();
                m.insert(
                    "registry".into(),
                    "0xD8a5a9b31c3C0232E196d518E89Fd8bF83AcAd43".into(),
                );
                m.insert(
                    "staking".into(),
                    "0x5FC8d32690cc91D4c39d9d3abcBD16989F875707".into(),
                );
                m
            },
            bootnodes: vec![Bootnode {
                id: "bootnode-1".into(),
                operator: "core-team".into(),
                region: "eu-central".into(),
                multiaddr: "/dns4/bootnode-1.creg-testnet.example/tcp/9000/p2p/12D3KooWREPLACEME"
                    .into(),
            }],
            validator_set: ValidatorSetSpec {
                version: 1,
                last_updated: "2026-05-01T00:00:00Z".into(),
                epoch_block_height: 0,
                validators: vec![ValidatorSpecEntry {
                    id: "core-1".into(),
                    alias: "Core Validator 1".into(),
                    pubkey: "0000000000000000000000000000000000000000000000000000000000000001"
                        .into(),
                    eth_address: "0x0000000000000000000000000000000000000001".into(),
                    stake: 100,
                    reputation: 100,
                    status: "active".into(),
                    pq_pubkey: None,
                    pq_binding_signature: None,
                }],
            },
            services: Services {
                ipfs_gateway: "https://ipfs.creg-testnet.example".into(),
                ipfs_api: "https://ipfs-api.creg-testnet.example".into(),
                faucet: "https://faucet.creg-testnet.example".into(),
                explorer: "https://explorer.creg-testnet.example".into(),
                metrics: "https://metrics.creg-testnet.example".into(),
            },
            support: Support::default(),
            signing: Signing {
                signature_algorithm: "ed25519".into(),
                signing_key_pubkey_hex:
                    "0000000000000000000000000000000000000000000000000000000000000000".into(),
                detached_signature_url: "https://testnet.creg-testnet.example/chain-spec.json.sig"
                    .into(),
            },
            consensus_upgrades: ConsensusUpgrades::default(),
        }
    }

    /// A spec with four real Ed25519 validators, so identity validation
    /// passes in every build.
    fn four_validator_spec() -> ChainSpec {
        let mut spec = test_spec();
        spec.consensus_params.consensus_encoding =
            Some(crate::PHASE_C_CONSENSUS_ENCODING.to_string());
        spec.validator_set.validators = (0..4)
            .map(|i| {
                let sk = crate::crypto::SigningKey::from_ed25519_seed(&[i as u8 + 10; 32]);
                ValidatorSpecEntry {
                    id: format!("val-{i}"),
                    alias: format!("val-{i}"),
                    pubkey: sk.public_key().to_hex(),
                    eth_address: format!("0x{:040x}", i + 1),
                    stake: 100,
                    reputation: 100,
                    status: "active".into(),
                    pq_pubkey: None,
                    pq_binding_signature: None,
                }
            })
            .collect();
        rehash(spec)
    }

    #[test]
    fn a_signed_upgrade_schedules_hybrid_activation_without_changing_chain_identity() {
        let spec = four_validator_spec();
        spec.validate_consensus_identity_for_client().unwrap();
        let genesis = spec.compute_genesis_hash().unwrap();
        let signing_key = crate::crypto::SigningKey::from_ed25519_seed(&[21u8; 32]);
        let sign = |spec: &ChainSpec| {
            let message = format!(
                "{}|{}",
                SPEC_SIGNATURE_DOMAIN,
                spec.canonical_json_for_signing().unwrap()
            );
            signing_key.sign(message.as_bytes()).to_hex()
        };
        let pubkey = signing_key.public_key().to_hex();

        // Unset: omitted, so existing specs keep their bytes and signatures.
        let value = serde_json::to_value(&spec).unwrap();
        assert!(value.get("consensus_upgrades").is_none());
        assert_eq!(spec.hybrid_activation(), None);
        let classical_signature = sign(&spec);

        let mut upgraded = spec.clone();
        upgraded
            .consensus_upgrades
            .hybrid_signature_activation_height = Some(500);
        // Same chain identity; the activation is in force.
        assert_eq!(upgraded.compute_genesis_hash().unwrap(), genesis);
        upgraded.validate_consensus_identity_for_client().unwrap();
        assert_eq!(
            upgraded.hybrid_activation(),
            Some((500, ActivationSource::Upgrade))
        );
        assert!(upgraded.effective_consensus_params().vote_v4_active_at(500));
        assert!(!upgraded.effective_consensus_params().vote_v4_active_at(499));
        assert_eq!(
            upgraded.consensus_params.hybrid_signature_activation_height, None,
            "the genesis-hashed parameters are never rewritten"
        );
        // The spec signature covers the upgrade: the old signature no longer
        // verifies, and a signature over the upgraded spec does.
        assert!(upgraded
            .verify_signature(&classical_signature, &pubkey)
            .is_err());
        upgraded
            .verify_signature(&sign(&upgraded), &pubkey)
            .unwrap();
        // A parser that does not know the field (an older binary) loses it,
        // so that binary cannot verify the new signature.
        let mut forgotten = upgraded.clone();
        forgotten.consensus_upgrades = ConsensusUpgrades::default();
        assert!(forgotten
            .verify_signature(&sign(&upgraded), &pubkey)
            .is_err());

        // Round trip, unknown fields refused.
        let json = serde_json::to_value(&upgraded).unwrap();
        assert_eq!(
            json["consensus_upgrades"]["hybrid_signature_activation_height"],
            500
        );
        let decoded: ChainSpec = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(decoded, upgraded);
        let mut unknown = json;
        unknown["consensus_upgrades"]["namespace_authority_activation_height"] =
            serde_json::json!(9);
        assert!(serde_json::from_value::<ChainSpec>(unknown).is_err());
    }

    /// ADR-017 section 10.11: the publisher sunset is a signed upgrade field,
    /// unset by default, and only valid above the hybrid activation height.
    #[test]
    fn the_publisher_sunset_needs_a_hybrid_activation_below_it() {
        let spec = four_validator_spec();
        assert_eq!(spec.publisher_ed25519_sunset_height(), None);
        assert!(serde_json::to_value(&spec)
            .unwrap()
            .get("consensus_upgrades")
            .is_none());

        let mut without_activation = spec.clone();
        without_activation
            .consensus_upgrades
            .publisher_ed25519_sunset_height = Some(900);
        assert!(without_activation
            .validate_consensus_identity_for_client()
            .unwrap_err()
            .to_string()
            .contains("needs a hybrid activation height"));

        let mut scheduled = spec.clone();
        scheduled
            .consensus_upgrades
            .hybrid_signature_activation_height = Some(500);
        for sunset in [400, 500] {
            let mut early = scheduled.clone();
            early.consensus_upgrades.publisher_ed25519_sunset_height = Some(sunset);
            assert!(early.validate_consensus_identity_for_client().is_err());
        }
        scheduled.consensus_upgrades.publisher_ed25519_sunset_height = Some(900);
        // CR-07 must be active by the sunset: legacy kinds are Ed25519-only.
        assert!(scheduled
            .validate_consensus_identity_for_client()
            .unwrap_err()
            .to_string()
            .contains("CR-07"));
        let with_cr07 = |mut spec: ChainSpec, height: u64| {
            spec.consensus_params.namespace_authority_activation_height = Some(height);
            spec.genesis_hash = spec.compute_genesis_hash().unwrap();
            spec
        };
        assert!(with_cr07(scheduled.clone(), 901)
            .validate_consensus_identity_for_client()
            .unwrap_err()
            .to_string()
            .contains("CR-07"));
        // The genesis-hash comparison below needs the same consensus params.
        let spec = with_cr07(spec, 100);
        let scheduled = with_cr07(scheduled, 100);
        scheduled.validate_consensus_identity_for_client().unwrap();
        assert_eq!(scheduled.publisher_ed25519_sunset_height(), Some(900));
        // Outside the genesis hash, and covered by the spec signature.
        assert_eq!(
            scheduled.compute_genesis_hash().unwrap(),
            spec.compute_genesis_hash().unwrap()
        );
        assert_ne!(
            scheduled.signing_message().unwrap(),
            spec.signing_message().unwrap()
        );
    }

    #[test]
    fn hybrid_activation_comes_from_exactly_one_place() {
        let mut genesis_scheduled = four_validator_spec();
        genesis_scheduled
            .consensus_params
            .hybrid_signature_activation_height = Some(40);
        let genesis_scheduled = rehash(genesis_scheduled);
        genesis_scheduled
            .validate_consensus_identity_for_client()
            .unwrap();
        assert_eq!(
            genesis_scheduled.hybrid_activation(),
            Some((40, ActivationSource::Genesis))
        );

        let mut both = genesis_scheduled.clone();
        both.consensus_upgrades.hybrid_signature_activation_height = Some(40);
        assert!(both
            .validate_consensus_identity_for_client()
            .unwrap_err()
            .to_string()
            .contains("both"));

        let mut at_genesis = four_validator_spec();
        at_genesis
            .consensus_upgrades
            .hybrid_signature_activation_height = Some(0);
        assert!(at_genesis
            .validate_consensus_identity_for_client()
            .unwrap_err()
            .to_string()
            .contains("above genesis"));
    }

    #[test]
    fn test_genesis_hash_is_deterministic() {
        let spec = test_spec();
        let h1 = spec.compute_genesis_hash().unwrap();
        let h2 = spec.compute_genesis_hash().unwrap();
        assert_eq!(h1, h2);
        assert!(h1.starts_with("0x"));
        assert_eq!(h1.len(), 66); // 0x + 64 hex chars
    }

    #[test]
    fn vote_v4_quorum_is_omitted_until_set_and_bounded() {
        let mut spec = test_spec();
        let before = spec.compute_genesis_hash().unwrap();
        let value = serde_json::to_value(&spec).unwrap();
        assert!(value["consensus_params"].get("vote_v4_quorum").is_none());
        // Unset means the v3-equivalent defaults.
        assert_eq!(
            spec.consensus_params.vote_v4_quorum(),
            VoteV4QuorumSpec::default()
        );

        spec.consensus_params.vote_v4_quorum = Some(VoteV4QuorumSpec {
            min_model_families: 2,
            require_semantic_vote_for_approval: true,
        });
        assert_ne!(spec.compute_genesis_hash().unwrap(), before);
        let decoded: ChainSpec =
            serde_json::from_value(serde_json::to_value(&spec).unwrap()).unwrap();
        assert_eq!(
            decoded.consensus_params.vote_v4_quorum().min_model_families,
            2
        );
        assert!(decoded.consensus_params.vote_v4_quorum().validate().is_ok());

        let too_many = VoteV4QuorumSpec {
            min_model_families: MAX_VOTE_V4_MODEL_FAMILIES + 1,
            require_semantic_vote_for_approval: false,
        };
        assert!(too_many.validate().is_err());
        assert!(
            serde_json::from_value::<VoteV4QuorumSpec>(serde_json::json!({
                "min_model_families": 1, "unexpected": true
            }))
            .is_err()
        );
    }

    #[test]
    fn test_jcs_sorts_keys() {
        let mut map = serde_json::Map::new();
        map.insert("z".into(), serde_json::Value::String("last".into()));
        map.insert("a".into(), serde_json::Value::String("first".into()));
        let value = serde_json::Value::Object(map);
        let jcs = to_jcs_canonical_json(&value).unwrap();
        let s = String::from_utf8(jcs).unwrap();
        // Keys must be sorted: a before z
        let a_pos = s.find("\"a\"").unwrap();
        let z_pos = s.find("\"z\"").unwrap();
        assert!(a_pos < z_pos);
    }

    #[test]
    fn cr07_fields_are_backward_compatible_until_signed_activation() {
        let mut spec = test_spec();
        let value = serde_json::to_value(&spec).unwrap();
        let consensus = value["consensus_params"].as_object().unwrap();
        assert!(!consensus.contains_key("namespace_authority_activation_height"));
        assert!(!consensus.contains_key("namespace_authority_policies"));

        spec.consensus_params.namespace_authority_activation_height = Some(100);
        spec.consensus_params.namespace_authority_policies = vec![NamespaceAuthorityPolicySpec {
            authority: crate::OwnershipAuthority::PypiTrustedPublisher,
            adapter_id: "creg-pypi-sigstore".into(),
            adapter_version: "2.0.0".into(),
            verifier_sha256: "1".repeat(64),
            policy_sha256: "2".repeat(64),
            trust_root_sha256: "3".repeat(64),
        }];
        let value = serde_json::to_value(&spec).unwrap();
        assert_eq!(
            value["consensus_params"]["namespace_authority_activation_height"],
            100
        );
        assert_eq!(
            value["consensus_params"]["namespace_authority_policies"][0]["authority"],
            "pypi_trusted_publisher"
        );

        let mut unknown = value["consensus_params"]["namespace_authority_policies"][0].clone();
        unknown["unsigned_extension"] = serde_json::json!(true);
        assert!(serde_json::from_value::<NamespaceAuthorityPolicySpec>(unknown).is_err());
    }

    #[test]
    fn test_to_runtime_validator_set() {
        let spec = test_spec();
        let vs = spec.to_runtime_validator_set();
        assert_eq!(vs.validators.len(), 1);
        assert_eq!(vs.validators[0].id, "core-1");
    }

    #[test]
    fn test_p2p_seeds() {
        let spec = test_spec();
        let seeds = spec.p2p_seeds();
        assert_eq!(seeds.len(), 1);
        assert!(seeds[0].contains("bootnode-1"));
    }

    #[test]
    fn the_detached_sig_stays_ed25519() {
        // ADR-017 §10.10: the hybrid signature is a separate `.hybrid.sig`
        // under a pinned key; `.sig` and `signature_algorithm` stay Ed25519.
        let mut spec = test_spec();
        spec.signing.signature_algorithm = crate::crypto::SignatureScheme::HybridEd25519MlDsa44V1
            .id()
            .to_string();
        let err = spec
            .verify_signature(&"00".repeat(2484), &"00".repeat(1344))
            .expect_err("the detached .sig is Ed25519");
        assert!(err
            .to_string()
            .contains("unsupported spec signature algorithm"));
    }

    fn hybrid_spec_key(seed: u8) -> crate::crypto::SigningKey {
        crate::crypto::SigningKey::hybrid_from_seeds(&[seed; 32], &[seed.wrapping_add(1); 32])
    }

    fn classically_signed_spec() -> (ChainSpec, crate::crypto::SigningKey) {
        let classical = crate::crypto::SigningKey::from_ed25519_seed(&[0x51; 32]);
        let mut spec = test_spec();
        spec.signing.signing_key_pubkey_hex = classical.public_key().to_hex();
        (spec, classical)
    }

    #[test]
    fn the_hybrid_spec_signature_covers_the_same_message_as_the_ed25519_one() {
        let (spec, classical) = classically_signed_spec();
        let classical_signature = classical
            .sign(spec.signing_message().unwrap().as_bytes())
            .to_hex();
        spec.verify_signature(&classical_signature, &spec.signing.signing_key_pubkey_hex)
            .unwrap();

        let hybrid = hybrid_spec_key(0x61);
        let signature = spec.sign_hybrid(&hybrid).unwrap();
        let pin = hybrid.public_key().to_hex();
        assert_eq!(signature.len(), 2 * crate::crypto::HYBRID_SIGNATURE_LEN);
        spec.verify_hybrid_signature(&signature, &pin).unwrap();

        // Another key, a changed spec, a stripped or swapped half, or an
        // Ed25519-only signature over the plain message all fail.
        assert!(spec
            .verify_hybrid_signature(&signature, &hybrid_spec_key(0x71).public_key().to_hex())
            .is_err());
        let mut changed = spec.clone();
        changed.chain_id.push('x');
        assert!(changed.verify_hybrid_signature(&signature, &pin).is_err());
        let ed25519_half = &signature[..2 * crate::crypto::ED25519_SIGNATURE_LEN];
        assert!(spec.verify_hybrid_signature(ed25519_half, &pin).is_err());
        let other = spec.sign_hybrid(&hybrid_spec_key(0x71)).unwrap();
        let spliced = format!(
            "{}{}",
            ed25519_half,
            &other[2 * crate::crypto::ED25519_SIGNATURE_LEN..]
        );
        assert!(spec.verify_hybrid_signature(&spliced, &pin).is_err());
        let ed25519_only = crate::crypto::SigningKey::from_ed25519_seed(&[0x61; 32])
            .sign(spec.signing_message().unwrap().as_bytes())
            .to_hex();
        assert!(spec.verify_hybrid_signature(&ed25519_only, &pin).is_err());

        // Neither signature verifies in the other's place.
        assert!(spec
            .verify_hybrid_signature(&classical_signature, &pin)
            .is_err());
        assert!(spec
            .verify_signature(&signature, &spec.signing.signing_key_pubkey_hex)
            .is_err());
    }

    #[test]
    fn the_hybrid_spec_key_must_be_independent_of_the_ed25519_spec_key() {
        let (spec, _) = classically_signed_spec();
        let reused = crate::crypto::SigningKey::hybrid_from_seeds(&[0x51; 32], &[0x52; 32]);
        let error = spec.sign_hybrid(&reused).unwrap_err();
        assert!(error.to_string().contains("independently"), "{error:#}");
        let ed25519 = crate::crypto::SigningKey::from_ed25519_seed(&[0x61; 32]);
        assert!(spec.sign_hybrid(&ed25519).is_err());
    }

    #[test]
    fn the_hybrid_signature_sits_next_to_the_ed25519_one() {
        assert_eq!(
            hybrid_spec_signature_location("https://example.org/r7/chain-spec.json.sig"),
            "https://example.org/r7/chain-spec.json.hybrid.sig"
        );
        assert_eq!(
            hybrid_spec_signature_location("/etc/creg/chain-spec.json"),
            "/etc/creg/chain-spec.json.hybrid.sig"
        );
    }

    #[test]
    fn validate_consensus_identity_for_client_accepts_phase_c_and_rejects_unknown() {
        let mut spec = test_spec();
        spec.consensus_params.consensus_encoding =
            Some(crate::PHASE_C_CONSENSUS_ENCODING.to_string());
        spec.validator_set.validators = (0..4)
            .map(|i| {
                let sk = crate::crypto::SigningKey::from_ed25519_seed(&[i as u8 + 10; 32]);
                ValidatorSpecEntry {
                    id: format!("val-{i}"),
                    alias: format!("val-{i}"),
                    pubkey: sk.public_key().to_hex(),
                    eth_address: format!("0x{:040x}", i + 1),
                    stake: 100,
                    reputation: 100,
                    status: "active".into(),
                    pq_pubkey: None,
                    pq_binding_signature: None,
                }
            })
            .collect();
        spec.genesis_hash = spec.compute_genesis_hash().unwrap();
        spec.validate_consensus_identity_for_client()
            .expect("client validation should accept Phase C spec even without compile flag");
        let genesis = spec.canonical_genesis_block_for_client().unwrap();
        assert_eq!(genesis.header.proposer_id, "genesis-phase-c-sorted-json-v1");

        spec.consensus_params.consensus_encoding = Some("unknown-encoding-v99".into());
        assert!(spec.validate_consensus_identity_for_client().is_err());
    }

    fn hybrid_spec_entry(spec: &ChainSpec, i: u8) -> (ValidatorSpecEntry, String) {
        let key = crate::crypto::SigningKey::hybrid_from_seeds(&[i + 10; 32], &[i + 60; 32]);
        let (ed_pk, pq_pk) = key.public_key().hybrid_parts().unwrap();
        let id = format!("val-{i}");
        let binding = crate::PqKeyBindingV1::sign_with(id.clone(), spec.chain_id.clone(), &key)
            .unwrap()
            .compact_signature();
        (
            ValidatorSpecEntry {
                id: id.clone(),
                alias: id,
                pubkey: hex::encode(ed_pk),
                eth_address: format!("0x{:040x}", i + 1),
                stake: 100,
                reputation: 100,
                status: "active".into(),
                pq_pubkey: Some(hex::encode(pq_pk)),
                pq_binding_signature: Some(binding.clone()),
            },
            binding,
        )
    }

    fn rehash(mut spec: ChainSpec) -> ChainSpec {
        spec.genesis_hash = spec.compute_genesis_hash().unwrap();
        spec
    }

    #[test]
    fn pq_pubkey_requires_a_valid_binding_for_this_chain() {
        let mut spec = test_spec();
        spec.consensus_params.consensus_encoding =
            Some(crate::PHASE_C_CONSENSUS_ENCODING.to_string());
        spec.validator_set.validators = (0..4).map(|i| hybrid_spec_entry(&spec, i).0).collect();
        let spec = rehash(spec);
        spec.validate_consensus_identity_for_client()
            .expect("bound ML-DSA-44 keys are accepted");

        // The binding signature is signed data but not part of the genesis
        // hash: re-signing (hedged) leaves the chain identity unchanged.
        let (_, resigned) = hybrid_spec_entry(&spec, 0);
        let mut resigned_spec = spec.clone();
        resigned_spec.validator_set.validators[0].pq_binding_signature = Some(resigned);
        assert_eq!(
            resigned_spec.compute_genesis_hash().unwrap(),
            spec.genesis_hash
        );
        resigned_spec
            .validate_consensus_identity_for_client()
            .expect("a fresh binding signature is equally valid");

        // The ML-DSA-44 key is committed to by the genesis hash.
        let mut without_pq = spec.clone();
        without_pq.validator_set.validators[0].pq_pubkey = None;
        without_pq.validator_set.validators[0].pq_binding_signature = None;
        assert_ne!(
            without_pq.compute_genesis_hash().unwrap(),
            spec.genesis_hash
        );

        let mut missing = spec.clone();
        missing.validator_set.validators[0].pq_binding_signature = None;
        let err = rehash(missing)
            .validate_consensus_identity_for_client()
            .unwrap_err();
        assert!(err.to_string().contains("without a pq_binding_signature"));

        let mut orphan = spec.clone();
        orphan.validator_set.validators[0].pq_pubkey = None;
        let err = rehash(orphan)
            .validate_consensus_identity_for_client()
            .unwrap_err();
        assert!(err.to_string().contains("without a pq_pubkey"));

        // A binding made for another validator id or another chain is rejected.
        let mut swapped = spec.clone();
        let other = swapped.validator_set.validators[1]
            .pq_binding_signature
            .clone();
        swapped.validator_set.validators[0].pq_binding_signature = other;
        let err = rehash(swapped)
            .validate_consensus_identity_for_client()
            .unwrap_err();
        assert!(err.to_string().contains("invalid ML-DSA-44 key binding"));

        let mut other_chain = spec.clone();
        other_chain.chain_id = "creg-other-1".into();
        assert!(rehash(other_chain)
            .validate_consensus_identity_for_client()
            .is_err());

        // Two validators may not share one ML-DSA-44 key.
        let mut shared = spec.clone();
        let pq = shared.validator_set.validators[0].pq_pubkey.clone();
        shared.validator_set.validators[1].pq_pubkey = pq;
        let err = rehash(shared)
            .validate_consensus_identity_for_client()
            .unwrap_err();
        assert!(err.to_string().contains("duplicate ML-DSA-44"));
    }

    #[test]
    fn pq_binding_signature_is_omitted_when_unset() {
        let value = serde_json::to_value(test_spec()).unwrap();
        let entry = &value["validator_set"]["validators"][0];
        assert!(entry.get("pq_pubkey").is_none());
        assert!(entry.get("pq_binding_signature").is_none());
    }

    // ── Sepolia chain-spec ↔ on-chain Staking.sol drift guard ────────────────
    //
    // The published Sepolia chain spec is informational for some fields but is
    // read by operators and surfaced in the UI. It MUST match the deployed
    // (immutable) Staking.sol constants. These expected values mirror
    // contracts/Staking.sol; update both together if the contract ever changes
    // on a new deployment. This test fails the build if the JSON drifts.
    mod sepolia_onchain_drift {
        use super::super::ChainSpec;

        // contracts/Staking.sol — Sepolia deployment.
        const ONCHAIN_UNBONDING_SECONDS: u64 = 14 * 24 * 60 * 60; // UNBONDING_PERIOD = 14 days
        const ONCHAIN_MIN_VALIDATOR_STAKE_WEI: &str = "100000000000000000000"; // minValidatorStake = 100 CREG
        const ONCHAIN_MIN_PUBLISHER_STAKE_WEI: &str = "1000000000000000000"; // minPublisherStake = 1 CREG
        const ONCHAIN_SLASH_LOW_BP: u16 = 200; // SLASH_LOW_PCT = 2%
        const ONCHAIN_SLASH_MEDIUM_BP: u16 = 1000; // SLASH_MEDIUM_PCT = 10%
        const ONCHAIN_SLASH_CRITICAL_BP: u16 = 3000; // SLASH_CRITICAL_PCT = 30%

        // Compile-time embed of the canonical published Sepolia spec.
        const SEPOLIA_SPEC_JSON: &str = include_str!("../../../testnet/chain-spec.sepolia.json");

        #[test]
        fn sepolia_spec_matches_onchain_staking_constants() {
            let spec: ChainSpec = serde_json::from_str(SEPOLIA_SPEC_JSON)
                .expect("testnet/chain-spec.sepolia.json must parse");
            let p = &spec.consensus_params;

            assert_eq!(
                p.unbonding_period_seconds, ONCHAIN_UNBONDING_SECONDS,
                "chain-spec unbonding_period_seconds drifted from Staking.sol UNBONDING_PERIOD (14 days)"
            );
            assert_eq!(
                p.min_validator_stake_wei, ONCHAIN_MIN_VALIDATOR_STAKE_WEI,
                "chain-spec min_validator_stake_wei drifted from Staking.sol minValidatorStake"
            );
            assert_eq!(
                p.min_publisher_stake_wei, ONCHAIN_MIN_PUBLISHER_STAKE_WEI,
                "chain-spec min_publisher_stake_wei drifted from Staking.sol minPublisherStake"
            );
            assert_eq!(
                p.slash_penalty_low_bp, ONCHAIN_SLASH_LOW_BP,
                "chain-spec slash_penalty_low_bp drifted from Staking.sol SLASH_LOW_PCT"
            );
            assert_eq!(
                p.slash_penalty_medium_bp, ONCHAIN_SLASH_MEDIUM_BP,
                "chain-spec slash_penalty_medium_bp drifted from Staking.sol SLASH_MEDIUM_PCT"
            );
            assert_eq!(
                p.slash_penalty_critical_bp, ONCHAIN_SLASH_CRITICAL_BP,
                "chain-spec slash_penalty_critical_bp drifted from Staking.sol SLASH_CRITICAL_PCT"
            );
        }
    }
}
