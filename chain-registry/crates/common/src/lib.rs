// crates/common/src/lib.rs
// Core types shared across the entire chain-registry workspace.

pub mod block;
pub mod chain_spec;
pub mod committee;
pub mod consensus_encoding;
pub mod crypto;
pub mod display_text;
pub mod error;
pub mod feature_flags;
pub mod hot_key;
pub mod intelligence;
pub mod keyfile;
#[cfg(feature = "l1-rpc")]
pub mod l1_rpc;
pub mod ownership;
pub mod package;
pub mod publisher_signature;
pub mod shielded_wire;
pub mod status_tree;
pub mod test_support;
pub mod transparency_log;
pub mod validator_signature;
pub mod validator_snapshot;
pub mod verdict;
pub mod vote_v4;

/// gRPC and Protobuf definitions (Generated Choice)
#[allow(clippy::large_enum_variant, clippy::result_large_err)]
pub mod proto {
    tonic::include_proto!("node.v1");
}

pub use block::*;
pub use chain_spec::*;
pub use committee::{
    committee_digest, CommitteeQuorumCertificateV1, CregFindingCategoryV1, KernelViolationCode,
    QcSignatureV1, QuarantineOutcomeV1, APPROVAL_QC_DOMAIN, QUARANTINE_QC_DOMAIN,
    QUARANTINE_RESOLUTION_QC_DOMAIN, REVOKE_QC_DOMAIN,
};
pub use consensus_encoding::*;
pub use display_text::{sanitize_for_terminal, DisplayText, DEFAULT_DISPLAY_MAX_CHARS};
pub use error::*;
pub use feature_flags::*;
pub use hot_key::*;
pub use intelligence::*;
pub use ownership::*;
pub use package::*;
pub use shielded_wire::*;
pub use status_tree::{StatusLeafStateV1, StatusLeafV1, StatusProofV2, StatusTree};
pub use transparency_log::*;
pub use validator_snapshot::*;
pub use verdict::*;
pub use vote_v4::*;

// ── Cryptographic helpers ─────────────────────────────────────────────────────

use sha2::{Digest, Sha256};

/// SHA-256 of any byte slice, returned as a 32-byte array.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// SHA-256 of any byte slice, returned as a lowercase hex string.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatorIdentity {
    #[serde(default, alias = "address")]
    pub evm_address: String,
    #[serde(default, alias = "id")]
    pub node_id: String,
    #[serde(default, alias = "pubkey")]
    pub ed25519_pubkey: String,
}

/// Message signed by both the Sepolia wallet and the validator's Ed25519 key.
pub fn validator_identity_registration_message(
    chain_id: &str,
    evm_address: &str,
    node_id: &str,
    ed25519_pubkey: &str,
    nonce: &str,
) -> String {
    format!(
        "creg-validator-identity-v1\nchain_id:{chain_id}\nevm_address:{evm_address}\nnode_id:{node_id}\ned25519_pubkey:{ed25519_pubkey}\nnonce:{nonce}"
    )
}

impl ValidatorIdentity {
    pub fn normalized(&self) -> Self {
        Self {
            evm_address: self.evm_address.trim().to_ascii_lowercase(),
            node_id: self.node_id.trim().to_string(),
            ed25519_pubkey: self.ed25519_pubkey.trim().to_ascii_lowercase(),
        }
    }

    pub fn is_complete(&self) -> bool {
        !self.evm_address.trim().is_empty()
            && !self.node_id.trim().is_empty()
            && !self.ed25519_pubkey.trim().is_empty()
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct Validator {
    pub id: String,
    pub alias: String,
    /// Hex-encoded Ed25519 public key used to verify validator votes.
    #[serde(default)]
    pub pubkey: String,
    /// Canonical 0x-prefixed EVM address used as the on-chain membership key.
    #[serde(default)]
    pub eth_address: String,
    pub stake: u64,
    pub reputation: u32,
    pub status: String, // "online", "self", "active", "offline"

    // --- Performance / resources proxy (for committee selection) ---
    /// 0-1000 composite score reflecting observed ability to successfully and
    /// timely complete expensive analysis work (sandbox + evidence production).
    /// Higher == better demonstrated resources + reliability.
    /// Updated from pipeline contributions and reward emissions.
    /// Used to bias mandatory committee selection toward capable nodes.
    #[serde(default = "default_perf_score")]
    pub performance_score: u32,
    /// Number of packages this validator has contributed to (for averaging).
    #[serde(default)]
    pub contribution_count: u32,
    /// Optional FIPS 204 ML-DSA-44 public key (2,624 lowercase hex chars = 1,312 bytes)
    /// bound alongside the Ed25519 `pubkey` (`ADR-017`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_pubkey: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Default)]
pub struct ValidatorSet {
    pub validators: Vec<Validator>,
}

fn default_perf_score() -> u32 {
    500
}

impl Default for Validator {
    fn default() -> Self {
        Self {
            id: String::new(),
            alias: String::new(),
            pubkey: String::new(),
            eth_address: String::new(),
            stake: 0,
            reputation: 0,
            status: String::new(),
            performance_score: default_perf_score(),
            contribution_count: 0,
            pq_pubkey: None,
        }
    }
}

impl Validator {
    /// Decode this validator's verifying key for either classical Ed25519
    /// (`require_hybrid == false`) or ADR-017 Hybrid (`require_hybrid == true`).
    pub fn verifying_key(&self, require_hybrid: bool) -> anyhow::Result<crate::crypto::PublicKey> {
        let ed_clean = self
            .pubkey
            .trim()
            .strip_prefix("0x")
            .unwrap_or(self.pubkey.trim());
        let ed_bytes = hex::decode(ed_clean).map_err(|e| {
            anyhow::anyhow!("invalid Ed25519 public key hex for '{}': {e}", self.id)
        })?;
        if !require_hybrid {
            return crate::crypto::PublicKey::from_bytes(
                crate::crypto::SignatureScheme::Ed25519,
                &ed_bytes,
            )
            .map_err(|e| anyhow::anyhow!("invalid Ed25519 public key for '{}': {e}", self.id));
        }

        let pq_hex = self
            .pq_pubkey
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("validator '{}' missing required pq_pubkey", self.id))?;
        let pq_clean = pq_hex.trim().strip_prefix("0x").unwrap_or(pq_hex.trim());
        if pq_clean.len() != crate::vote_v4::MLDSA44_PUBLIC_KEY_HEX_LEN
            || !pq_clean
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            anyhow::bail!(
                "validator '{}' pq_pubkey must be {} lowercase hex chars",
                self.id,
                crate::vote_v4::MLDSA44_PUBLIC_KEY_HEX_LEN
            );
        }
        let pq_bytes = hex::decode(pq_clean).map_err(|e| {
            anyhow::anyhow!("invalid ML-DSA-44 public key hex for '{}': {e}", self.id)
        })?;
        crate::crypto::PublicKey::hybrid_from_parts(&ed_bytes, &pq_bytes)
            .map_err(|e| anyhow::anyhow!("invalid hybrid public key for '{}': {e}", self.id))
    }
}

impl ValidatorSet {
    pub fn new(validators: Vec<Validator>) -> Self {
        Self { validators }
    }
}

/// Whether a validator status string counts as PBFT-active.
///
/// Signed chain-spec copies use `"active"`. Runtime L1 sync remaps admitted
/// members to `"online"` / `"self"`. `"offline"`, `"pending"`, and `"jailed"`
/// stay inactive.
pub fn validator_status_is_active(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "online" | "self" | "active"
    )
}

/// Canonical boolean spelling check shared across `common`, `node`, and analyzers.
pub fn is_truthy_flag(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes"
    )
}

/// Parses an environment variable as a boolean flag using [`is_truthy_flag`].
pub fn parse_env_bool(name: &str) -> bool {
    std::env::var(name)
        .map(|value| is_truthy_flag(&value))
        .unwrap_or(false)
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct SignedRevocationRequest {
    pub chain_id: String,
    pub genesis_hash: String,
    pub package_canonical: String,
    pub reason: String,
    pub revoker_pubkey: String,
    pub signature: String,
    #[serde(default)]
    pub signature_version: u8,
    /// ADR-017 §10.11: a revoker that names its ML-DSA-44 key signs hybrid
    /// (signature version 1 only); the key id is bound into the message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoker_pq_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<String>,
}

impl SignedRevocationRequest {
    pub fn signing_message(&self) -> String {
        if self.signature_version == 1 {
            publisher_signature::bind_pq_keys(
                &format!(
                    "creg-revoke-v1:{}:{}:{}:revoke:{}",
                    self.chain_id, self.genesis_hash, self.package_canonical, self.reason
                ),
                self.revoker_pq_pubkey
                    .as_deref()
                    .map(|pq| (self.revoker_pubkey.as_str(), pq)),
            )
        } else {
            format!("{}:revoke:{}", self.package_canonical, self.reason)
        }
    }

    /// Whether the revoker signed hybrid.
    pub fn is_hybrid(&self) -> bool {
        self.pq_signature.is_some()
    }

    /// Verify the revoker's signature, Ed25519 or hybrid, without a height
    /// policy (gossip and light clients). Consensus uses
    /// [`Self::verify_signature_with_policy`].
    pub fn verify_signature(&self) -> anyhow::Result<()> {
        self.verify_signature_with_policy(
            publisher_signature::PublisherSignaturePolicy::Ed25519OrHybrid,
            None,
        )
    }

    /// Verify under the ADR-017 §10.11 policy of the block height;
    /// `bound_pq_key` is the ML-DSA-44 key chain state binds to the revoker.
    pub fn verify_signature_with_policy(
        &self,
        policy: publisher_signature::PublisherSignaturePolicy,
        bound_pq_key: Option<&str>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.signature_version <= 1,
            "unsupported revocation signature version"
        );
        anyhow::ensure!(
            !self.reason.is_empty()
                && self.reason.len() <= 4096
                && !self.package_canonical.is_empty()
                && self.package_canonical.len() <= 256
                && self.revoker_pubkey.len() == 64
                && self.signature.len() == 128,
            "invalid revocation proof bounds"
        );
        anyhow::ensure!(
            self.revoker_pq_pubkey.is_none() || self.signature_version == 1,
            "a hybrid revocation needs signature version 1"
        );
        publisher_signature::verify_publisher_signature(
            policy,
            &publisher_signature::PublisherSignature {
                ed25519_pubkey: &self.revoker_pubkey,
                ed25519_signature: &self.signature,
                pq_pubkey: self.revoker_pq_pubkey.as_deref(),
                pq_signature: self.pq_signature.as_deref(),
            },
            &self.signing_message(),
            bound_pq_key,
        )?;
        Ok(())
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub enum GossipMessage {
    PublishRequest(PublishRequest),
    /// Original owner/validator proof is independently checked by every peer.
    /// Delivery IDs change on retries; the signed request and transaction do not.
    RevocationRequest {
        request: SignedRevocationRequest,
        delivery_id: String,
    },
    VrfProof {
        validator_id: String,
        pubkey: String,
        epoch_seed: String,
        output: String,
        proof: String,
    },
    /// A validator's signed view-change vote. Peers apply the view only after
    /// verifying a PBFT quorum for the same height, parent, and target view.
    ViewChange {
        vote: ViewChangeVote,
    },
    PbftPrePrepare {
        block: Block,
    },
    /// Quorum-authorized replacement primary retransmits the exact block that
    /// reached PREPARE quorum. The envelope is signed and excluded from the
    /// immutable block hash.
    PbftRepropose {
        block: Block,
        target_view: u32,
        leader_id: String,
        view_change_certificate: Vec<ViewChangeVote>,
        /// Ed25519 hex before hybrid activation, the full hybrid signature
        /// hex from it (ADR-017).
        leader_signature: String,
    },
    PbftPrepare {
        block_hash: String,
        validator_id: String,
        signature: String,
        /// ADR-017 ML-DSA-44 component, required from hybrid activation and
        /// absent before it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pq_signature: Option<String>,
    },
    PbftCommit {
        block_hash: String,
        validator_id: String,
        signature: String,
        /// ADR-017 ML-DSA-44 component, required from hybrid activation and
        /// absent before it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pq_signature: Option<String>,
    },
    /// A validator identity registration, gossiped so one POST to any node
    /// propagates the (evm_address, node_id, ed25519_pubkey) binding to the
    /// whole fleet. Carries the original ownership proofs so every receiver
    /// independently re-verifies before applying — no node has to trust the
    /// sender. Eliminates the manual "POST to every node" drift class.
    ValidatorRegistration {
        evm_address: String,
        node_id: String,
        ed25519_pubkey: String,
        alias: Option<String>,
        nonce: String,
        evm_signature: String,
        ed25519_signature: String,
        /// ADR-017 ML-DSA-44 public key, sent together with
        /// `pq_binding_signature` (both or neither). Omitted when unset, so
        /// classical registrations keep their bytes and older peers ignore it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pq_pubkey: Option<String>,
        /// Compact `creg-pq-binding-v1` hybrid signature over the registered
        /// node ID, Ed25519 key, `pq_pubkey` and chain ID.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pq_binding_signature: Option<String>,
        /// ADR-017 key rotation: the ML-DSA-44 key `pq_pubkey` replaces, sent
        /// together with `pq_rotation_signature` (both or neither).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pq_previous_pubkey: Option<String>,
        /// Compact `creg-pq-rotation-v1` hybrid signature by the Ed25519 key
        /// and the PREVIOUS ML-DSA-44 key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pq_rotation_signature: Option<String>,
    },
    /// A quorum-signed validator-set transition. Receivers must verify the
    /// certificate against their own persisted prior set before accepting it.
    ValidatorSetTransition {
        snapshot: AuthenticatedValidatorSetSnapshot,
    },
}

#[cfg(test)]
mod validator_status_tests {
    use super::validator_status_is_active;

    #[test]
    fn spec_and_runtime_active_statuses_count() {
        assert!(validator_status_is_active("active"));
        assert!(validator_status_is_active("ACTIVE"));
        assert!(validator_status_is_active(" online "));
        assert!(validator_status_is_active("self"));
    }

    #[test]
    fn inactive_statuses_do_not_count() {
        assert!(!validator_status_is_active("offline"));
        assert!(!validator_status_is_active("pending"));
        assert!(!validator_status_is_active("jailed"));
        assert!(!validator_status_is_active(""));
    }

    #[test]
    fn truthy_flag_parses_all_canonical_spellings() {
        use super::is_truthy_flag;

        for yes in ["1", "true", "TRUE", " True ", "yes", "YES"] {
            assert!(is_truthy_flag(yes), "expected truthy for {yes:?}");
        }
        for no in ["", "0", "false", "FALSE", "no", "on", "maybe"] {
            assert!(!is_truthy_flag(no), "expected falsy for {no:?}");
        }
    }
}
