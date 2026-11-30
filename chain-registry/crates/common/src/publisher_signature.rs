//! ADR-017 section 10.11: hybrid Ed25519 + ML-DSA-44 signatures by
//! publishers, namespace controllers and revokers.
//!
//! These signers are outside the validator set and need time to move, so
//! the rule is not a single height switch (decision 3):
//!
//! - below the hybrid activation height `H`, only Ed25519 signatures are
//!   accepted, exactly as before;
//! - from `H`, a signer may also sign hybrid;
//! - from the signed `publisher_ed25519_sunset_height` `S` (unset by
//!   default), only hybrid signatures are accepted for new transactions.
//!   Historical blocks keep the rule of their own height.
//!
//! A hybrid signer names its ML-DSA-44 key, and the signed message binds it:
//! the message gains one final `creg-pq-key-id-v1:<key id>` line per named
//! key. The Ed25519 half therefore covers the pairing, so nobody can attach
//! another ML-DSA-44 key to someone else's Ed25519 signature. A message that
//! names no key keeps its bytes. Once chain state binds an Ed25519 key to an
//! ML-DSA-44 key (a namespace controller or delegate that signed hybrid),
//! that key's signatures must be hybrid with that key.

use anyhow::{bail, Result};
use sha2::{Digest, Sha256};

use crate::crypto::{
    PublicKey, Signature, SignatureScheme, SigningKey, VerifyMode, KEY_ID_DOMAIN_PREFIX,
};
use crate::vote_v4::{MLDSA44_PUBLIC_KEY_HEX_LEN, MLDSA44_SIGNATURE_HEX_LEN};

/// Prefix of the line that binds one hybrid signer's key into its message.
pub const PQ_KEY_ID_LINE_PREFIX: &str = "creg-pq-key-id-v1:";

/// Which publisher-side signatures a height accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublisherSignaturePolicy {
    /// Below the hybrid activation height.
    Ed25519Only,
    /// From the activation height until the sunset.
    Ed25519OrHybrid,
    /// From the sunset height.
    HybridOnly,
}

impl PublisherSignaturePolicy {
    /// The policy at `height` under the signed activation and sunset heights.
    pub fn at(
        hybrid_activation_height: Option<u64>,
        sunset_height: Option<u64>,
        height: u64,
    ) -> Self {
        match hybrid_activation_height {
            Some(activation) if height >= activation => {
                if sunset_height.is_some_and(|sunset| height >= sunset) {
                    Self::HybridOnly
                } else {
                    Self::Ed25519OrHybrid
                }
            }
            _ => Self::Ed25519Only,
        }
    }

    /// Short label for reports and explorers.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519Only => "ed25519-only",
            Self::Ed25519OrHybrid => "ed25519-or-hybrid",
            Self::HybridOnly => "hybrid-only",
        }
    }
}

fn is_lower_hex_of_len(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

/// Whether `value` is an ML-DSA-44 public key in its canonical form: 2,624
/// lowercase hex characters.
pub fn is_mldsa44_pubkey_hex(value: &str) -> bool {
    is_lower_hex_of_len(value, MLDSA44_PUBLIC_KEY_HEX_LEN)
}

/// Whether `value` is an ML-DSA-44 signature in its canonical form: 4,840
/// lowercase hex characters.
pub fn is_mldsa44_signature_hex(value: &str) -> bool {
    is_lower_hex_of_len(value, MLDSA44_SIGNATURE_HEX_LEN)
}

/// The ADR-017 key id of the hybrid key made of these two halves:
/// `sha256("creg-key-id-v1" || 0x00 || ed25519 || mldsa44)`, lowercase hex.
///
/// This hashes the decoded bytes without decoding the keys, so it never
/// fails. Every verification path checks both halves first; a string that is
/// not hex is hashed as its own bytes and never verifies.
pub fn hybrid_key_id(ed25519_pubkey_hex: &str, mldsa44_pubkey_hex: &str) -> String {
    let bytes = |value: &str| hex::decode(value).unwrap_or_else(|_| value.as_bytes().to_vec());
    let mut hasher = Sha256::new();
    hasher.update(KEY_ID_DOMAIN_PREFIX);
    hasher.update([0x00]);
    hasher.update(bytes(ed25519_pubkey_hex));
    hasher.update(bytes(mldsa44_pubkey_hex));
    hex::encode(hasher.finalize())
}

/// `base` with one `creg-pq-key-id-v1:<key id>` line appended for each
/// `(ed25519, mldsa44)` signer key pair, in the order given. Unchanged when
/// `keys` is empty, so classical messages keep their bytes.
pub fn bind_pq_keys<'a>(base: &str, keys: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let mut message = base.to_owned();
    for (ed25519, mldsa44) in keys {
        message.push('\n');
        message.push_str(PQ_KEY_ID_LINE_PREFIX);
        message.push_str(&hybrid_key_id(ed25519, mldsa44));
    }
    message
}

/// One publisher-side signature: an Ed25519 signature, or a hybrid one when
/// the signer names its ML-DSA-44 key and signs with it.
#[derive(Debug, Clone, Copy)]
pub struct PublisherSignature<'a> {
    pub ed25519_pubkey: &'a str,
    pub ed25519_signature: &'a str,
    pub pq_pubkey: Option<&'a str>,
    pub pq_signature: Option<&'a str>,
}

/// Verify one signer over `message`, which already carries the
/// [`bind_pq_keys`] lines of every hybrid signer. `bound_pq_key` is the
/// ML-DSA-44 key that chain state binds to this Ed25519 key, if any.
/// Returns whether the signature was hybrid.
pub fn verify_publisher_signature(
    policy: PublisherSignaturePolicy,
    signature: &PublisherSignature<'_>,
    message: &str,
    bound_pq_key: Option<&str>,
) -> Result<bool> {
    check_publisher_signature_policy(policy, signature.pq_pubkey, bound_pq_key)?;
    // The Ed25519 halves decode exactly as every pre-ADR-017 publisher,
    // controller and revocation check did (plain hex, no prefix or
    // whitespace), so classical verification is byte-for-byte unchanged.
    let ed25519_pubkey = hex::decode(signature.ed25519_pubkey)
        .map_err(|_| anyhow::anyhow!("signer Ed25519 public key is not hex"))?;
    let ed25519_signature = hex::decode(signature.ed25519_signature)
        .map_err(|_| anyhow::anyhow!("signer Ed25519 signature is not hex"))?;
    match (signature.pq_pubkey, signature.pq_signature) {
        (Some(pq_pubkey), Some(pq_signature)) => {
            if !is_mldsa44_pubkey_hex(pq_pubkey) || !is_mldsa44_signature_hex(pq_signature) {
                bail!("signer ML-DSA-44 key or signature is not canonical lowercase hex");
            }
            let key = PublicKey::hybrid_from_parts(&ed25519_pubkey, &hex::decode(pq_pubkey)?)?;
            let hybrid =
                Signature::hybrid_from_parts(&ed25519_signature, &hex::decode(pq_signature)?)?;
            key.verify(message.as_bytes(), &hybrid, VerifyMode::Strict)
                .map_err(|_| anyhow::anyhow!("hybrid signer signature verification failed"))?;
            Ok(true)
        }
        (None, None) => {
            let key = PublicKey::from_bytes(SignatureScheme::Ed25519, &ed25519_pubkey)?;
            let classical = Signature::from_bytes(SignatureScheme::Ed25519, &ed25519_signature)?;
            key.verify(message.as_bytes(), &classical, VerifyMode::Strict)
                .map_err(|_| anyhow::anyhow!("Ed25519 signer signature verification failed"))?;
            Ok(false)
        }
        _ => bail!("an ML-DSA-44 key and its signature must come together"),
    }
}

/// The policy and binding checks of [`verify_publisher_signature`] alone.
/// `pq_pubkey` is the ML-DSA-44 key the signer named, `None` for an
/// Ed25519-only signature.
pub fn check_publisher_signature_policy(
    policy: PublisherSignaturePolicy,
    pq_pubkey: Option<&str>,
    bound_pq_key: Option<&str>,
) -> Result<()> {
    match pq_pubkey {
        Some(pq_pubkey) => {
            if policy == PublisherSignaturePolicy::Ed25519Only {
                bail!("a hybrid signature is not accepted before the hybrid activation height");
            }
            if bound_pq_key.is_some_and(|bound| bound != pq_pubkey) {
                bail!("the ML-DSA-44 key is not the one bound to this signer");
            }
        }
        None => {
            if policy == PublisherSignaturePolicy::HybridOnly {
                bail!("Ed25519-only signatures are not accepted from the publisher sunset height");
            }
            if bound_pq_key.is_some() {
                bail!("this signer is bound to an ML-DSA-44 key, so it must sign hybrid");
            }
        }
    }
    Ok(())
}

/// Sign `message` (already bound) as a publisher: Ed25519 only, or hybrid
/// for a hybrid key. Returns `(ed25519_signature, mldsa44_signature)`.
pub fn sign_publisher_message(key: &SigningKey, message: &str) -> (String, Option<String>) {
    crate::validator_signature::sign_validator_message(key, message.as_bytes())
}

/// Schema of [`PublisherSunsetReadinessV1`].
pub const PUBLISHER_SUNSET_READINESS_SCHEMA: &str = "creg-publisher-sunset-readiness-v1";
/// At most this many Ed25519-only namespaces are listed in a report.
pub const PUBLISHER_SUNSET_READINESS_LIST_LIMIT: usize = 100;

/// How far namespace controllers and delegates have moved to hybrid keys,
/// for choosing a `publisher_ed25519_sunset_height` (ADR-017 §10.11).
///
/// A controller or delegate counts as hybrid once chain state binds an
/// ML-DSA-44 key to it. Multisig co-signers and validator revokers have no
/// chain-state binding and are not counted. An unbound controller can still
/// bind a key after the sunset with its first hybrid signature, so `ready`
/// means that a sunset now would leave no controller or live delegate
/// Ed25519-only, not that one would be locked out.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PublisherSunsetReadinessV1 {
    pub schema: String,
    pub chain_id: String,
    /// 64 lowercase hex characters, no `0x`.
    pub genesis_hash: String,
    pub tip_height: u64,
    pub hybrid_activation_height: Option<u64>,
    pub publisher_ed25519_sunset_height: Option<u64>,
    /// [`PublisherSignaturePolicy::as_str`] for the block after the tip.
    pub next_block_policy: String,
    pub controllers: usize,
    pub hybrid_controllers: usize,
    /// Delegations not yet expired at the tip's timestamp.
    pub live_delegations: usize,
    pub hybrid_delegations: usize,
    /// Namespaces whose controller is Ed25519-only, sorted, at most
    /// [`PUBLISHER_SUNSET_READINESS_LIST_LIMIT`].
    pub classical_namespaces: Vec<String>,
    pub classical_namespaces_truncated: bool,
    /// Hybrid signing is scheduled and every controller and live delegate
    /// has a bound ML-DSA-44 key.
    pub ready: bool,
}

impl PublisherSunsetReadinessV1 {
    /// `controllers` yields `(namespace, has_bound_key)`; `live_delegations`
    /// yields `has_bound_key` for each unexpired delegation.
    pub fn evaluate<'a>(
        chain_id: &str,
        genesis_hash: &str,
        tip_height: u64,
        hybrid_activation_height: Option<u64>,
        publisher_ed25519_sunset_height: Option<u64>,
        controllers: impl IntoIterator<Item = (&'a str, bool)>,
        live_delegations: impl IntoIterator<Item = bool>,
    ) -> Self {
        let mut controller_count = 0usize;
        let mut hybrid_controllers = 0usize;
        let mut classical = Vec::new();
        for (namespace, bound) in controllers {
            controller_count += 1;
            if bound {
                hybrid_controllers += 1;
            } else {
                classical.push(namespace.to_owned());
            }
        }
        classical.sort();
        let truncated = classical.len() > PUBLISHER_SUNSET_READINESS_LIST_LIMIT;
        classical.truncate(PUBLISHER_SUNSET_READINESS_LIST_LIMIT);
        let (mut delegations, mut hybrid_delegations) = (0usize, 0usize);
        for bound in live_delegations {
            delegations += 1;
            hybrid_delegations += usize::from(bound);
        }
        let policy = PublisherSignaturePolicy::at(
            hybrid_activation_height,
            publisher_ed25519_sunset_height,
            tip_height.saturating_add(1),
        );
        Self {
            schema: PUBLISHER_SUNSET_READINESS_SCHEMA.to_owned(),
            chain_id: chain_id.to_owned(),
            genesis_hash: genesis_hash
                .trim()
                .trim_start_matches("0x")
                .to_ascii_lowercase(),
            tip_height,
            hybrid_activation_height,
            publisher_ed25519_sunset_height,
            next_block_policy: policy.as_str().to_owned(),
            controllers: controller_count,
            hybrid_controllers,
            live_delegations: delegations,
            hybrid_delegations,
            classical_namespaces: classical,
            classical_namespaces_truncated: truncated,
            ready: hybrid_activation_height.is_some()
                && hybrid_controllers == controller_count
                && hybrid_delegations == delegations,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validator_signature::{validator_ed25519_pubkey_hex, validator_mldsa44_pubkey_hex};

    fn hybrid(seed: u8) -> SigningKey {
        SigningKey::hybrid_from_seeds(&[seed; 32], &[seed.wrapping_add(50); 32])
    }

    #[test]
    fn the_policy_follows_activation_and_sunset() {
        use super::PublisherSignaturePolicy::*;
        assert_eq!(PublisherSignaturePolicy::at(None, None, 10), Ed25519Only);
        assert_eq!(
            PublisherSignaturePolicy::at(Some(20), None, 19),
            Ed25519Only
        );
        assert_eq!(
            PublisherSignaturePolicy::at(Some(20), None, 20),
            Ed25519OrHybrid
        );
        assert_eq!(
            PublisherSignaturePolicy::at(Some(20), Some(30), 29),
            Ed25519OrHybrid
        );
        assert_eq!(
            PublisherSignaturePolicy::at(Some(20), Some(30), 30),
            HybridOnly
        );
        // A sunset without activation does nothing (the spec refuses it).
        assert_eq!(
            PublisherSignaturePolicy::at(None, Some(30), 40),
            Ed25519Only
        );
    }

    #[test]
    fn the_sunset_readiness_report_counts_bound_controllers_and_delegates() {
        let controllers = [("npm:b@", false), ("npm:a@", true), ("pypi:c@", false)];
        let report = PublisherSunsetReadinessV1::evaluate(
            "creg-test",
            "0xAB",
            49,
            Some(50),
            None,
            controllers,
            [true, false],
        );
        assert_eq!(report.schema, PUBLISHER_SUNSET_READINESS_SCHEMA);
        assert_eq!(report.genesis_hash, "ab");
        assert_eq!(report.next_block_policy, "ed25519-or-hybrid");
        assert_eq!((report.controllers, report.hybrid_controllers), (3, 1));
        assert_eq!((report.live_delegations, report.hybrid_delegations), (2, 1));
        assert_eq!(report.classical_namespaces, ["npm:b@", "pypi:c@"]);
        assert!(!report.classical_namespaces_truncated);
        assert!(!report.ready);

        let all_bound = PublisherSunsetReadinessV1::evaluate(
            "creg-test",
            "ab",
            99,
            Some(50),
            Some(100),
            [("npm:a@", true)],
            [true],
        );
        assert!(all_bound.ready);
        assert_eq!(all_bound.next_block_policy, "hybrid-only");
        // Nothing can be hybrid before activation is scheduled.
        let unscheduled = PublisherSunsetReadinessV1::evaluate("c", "ab", 1, None, None, [], []);
        assert!(!unscheduled.ready);
        assert_eq!(unscheduled.next_block_policy, "ed25519-only");

        let many: Vec<String> = (0..PUBLISHER_SUNSET_READINESS_LIST_LIMIT + 5)
            .map(|i| format!("npm:p{i:04}@"))
            .collect();
        let report = PublisherSunsetReadinessV1::evaluate(
            "c",
            "ab",
            1,
            Some(1),
            None,
            many.iter().map(|ns| (ns.as_str(), false)),
            [],
        );
        assert_eq!(report.controllers, many.len());
        assert_eq!(
            report.classical_namespaces.len(),
            PUBLISHER_SUNSET_READINESS_LIST_LIMIT
        );
        assert!(report.classical_namespaces_truncated);
    }

    #[test]
    fn binding_a_key_appends_its_adr017_key_id() {
        let key = hybrid(1);
        let ed = validator_ed25519_pubkey_hex(&key);
        let pq = validator_mldsa44_pubkey_hex(&key).unwrap();
        assert_eq!(hybrid_key_id(&ed, &pq), key.key_id());
        assert_eq!(bind_pq_keys("base", []), "base");
        assert_eq!(
            bind_pq_keys("base", [(ed.as_str(), pq.as_str())]),
            format!("base\n{PQ_KEY_ID_LINE_PREFIX}{}", key.key_id())
        );
        assert!(is_mldsa44_pubkey_hex(&pq));
        assert!(!is_mldsa44_pubkey_hex(&pq.to_ascii_uppercase()));
        assert!(!is_mldsa44_pubkey_hex(&pq[2..]));
    }

    #[test]
    fn hybrid_and_classical_signatures_follow_the_policy_and_the_binding() {
        use super::PublisherSignaturePolicy::*;
        let key = hybrid(2);
        let ed = validator_ed25519_pubkey_hex(&key);
        let pq = validator_mldsa44_pubkey_hex(&key).unwrap();
        let bound = bind_pq_keys("publish", [(ed.as_str(), pq.as_str())]);
        let (ed_sig, pq_sig) = sign_publisher_message(&key, &bound);
        let hybrid_signature = PublisherSignature {
            ed25519_pubkey: &ed,
            ed25519_signature: &ed_sig,
            pq_pubkey: Some(&pq),
            pq_signature: pq_sig.as_deref(),
        };
        assert!(
            verify_publisher_signature(Ed25519OrHybrid, &hybrid_signature, &bound, None).unwrap()
        );
        assert!(
            verify_publisher_signature(HybridOnly, &hybrid_signature, &bound, Some(&pq)).unwrap()
        );
        assert!(verify_publisher_signature(Ed25519Only, &hybrid_signature, &bound, None).is_err());
        let other = validator_mldsa44_pubkey_hex(&hybrid(3)).unwrap();
        assert!(
            verify_publisher_signature(HybridOnly, &hybrid_signature, &bound, Some(&other))
                .is_err()
        );
        // The unbound message, or a stripped ML-DSA-44 half, fails.
        assert!(
            verify_publisher_signature(Ed25519OrHybrid, &hybrid_signature, "publish", None)
                .is_err()
        );
        let stripped = PublisherSignature {
            pq_pubkey: None,
            pq_signature: None,
            ..hybrid_signature
        };
        assert!(verify_publisher_signature(Ed25519OrHybrid, &stripped, &bound, None).is_err());

        // Another ML-DSA-44 key attached to the same Ed25519 half fails: the
        // Ed25519 half signed the original key id.
        let thief = hybrid(4);
        let thief_pq = validator_mldsa44_pubkey_hex(&thief).unwrap();
        let rebound = bind_pq_keys("publish", [(ed.as_str(), thief_pq.as_str())]);
        let (_, thief_pq_sig) = sign_publisher_message(&thief, &rebound);
        let swapped = PublisherSignature {
            pq_pubkey: Some(&thief_pq),
            pq_signature: thief_pq_sig.as_deref(),
            ..hybrid_signature
        };
        assert!(verify_publisher_signature(Ed25519OrHybrid, &swapped, &rebound, None).is_err());

        // Ed25519 only: accepted until the sunset, never for a bound key.
        let classical = SigningKey::from_ed25519_seed(&[5; 32]);
        let classical_ed = validator_ed25519_pubkey_hex(&classical);
        let (classical_sig, none) = sign_publisher_message(&classical, "publish");
        assert!(none.is_none());
        let classical_signature = PublisherSignature {
            ed25519_pubkey: &classical_ed,
            ed25519_signature: &classical_sig,
            pq_pubkey: None,
            pq_signature: None,
        };
        for policy in [Ed25519Only, Ed25519OrHybrid] {
            assert!(
                !verify_publisher_signature(policy, &classical_signature, "publish", None).unwrap()
            );
        }
        assert!(
            verify_publisher_signature(HybridOnly, &classical_signature, "publish", None).is_err()
        );
        assert!(verify_publisher_signature(
            Ed25519OrHybrid,
            &classical_signature,
            "publish",
            Some(&pq)
        )
        .is_err());
        // Half a hybrid signature is refused.
        let half = PublisherSignature {
            pq_signature: None,
            ..hybrid_signature
        };
        assert!(verify_publisher_signature(Ed25519OrHybrid, &half, &bound, None).is_err());
    }
}
