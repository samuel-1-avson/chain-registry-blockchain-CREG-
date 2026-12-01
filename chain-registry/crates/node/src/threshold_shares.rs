//! Type of `NodeState.decryption_shares` (shielded publishing cache).
//!
//! R7 sets `feature_flags.threshold_encryption = false`, so the
//! `threshold-encryption` crate is an optional dependency (feature
//! `threshold-encryption`, off by default and not part of
//! `phase-c-real-fleet`). Nothing reads or writes this cache today — every
//! initialiser sets it to an empty map — so with the feature off the map holds
//! a placeholder type and the crate is not built (WP-5.3 / AUD-23).

#[cfg(feature = "threshold-encryption")]
pub use threshold_encryption::KeyShare;

#[cfg(not(feature = "threshold-encryption"))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyShare;
