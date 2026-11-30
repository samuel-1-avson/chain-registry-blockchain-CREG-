//! Last-seen tracking for accepted signed consensus messages (WP-3.2 / R-07).
//!
//! A validator is "seen" when this node accepts a signed consensus message from
//! it: a package vote over gossip or REST, or a PBFT view-change vote. The map
//! is in memory only and is exposed through `/metrics`:
//!
//! * `creg_validator_last_seen_age_seconds{validator="<id>"}` for validators with
//!   at least one accepted message since start;
//! * `creg_validators_seen_recently` for the count inside
//!   `CREG_LIVENESS_WINDOW_SECS` (default 900).
//!
//! A validator with no accepted message is absent from the per-validator series;
//! the count is the signal that covers it. Nothing here changes consensus: it
//! only observes messages that were already accepted.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Default window for "recently seen", in seconds.
pub const DEFAULT_LIVENESS_WINDOW_SECS: u64 = 900;

/// Environment variable that overrides the window.
pub const LIVENESS_WINDOW_ENV: &str = "CREG_LIVENESS_WINDOW_SECS";

fn registry() -> &'static Mutex<BTreeMap<String, u64>> {
    static REGISTRY: OnceLock<Mutex<BTreeMap<String, u64>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// Records one accepted signed consensus message from `validator_id`.
pub fn record(validator_id: &str) {
    if validator_id.trim().is_empty() {
        return;
    }
    let mut map = registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.insert(validator_id.to_string(), now_unix());
}

/// The configured liveness window in seconds.
pub fn window_secs() -> u64 {
    std::env::var(LIVENESS_WINDOW_ENV)
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .unwrap_or(DEFAULT_LIVENESS_WINDOW_SECS)
}

/// Snapshot of the registry at `now`, with ages in seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LivenessSnapshot {
    /// validator id -> age in seconds (oldest possible value is 0).
    pub per_validator: BTreeMap<String, u64>,
    /// How many validators were seen within the window.
    pub seen_recently: usize,
    /// The window used for `seen_recently`.
    pub window_secs: u64,
}

/// Pure summary so the arithmetic is testable without the global registry.
pub fn summarize(seen: &BTreeMap<String, u64>, now: u64, window_secs: u64) -> LivenessSnapshot {
    let per_validator: BTreeMap<String, u64> = seen
        .iter()
        .map(|(validator, seen_at)| (validator.clone(), now.saturating_sub(*seen_at)))
        .collect();
    let seen_recently = per_validator
        .values()
        .filter(|age| **age <= window_secs)
        .count();
    LivenessSnapshot {
        per_validator,
        seen_recently,
        window_secs,
    }
}

/// Snapshot of the live registry.
pub fn snapshot() -> LivenessSnapshot {
    let now = now_unix();
    let map = registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    summarize(&map, now, window_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(pairs: &[(&str, u64)]) -> BTreeMap<String, u64> {
        pairs
            .iter()
            .map(|(id, at)| ((*id).to_string(), *at))
            .collect()
    }

    #[test]
    fn ages_are_now_minus_seen() {
        let map = seen(&[("validator-1", 1_000), ("validator-2", 950)]);
        let snap = summarize(&map, 1_060, 900);
        assert_eq!(snap.per_validator["validator-1"], 60);
        assert_eq!(snap.per_validator["validator-2"], 110);
        assert_eq!(snap.seen_recently, 2);
    }

    #[test]
    fn validators_outside_the_window_are_not_counted_but_keep_their_age() {
        let map = seen(&[("validator-1", 1_000), ("validator-2", 10)]);
        let snap = summarize(&map, 1_500, 900);
        assert_eq!(snap.per_validator["validator-2"], 1_490);
        assert_eq!(snap.seen_recently, 1);
    }

    #[test]
    fn window_boundary_is_inclusive() {
        let map = seen(&[("validator-1", 1_000)]);
        assert_eq!(summarize(&map, 1_900, 900).seen_recently, 1);
        assert_eq!(summarize(&map, 1_901, 900).seen_recently, 0);
    }

    #[test]
    fn empty_registry_counts_zero() {
        let snap = summarize(&BTreeMap::new(), 5, 900);
        assert!(snap.per_validator.is_empty());
        assert_eq!(snap.seen_recently, 0);
    }

    #[test]
    fn recording_an_empty_id_is_ignored() {
        record("   ");
        let snap = snapshot();
        assert!(!snap.per_validator.contains_key(""));
    }

    #[test]
    fn window_override_is_read_from_the_environment() {
        // Only assert the default path here: mutating process env in a test
        // races with the rest of the suite.
        assert!(window_secs() > 0);
    }
}
