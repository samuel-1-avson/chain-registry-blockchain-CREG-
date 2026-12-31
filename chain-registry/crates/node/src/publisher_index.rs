// crates/node/src/publisher_index.rs
// An in-memory index of per-publisher statistics, rebuilt from the chain
// at startup and updated as new blocks arrive.
// This is what backs GET /v1/publishers/:pubkey in the REST API. It follows
// this node's own tip, so votes do not read it; see `evidence_inputs`.

use chrono::{DateTime, Utc};
use common::{Block, Transaction};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Aggregated stats for a single publisher (keyed by Ed25519 pubkey hex).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PublisherStats {
    pub pubkey: String,
    /// Total packages ever submitted (including revoked).
    pub total_packages: u32,
    /// Packages that reached Verified status.
    pub verified_count: u32,
    /// Packages that were later revoked.
    pub revoked_count: u32,
    /// Stake in wei (managed by Validator/Publisher slashes and on-chain syncing).
    /// Stored as `u128` (`ECA-23`) so stakes above `u64::MAX` wei (~18.44 CREG) cannot saturate.
    pub stake_wei: u128,
    /// Wall-clock time of first-ever submission.
    pub first_seen_at: Option<DateTime<Utc>>,
    /// Days since first_seen_at (convenience field for reputation stage).
    pub first_seen_days: u32,
}

impl PublisherStats {
    /// Deterministic account age in whole days relative to `reference_time`.
    pub fn account_age_days_at(&self, reference_time: DateTime<Utc>) -> u32 {
        self.first_seen_at
            .map(|t| (reference_time - t).num_days().max(0) as u32)
            .unwrap_or(0)
    }
}

pub struct PublisherIndex {
    stats: HashMap<String, PublisherStats>,
    /// Reverse map: canonical package ID → publisher pubkey.
    /// Required for correct revocation attribution.
    canonical_to_pubkey: HashMap<String, String>,
}

impl Default for PublisherIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl PublisherIndex {
    pub fn new() -> Self {
        Self {
            stats: HashMap::new(),
            canonical_to_pubkey: HashMap::new(),
        }
    }

    pub fn from_parts(
        stats: HashMap<String, PublisherStats>,
        canonical_to_pubkey: HashMap<String, String>,
    ) -> Self {
        Self {
            stats,
            canonical_to_pubkey,
        }
    }

    pub fn stats_entries(&self) -> impl Iterator<Item = (&String, &PublisherStats)> {
        self.stats.iter()
    }

    pub fn canonical_mappings(&self) -> impl Iterator<Item = (&String, &String)> {
        self.canonical_to_pubkey.iter()
    }

    /// Rebuild the index by replaying every block from the chain store.
    pub fn rebuild_from_chain<'a>(&mut self, blocks: impl Iterator<Item = &'a Block>) {
        self.stats.clear();
        self.canonical_to_pubkey.clear();
        for block in blocks {
            self.apply_block(block);
        }
        tracing::info!(
            "Publisher index built: {} publishers, {} package mappings",
            self.stats.len(),
            self.canonical_to_pubkey.len(),
        );
    }

    /// Apply a single newly-arrived block to the index.
    pub fn apply_block(&mut self, block: &Block) {
        for tx in &block.transactions {
            self.apply_tx(tx, block.header.timestamp);
        }
    }

    fn apply_tx(&mut self, tx: &Transaction, timestamp: DateTime<Utc>) {
        match tx {
            Transaction::Publish(record) | Transaction::PublishAuthorizedV1 { record, .. } => {
                let pubkey = record.publisher_pubkey.clone();
                let canonical = record.id.canonical();

                // Record the canonical → pubkey mapping for future revocations.
                self.canonical_to_pubkey.insert(canonical, pubkey.clone());

                let entry = self
                    .stats
                    .entry(pubkey.clone())
                    .or_insert_with(|| PublisherStats {
                        pubkey: pubkey.clone(),
                        ..Default::default()
                    });

                entry.total_packages += 1;
                entry.verified_count += 1; // publish tx means it was verified
                if entry.first_seen_at.is_none() {
                    entry.first_seen_at = Some(timestamp);
                }
                entry.first_seen_days = entry
                    .first_seen_at
                    .map(|t| (Utc::now() - t).num_days().max(0) as u32)
                    .unwrap_or(0);
            }

            Transaction::Revoke {
                package_canonical, ..
            } => {
                self.apply_revocation(package_canonical);
            }
            Transaction::RevokeV2 { request, .. } => {
                self.apply_revocation(&request.package_canonical);
            }

            Transaction::Slash {
                validator_id,
                amount,
                ..
            } => {
                // Slashes reduce effective stake. Map validator_id to publisher.
                if let Some(stats) = self.stats.get_mut(validator_id) {
                    stats.stake_wei = stats.stake_wei.saturating_sub(u128::from(*amount));
                }
            }

            Transaction::RotatePublisherKey {
                canonical_prefix,
                old_pubkey,
                new_pubkey,
                ..
            } => {
                // Update canonical → pubkey reverse mappings.
                let keys_to_update: Vec<String> = self
                    .canonical_to_pubkey
                    .iter()
                    .filter(|(canonical, pubkey)| {
                        canonical.starts_with(canonical_prefix) && *pubkey == old_pubkey
                    })
                    .map(|(canonical, _)| canonical.clone())
                    .collect();
                for canonical in keys_to_update {
                    self.canonical_to_pubkey
                        .insert(canonical, new_pubkey.clone());
                }
                // Migrate aggregated stats to the new pubkey.
                if let Some(mut stats) = self.stats.remove(old_pubkey) {
                    stats.pubkey = new_pubkey.clone();
                    self.stats.insert(new_pubkey.clone(), stats);
                }
            }

            _ => {} // ValidatorJoin / ValidatorLeave don't affect publisher index.
        }
    }

    pub fn get(&self, pubkey: &str) -> Option<&PublisherStats> {
        self.stats.get(pubkey)
    }

    pub fn publisher_count(&self) -> usize {
        self.stats.len()
    }

    pub fn all_stats(&self) -> Vec<&PublisherStats> {
        self.stats.values().collect()
    }

    fn apply_revocation(&mut self, package_canonical: &str) {
        if let Some(pubkey) = self.canonical_to_pubkey.get(package_canonical).cloned() {
            if let Some(stats) = self.stats.get_mut(&pubkey) {
                stats.verified_count = stats.verified_count.saturating_sub(1);
                stats.revoked_count += 1;
                tracing::info!(
                    "Publisher {} penalised: revocation of {}",
                    common::sanitize_for_terminal(&pubkey, 16),
                    common::sanitize_for_terminal(package_canonical, 128),
                );
            }
        } else {
            tracing::warn!(
                "Revocation for '{}' has no known publisher in index",
                common::sanitize_for_terminal(package_canonical, 128),
            );
        }
    }
}
