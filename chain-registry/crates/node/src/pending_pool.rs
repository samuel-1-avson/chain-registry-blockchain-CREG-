// crates/node/src/pending_pool.rs
// Pending pool for packages submitted but not yet finalized through PBFT.
// Persisted to `<data_dir>/pending_pool.json` so restarts do not drop submissions.

use chrono::{DateTime, Duration, Utc};
use common::PublishRequest;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub struct PendingEntry {
    pub request: PublishRequest,
    pub received_at: DateTime<Utc>,
    /// How many times the validator pipeline has attempted this package.
    pub attempt_count: u32,
    /// Set to true once the validator pipeline has picked this up.
    pub in_progress: bool,
    /// Set by [`PendingPool::retry_later`]: do not pick this up before then.
    /// Not persisted, so a restart retries at once.
    pub retry_at: Option<DateTime<Utc>>,
    /// Set by [`PendingPool::mark_overdue`]. Not persisted, a restart opens a
    /// new vote round.
    pub overdue: bool,

    // === HYBRID ANALYSIS COMMITTEE (mandatory + voluntary support) ===
    /// Populated at admission. Contains the deterministically selected mandatory committee.
    pub analysis_committee: Option<common::AnalysisCommittee>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedEntry {
    request: PublishRequest,
    received_at: DateTime<Utc>,
    attempt_count: u32,
    in_progress: bool,
    #[serde(default)]
    analysis_committee: Option<common::AnalysisCommittee>,
}

/// Maximum number of queued packages retained in `PendingPool` (VNA-28).
pub const MAX_PENDING_ENTRIES: usize = 2_048;

pub struct PendingPool {
    entries: HashMap<String, PendingEntry>,
    path: Option<PathBuf>,
}

impl Default for PendingPool {
    fn default() -> Self {
        Self::new()
    }
}

impl PendingPool {
    /// In-memory pool (tests only).
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            path: None,
        }
    }

    /// Load from disk when present; new submissions are persisted after each mutation.
    pub fn open(data_dir: &Path) -> Self {
        let path = data_dir.join("pending_pool.json");
        let mut pool = Self {
            entries: HashMap::new(),
            path: Some(path.clone()),
        };

        if !path.exists() {
            return pool;
        }

        match std::fs::read_to_string(&path) {
            Ok(raw) => match serde_json::from_str::<HashMap<String, PersistedEntry>>(&raw) {
                Ok(map) => {
                    let count = map.len();
                    for (key, persisted) in map {
                        pool.entries.insert(
                            key,
                            PendingEntry {
                                request: persisted.request,
                                received_at: persisted.received_at,
                                attempt_count: persisted.attempt_count,
                                // Stuck in_progress entries become eligible again after restart.
                                in_progress: false,
                                retry_at: None,
                                overdue: false,
                                analysis_committee: persisted.analysis_committee,
                            },
                        );
                    }
                    tracing::info!(
                        "[PendingPool] Restored {} pending package(s) from {}",
                        count,
                        path.display()
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        "[PendingPool] Ignoring corrupt pending pool at {}: {}",
                        path.display(),
                        error
                    );
                }
            },
            Err(error) => {
                tracing::warn!(
                    "[PendingPool] Could not read pending pool at {}: {}",
                    path.display(),
                    error
                );
            }
        }

        pool
    }

    fn persist_result(&self) -> anyhow::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };

        let snapshot: HashMap<String, PersistedEntry> = self
            .entries
            .iter()
            .map(|(key, entry)| {
                (
                    key.clone(),
                    PersistedEntry {
                        request: entry.request.clone(),
                        received_at: entry.received_at,
                        attempt_count: entry.attempt_count,
                        in_progress: entry.in_progress,
                        analysis_committee: entry.analysis_committee.clone(),
                    },
                )
            })
            .collect();

        let encoded = serde_json::to_string_pretty(&snapshot)?;

        let tmp = path.with_extension("json.tmp");
        use std::io::Write;
        let mut output = std::fs::File::create(&tmp)?;
        output.write_all(encoded.as_bytes())?;
        output.sync_all()?;
        drop(output);
        if let Err(error) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(error.into());
        }
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            std::fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    }

    fn persist(&self) {
        if let Err(error) = self.persist_result() {
            tracing::warn!("[PendingPool] Failed to persist pending pool: {}", error);
        }
    }

    /// Add a new submission.
    ///
    /// Returns `false` (and logs a warning) if it is a
    /// [duplicate](Self::is_duplicate) of a pending one.
    /// If the same canonical exists but with a *different* content hash
    /// (i.e. a resubmission with changed content), it replaces the old entry.
    pub fn insert(&mut self, request: PublishRequest) -> bool {
        match self.insert_durable(request) {
            Ok(inserted) => inserted,
            Err(error) => {
                tracing::warn!("[PendingPool] Durable insert failed: {}", error);
                false
            }
        }
    }

    pub fn insert_durable(&mut self, request: PublishRequest) -> anyhow::Result<bool> {
        let key = request.id.canonical();

        if self.is_duplicate(&request) {
            tracing::warn!(
                "[PendingPool] Duplicate submission ignored for {} (same content hash)",
                key
            );
            return Ok(false);
        }
        if self.entries.contains_key(&key) {
            tracing::info!(
                "[PendingPool] Replacing pending entry for {} (new content hash or authorization)",
                key
            );
        } else if self.entries.len() >= MAX_PENDING_ENTRIES {
            anyhow::bail!("pending pool is at capacity ({})", MAX_PENDING_ENTRIES);
        }

        tracing::info!("[PendingPool] Inserting package: {}", key);
        let previous = self.entries.insert(
            key.clone(),
            PendingEntry {
                request,
                received_at: Utc::now(),
                attempt_count: 0,
                in_progress: false,
                retry_at: None,
                overdue: false,
                analysis_committee: None, // set later by admission or first processor
            },
        );
        if let Err(error) = self.persist_result() {
            match previous {
                Some(previous) => {
                    self.entries.insert(key, previous);
                }
                None => {
                    self.entries.remove(&key);
                }
            }
            return Err(error);
        }
        Ok(true)
    }

    /// Attach or update the analysis committee for a package (called at admission or first processing).
    pub fn set_analysis_committee(
        &mut self,
        canonical: &str,
        committee: common::AnalysisCommittee,
    ) {
        if let Some(entry) = self.entries.get_mut(canonical) {
            entry.analysis_committee = Some(committee);
            self.persist();
        }
    }

    pub fn set_analysis_committee_durable(
        &mut self,
        canonical: &str,
        committee: common::AnalysisCommittee,
    ) -> anyhow::Result<()> {
        let previous = self
            .entries
            .get(canonical)
            .and_then(|entry| entry.analysis_committee.clone());
        let Some(entry) = self.entries.get_mut(canonical) else {
            anyhow::bail!("pending package disappeared before committee persistence");
        };
        entry.analysis_committee = Some(committee);
        if let Err(error) = self.persist_result() {
            if let Some(entry) = self.entries.get_mut(canonical) {
                entry.analysis_committee = previous;
            }
            return Err(error);
        }
        Ok(())
    }

    pub fn update_effective_committee_size(&mut self, canonical: &str, new_effective_size: u32) {
        if let Some(entry) = self.entries.get_mut(canonical) {
            if let Some(committee) = entry.analysis_committee.as_mut() {
                if committee.effective_size != new_effective_size {
                    committee.effective_size = new_effective_size;
                    self.persist();
                }
            }
        }
    }

    pub fn get_committee(&self, canonical: &str) -> Option<&common::AnalysisCommittee> {
        self.entries
            .get(canonical)
            .and_then(|e| e.analysis_committee.as_ref())
    }

    /// Whether the same content is already pending. A package past its vote
    /// limit may be submitted again with a later authorization: votes are
    /// bound to the authorization, so those of validators that dropped the
    /// package and got the new one do not add up with the old ones.
    pub fn is_duplicate(&self, request: &PublishRequest) -> bool {
        self.entries
            .get(&request.id.canonical())
            .is_some_and(|entry| {
                let pending = &entry.request;
                let renewed = request.publisher_expires_at > pending.publisher_expires_at;
                pending.content_hash == request.content_hash && !(entry.overdue && renewed)
            })
    }

    pub fn contains(&self, canonical: &str) -> bool {
        self.entries.contains_key(canonical)
    }

    pub fn get(&self, canonical: &str) -> Option<&PendingEntry> {
        self.entries.get(canonical)
    }

    /// Return the Ed25519 publisher key that currently controls a package
    /// namespace in the pending pool, if any.  Namespace ownership is a
    /// package-level property, not a per-version race; admission uses this
    /// helper before accepting a first version that has not reached the
    /// canonical chain yet.
    pub fn publisher_for_prefix(&self, prefix: &str) -> Option<String> {
        self.entries
            .values()
            .filter(|entry| entry.request.id.canonical().starts_with(prefix))
            .map(|entry| entry.request.publisher_pubkey.clone())
            .find(|publisher| !publisher.trim().is_empty())
    }

    /// Remove a package from the pool (after it's been verified or rejected).
    pub fn remove(&mut self, canonical: &str) -> Option<PendingEntry> {
        match self.remove_durable(canonical) {
            Ok(removed) => removed,
            Err(error) => {
                tracing::warn!(
                    "[PendingPool] Durable removal failed for {}: {}",
                    canonical,
                    error
                );
                None
            }
        }
    }

    /// Persist retirement before reporting success; keep the in-memory entry
    /// available for retry if storage fails.
    pub fn remove_durable(&mut self, canonical: &str) -> anyhow::Result<Option<PendingEntry>> {
        let removed = self.entries.remove(canonical);
        if let Some(entry) = removed.as_ref() {
            if let Err(error) = self.persist_result() {
                self.entries.insert(canonical.to_owned(), entry.clone());
                return Err(error);
            }
        }
        Ok(removed)
    }

    /// Keep a package whose validation could not run and offer it again after
    /// `delay`. Returns the attempts used so far, or `None` when the package is
    /// gone or has used all `max_attempts`.
    pub fn retry_later(
        &mut self,
        canonical: &str,
        max_attempts: u32,
        delay: Duration,
    ) -> Option<u32> {
        let entry = self
            .entries
            .get_mut(canonical)
            .filter(|entry| entry.attempt_count < max_attempts)?;
        entry.in_progress = false;
        entry.retry_at = Some(Utc::now() + delay);
        let attempts = entry.attempt_count;
        self.persist();
        Some(attempts)
    }

    /// The package's vote round has passed its time limit.
    pub fn mark_overdue(&mut self, canonical: &str) {
        if let Some(entry) = self.entries.get_mut(canonical) {
            entry.overdue = true;
        }
    }

    /// Other packages that validators may still have to check. An overdue one
    /// only waits for votes.
    pub fn others_to_check(&self, canonical: &str) -> usize {
        self.entries
            .iter()
            .filter(|(other, entry)| *other != canonical && !entry.overdue)
            .count()
    }

    /// Returns entries ready for validation (not in progress, or stuck > 5 min)
    /// that are not waiting for a retry. An entry that `is_running` is not
    /// stuck, however old it is.
    pub fn ready_for_validation(
        &mut self,
        is_running: impl Fn(&str) -> bool,
    ) -> Vec<PublishRequest> {
        let now = Utc::now();
        let cutoff = now - Duration::minutes(5);
        let eligible: Vec<_> = self
            .entries
            .iter_mut()
            .filter(|(canonical, _)| !is_running(canonical))
            .map(|(_, entry)| entry)
            .filter(|e| !e.in_progress || e.received_at < cutoff)
            .filter(|e| e.retry_at.is_none_or(|at| at <= now))
            .collect();

        if !eligible.is_empty() {
            tracing::info!(
                "[PendingPool] Found {} eligible packages for validation",
                eligible.len()
            );
        }

        let requests: Vec<PublishRequest> = eligible
            .into_iter()
            .map(|e| {
                e.in_progress = true;
                e.retry_at = None;
                e.attempt_count += 1;
                e.request.clone()
            })
            .collect();

        if !requests.is_empty() {
            self.persist();
        }

        requests
    }

    /// Make an entry look older than it is.
    #[cfg(test)]
    pub(crate) fn backdate(&mut self, canonical: &str, age: Duration) {
        self.entries.get_mut(canonical).unwrap().received_at = Utc::now() - age;
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn all_canonicals(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::package::{PackageId, PackageManifest};
    use tempfile::tempdir;

    fn sample_request(name: &str, hash: &str) -> PublishRequest {
        PublishRequest {
            id: PackageId::new("npm", name, "1.0.0"),
            content_hash: hash.into(),
            ipfs_cid: "QmTest".into(),
            publisher_address: "0x38371A715Bd36142766EB026e61de061b45C9b00".into(),
            publisher_pubkey: "0437e4adac481519cd6ae66907294c40cfcbf0bdeadd47806f6233be4bd5f82d"
                .into(),
            signature: "sig".into(),
            manifest: PackageManifest::default(),
            submitted_at: Utc::now(),
            shielded: false,
            key_bundle: None,
            pgp_signature: None,
            pgp_public_key: None,
            threshold: 0,
            publisher_pubkeys: vec![],
            signatures: vec![],
            ..Default::default()
        }
    }

    #[test]
    fn open_persists_and_reloads_after_restart() {
        let dir = tempdir().unwrap();
        let canonical = "npm:pkg@1.0.0";

        {
            let mut pool = PendingPool::open(dir.path());
            assert!(pool.insert(sample_request("pkg", "hash-a")));
            assert_eq!(pool.len(), 1);
        }

        let pool = PendingPool::open(dir.path());
        assert!(pool.contains(canonical));
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn only_an_overdue_package_accepts_a_later_authorization() {
        let request = |expires_at| PublishRequest {
            publisher_expires_at: expires_at,
            ..sample_request("pkg", "hash-a")
        };
        let mut pool = PendingPool::new();
        assert!(pool.insert(request(100)));
        assert!(!pool.insert(request(200)), "still in its vote round");

        pool.mark_overdue("npm:pkg@1.0.0");
        assert!(!pool.insert(request(100)), "the same request");
        assert!(!pool.insert(request(99)), "an older request");
        assert!(pool.insert(request(200)));
        assert!(!pool.insert(request(300)), "a new vote round");
    }

    /// The time limit of a round counts these packages, and half of it delays
    /// the larger committee. One that only waits for votes must not add to it.
    #[test]
    fn an_overdue_package_is_not_counted_as_still_to_check() {
        let mut pool = PendingPool::new();
        for name in ["a", "b", "c"] {
            pool.insert(sample_request(name, "hash-a"));
        }
        assert_eq!(pool.others_to_check("npm:a@1.0.0"), 2);
        pool.mark_overdue("npm:b@1.0.0");
        assert_eq!(pool.others_to_check("npm:a@1.0.0"), 1);
        assert_eq!(pool.others_to_check("npm:b@1.0.0"), 2);

        pool.insert(sample_request("b", "hash-b"));
        assert_eq!(pool.others_to_check("npm:a@1.0.0"), 2, "other content");
    }

    #[test]
    fn retry_later_waits_and_gives_up_after_the_last_attempt() {
        let canonical = "npm:pkg@1.0.0";
        let mut pool = PendingPool::new();
        pool.insert(sample_request("pkg", "hash-a"));

        assert_eq!(pool.ready_for_validation(|_| false).len(), 1);
        assert_eq!(
            pool.retry_later(canonical, 2, Duration::minutes(1)),
            Some(1)
        );
        assert!(pool.contains(canonical));
        assert!(
            pool.ready_for_validation(|_| false).is_empty(),
            "retry is not due"
        );

        // An entry older than the stuck-entry cutoff must still wait.
        pool.backdate(canonical, Duration::minutes(10));
        assert!(
            pool.ready_for_validation(|_| false).is_empty(),
            "retry is not due"
        );

        pool.entries.get_mut(canonical).unwrap().retry_at = Some(Utc::now());
        assert_eq!(pool.ready_for_validation(|_| false).len(), 1);
        assert_eq!(pool.retry_later(canonical, 2, Duration::minutes(1)), None);
        assert_eq!(
            pool.retry_later("npm:gone@1.0.0", 2, Duration::zero()),
            None
        );
    }

    /// A task that died without cleaning up leaves its entry in progress.
    #[test]
    fn an_old_entry_in_progress_is_offered_again_only_when_nothing_runs_it() {
        let canonical = "npm:pkg@1.0.0";
        let mut pool = PendingPool::new();
        pool.insert(sample_request("pkg", "hash-a"));
        assert_eq!(pool.ready_for_validation(|_| false).len(), 1);
        assert!(pool.ready_for_validation(|_| false).is_empty(), "too young");

        pool.backdate(canonical, Duration::minutes(10));
        assert!(pool.ready_for_validation(|key| key == canonical).is_empty());
        assert_eq!(pool.get(canonical).unwrap().attempt_count, 1);
        assert_eq!(pool.ready_for_validation(|_| false).len(), 1);
    }

    #[test]
    fn remove_clears_persisted_entry() {
        let dir = tempdir().unwrap();
        let canonical = "npm:pkg@1.0.0";

        let mut pool = PendingPool::open(dir.path());
        pool.insert(sample_request("pkg", "hash-a"));
        pool.remove(canonical);

        let pool = PendingPool::open(dir.path());
        assert!(!pool.contains(canonical));
    }
}
