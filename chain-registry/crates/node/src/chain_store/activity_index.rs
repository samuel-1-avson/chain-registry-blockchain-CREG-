//! Lookup index behind the public transaction, address, validator and search
//! endpoints (LO-30).
//!
//! It covers the whole canonical chain, so these endpoints neither read
//! hundreds of blocks per request nor lose sight of older ones. It is not
//! consensus state. Its rows live in the package-status column family: each
//! block's rows are committed with the block, and the rebuild after a reorg
//! or an upgrade clears and replays them.

use super::{ChainStore, CF_BLOCKS_BY_HEIGHT, CF_PACKAGES, CF_PACKAGE_STATUS};
use anyhow::{Context, Result};
use common::{Block, Transaction};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// Every key of this index starts with `INDEX_START` and sorts below
/// `INDEX_END`.
pub(super) const INDEX_START: &[u8] = b"a\0";
pub(super) const INDEX_END: &[u8] = b"a\x01";
/// `<height, be64><block hash>` of the last block in the index.
const TIP_KEY: &[u8] = b"a\0m";
/// Transaction subject -> `<height, be64><transaction index, be32>`.
const TRANSACTION: u8 = b't';
/// Address and `<newest height first><transaction index>` -> [`ActivityEvent`].
const ACTIVITY: u8 = b'e';
/// Proposer and `<newest height first>` -> [`ActivityEvent`].
const PROPOSAL: u8 = b'p';
/// Number of `ACTIVITY` or `PROPOSAL` rows of one subject.
const ACTIVITY_COUNT: u8 = b'c';
const PROPOSAL_COUNT: u8 = b'd';
/// `<word start of a package id>\0<package id>` -> package id.
const PACKAGE_WORD: u8 = b'n';

const MAX_WORD_CHARS: usize = 64;
const MAX_WORDS_PER_PACKAGE: usize = 8;
/// Rows one package search reads at most, first from the word index and then
/// from the package ids.
const MAX_ROWS_PER_SEARCH: usize = 1_000;

/// One line of an address's history.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ActivityEvent {
    pub block_height: u64,
    pub block_hash: String,
    pub tx_index: usize,
    pub kind: String,
    pub canonical: Option<String>,
    pub timestamp: String,
}

/// Whose rows to read: the address, node ids and keys that one validator or
/// account goes by in transactions and as a block proposer.
#[derive(Debug, Clone)]
pub struct ActivitySubject {
    names: Vec<String>,
}

impl ActivitySubject {
    pub fn new<'a>(names: impl IntoIterator<Item = &'a str>) -> Self {
        let mut distinct = Vec::new();
        for name in names {
            let name = name.to_ascii_lowercase();
            if !name.is_empty() && !distinct.contains(&name) {
                distinct.push(name);
            }
        }
        Self { names: distinct }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PackageMatches {
    /// Package ids whose name has a word starting with the query, then others
    /// that contain it.
    pub canonicals: Vec<String>,
    /// Set when more package ids may contain the query: the search found more
    /// than it was asked for, or used up its rows before it had checked them all.
    pub truncated: bool,
}

impl PackageMatches {
    fn add(&mut self, canonical: &str, query: &str) {
        if canonical.to_ascii_lowercase().contains(query)
            && !self.canonicals.iter().any(|known| known == canonical)
        {
            self.canonicals.push(canonical.to_string());
        }
    }
}

pub(crate) fn transaction_kind(tx: &Transaction) -> &'static str {
    match tx {
        Transaction::Publish(_) => "publish",
        Transaction::PublishAuthorizedV1 { .. } => "publish-authorized-v1",
        Transaction::Revoke { .. } => "revoke",
        Transaction::RevokeV2 { .. } => "revoke-v2",
        Transaction::Slash { .. } => "slash",
        Transaction::ValidatorJoin { .. } => "validator-join",
        Transaction::ValidatorLeave { .. } => "validator-leave",
        Transaction::RotatePublisherKey { .. } => "rotate-key",
        Transaction::NamespaceLifecycle(_) => "namespace-lifecycle",
        Transaction::NamespaceLifecycleV2(_) => "namespace-lifecycle-v2",
        Transaction::QuarantineV1 { .. } => "quarantine-v1",
        Transaction::QuarantineResolutionV1 { .. } => "quarantine-resolution-v1",
    }
}

/// The package or namespace a transaction is about.
fn transaction_canonical(tx: &Transaction) -> Option<String> {
    match tx {
        Transaction::Publish(record)
        | Transaction::PublishAuthorizedV1 { record, .. }
        | Transaction::QuarantineV1 { record, .. } => Some(record.id.canonical()),
        Transaction::QuarantineResolutionV1 {
            package_canonical, ..
        }
        | Transaction::Revoke {
            package_canonical, ..
        } => Some(package_canonical.clone()),
        Transaction::RevokeV2 { request, .. } => Some(request.package_canonical.clone()),
        Transaction::RotatePublisherKey {
            canonical_prefix, ..
        } => Some(canonical_prefix.clone()),
        Transaction::NamespaceLifecycle(event) => Some(event.namespace.clone()),
        Transaction::NamespaceLifecycleV2(event) => Some(event.namespace.clone()),
        Transaction::Slash { .. }
        | Transaction::ValidatorJoin { .. }
        | Transaction::ValidatorLeave { .. } => None,
    }
}

/// What `GET /v1/transactions/{canonical}` finds a transaction by.
fn transaction_subject(tx: &Transaction) -> Option<String> {
    match tx {
        Transaction::Slash { validator_id, .. }
        | Transaction::ValidatorJoin { validator_id, .. }
        | Transaction::ValidatorLeave { validator_id } => Some(validator_id.clone()),
        other => transaction_canonical(other),
    }
}

/// The address, key or validator id a transaction counts as activity of.
/// Publications and ownership events of the first generation name Ed25519
/// keys only and are not listed.
fn transaction_actor(tx: &Transaction) -> Option<&str> {
    match tx {
        Transaction::Revoke { revoked_by, .. } => Some(revoked_by),
        Transaction::RevokeV2 { request, .. } => Some(&request.revoker_pubkey),
        Transaction::Slash { validator_id, .. }
        | Transaction::ValidatorJoin { validator_id, .. }
        | Transaction::ValidatorLeave { validator_id } => Some(validator_id),
        Transaction::PublishAuthorizedV1 { authorization, .. } => {
            Some(&authorization.publisher_address)
        }
        Transaction::NamespaceLifecycleV2(event) => Some(&event.next_controller_evm_address),
        _ => None,
    }
}

/// `INDEX_START <kind> <SHA-256 of subject>`: fixed length, so no subject can
/// run into another one's rows.
fn subject_key(kind: u8, subject: &str) -> Vec<u8> {
    [
        INDEX_START,
        &[kind],
        &Sha256::digest(subject.as_bytes())[..],
    ]
    .concat()
}

/// Newest block first, then transactions in block order.
fn event_key(kind: u8, subject: &str, height: u64, tx_index: u32) -> Vec<u8> {
    let mut key = subject_key(kind, subject);
    key.extend_from_slice(&(!height).to_be_bytes());
    key.extend_from_slice(&tx_index.to_be_bytes());
    key
}

/// `query` as it is stored in and looked up from the word rows.
fn word(query: &str) -> String {
    query.chars().take(MAX_WORD_CHARS).collect()
}

fn word_key(word: &str) -> Vec<u8> {
    [INDEX_START, &[PACKAGE_WORD], word.as_bytes()].concat()
}

/// The lower-case package id from each point where a word starts, without the
/// version.
fn package_words(canonical: &str) -> Vec<String> {
    let lower = canonical.to_ascii_lowercase();
    let name = lower
        .rsplit_once('@')
        .map_or(lower.as_str(), |(name, _)| name);
    let mut inside_word = false;
    let mut words = Vec::new();
    for (start, c) in name.char_indices() {
        if start == 0 || (c.is_alphanumeric() && !inside_word) {
            words.push(word(&name[start..]));
            if words.len() == MAX_WORDS_PER_PACKAGE {
                break;
            }
        }
        inside_word = c.is_alphanumeric();
    }
    words
}

fn be64(bytes: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(bytes.try_into().ok()?))
}

impl ChainStore {
    /// Canonical block hash at `height`, without reading the block.
    pub fn block_hash_at(&self, height: u64) -> Result<Option<String>> {
        let cf = self
            .db
            .cf_handle(CF_BLOCKS_BY_HEIGHT)
            .context("cf blocks_by_height")?;
        self.db
            .get_cf(&cf, height.to_be_bytes())?
            .map(|hash| String::from_utf8(hash).context("block hash is not UTF-8"))
            .transpose()
    }

    /// Height and hash of the last indexed block, even if it was abandoned.
    fn activity_index_tip(&self) -> Result<Option<(u64, String)>> {
        let Some(cf) = self.db.cf_handle(CF_PACKAGE_STATUS) else {
            return Ok(None);
        };
        Ok(self.db.get_cf(&cf, TIP_KEY)?.and_then(|bytes| {
            let (height, hash) = bytes.split_at_checked(8)?;
            Some((be64(height)?, String::from_utf8(hash.to_vec()).ok()?))
        }))
    }

    /// Height the lookup index is complete to. `None` when there is no index
    /// for the canonical chain: a store that predates it, or one that was
    /// rolled back and not rebuilt yet.
    pub fn activity_index_height(&self) -> Result<Option<u64>> {
        match self.activity_index_tip()? {
            Some((height, hash)) if self.block_hash_at(height)?.as_deref() == Some(&hash) => {
                Ok(Some(height))
            }
            _ => Ok(None),
        }
    }

    /// Stage the rows of `block`. Does nothing unless the block continues the
    /// index: replaying an indexed block must not count it twice.
    pub(super) fn stage_activity(
        &self,
        batch: &mut rocksdb::WriteBatch,
        block: &Block,
        hash: &str,
    ) -> Result<()> {
        let height = block.header.height;
        let continues = match self.activity_index_tip()? {
            None => height == 0,
            Some((tip, tip_hash)) => {
                tip.checked_add(1) == Some(height) && tip_hash == block.header.prev_hash
            }
        };
        if !continues {
            return Ok(());
        }
        let cf = self
            .db
            .cf_handle(CF_PACKAGE_STATUS)
            .context("cf package_status")?;
        let event = |tx_index, kind: &str, canonical| ActivityEvent {
            block_height: height,
            block_hash: hash.to_string(),
            tx_index,
            kind: kind.to_string(),
            canonical,
            timestamp: block.header.timestamp.to_rfc3339(),
        };

        let mut added: HashMap<Vec<u8>, u64> = HashMap::new();
        let proposer = block.header.proposer_id.to_ascii_lowercase();
        batch.put_cf(
            &cf,
            event_key(PROPOSAL, &proposer, height, 0),
            serde_json::to_vec(&event(0, "propose", None))?,
        );
        added.insert(subject_key(PROPOSAL_COUNT, &proposer), 1);

        for (tx_index, tx) in block.transactions.iter().enumerate() {
            let position = u32::try_from(tx_index).context("too many transactions in a block")?;
            // The last transaction about a subject wins.
            if let Some(subject) = transaction_subject(tx) {
                let value = [&height.to_be_bytes()[..], &position.to_be_bytes()[..]].concat();
                batch.put_cf(&cf, subject_key(TRANSACTION, &subject), value);
            }
            if let Some(actor) = transaction_actor(tx) {
                let actor = actor.to_ascii_lowercase();
                batch.put_cf(
                    &cf,
                    event_key(ACTIVITY, &actor, height, position),
                    serde_json::to_vec(&event(
                        tx_index,
                        transaction_kind(tx),
                        transaction_canonical(tx),
                    ))?,
                );
                *added
                    .entry(subject_key(ACTIVITY_COUNT, &actor))
                    .or_default() += 1;
            }
            if let Some(record) = tx.published_record() {
                let canonical = record.id.canonical();
                for word in package_words(&canonical) {
                    let key = [&word_key(&word), &b"\0"[..], canonical.as_bytes()].concat();
                    batch.put_cf(&cf, key, canonical.as_bytes());
                }
            }
        }
        for (key, added) in added {
            let count = self.stored_count(&key)?.saturating_add(added);
            batch.put_cf(&cf, key, count.to_be_bytes());
        }
        batch.put_cf(
            &cf,
            TIP_KEY,
            [&height.to_be_bytes()[..], hash.as_bytes()].concat(),
        );
        Ok(())
    }

    fn stored_count(&self, key: &[u8]) -> Result<u64> {
        let cf = self
            .db
            .cf_handle(CF_PACKAGE_STATUS)
            .context("cf package_status")?;
        Ok(self
            .db
            .get_cf(&cf, key)?
            .and_then(|bytes| be64(&bytes))
            .unwrap_or(0))
    }

    /// The latest transaction about a package, namespace or validator id, and
    /// the block it is in.
    pub fn latest_transaction_about(&self, subject: &str) -> Result<Option<(Block, Transaction)>> {
        let cf = self
            .db
            .cf_handle(CF_PACKAGE_STATUS)
            .context("cf package_status")?;
        let Some(row) = self.db.get_cf(&cf, subject_key(TRANSACTION, subject))? else {
            return Ok(None);
        };
        let (height, index) = row
            .split_at_checked(8)
            .and_then(|(height, index)| {
                let index = u32::from_be_bytes(index.try_into().ok()?);
                Some((be64(height)?, index as usize))
            })
            .context("decode transaction row")?;
        let block = self
            .get_block_by_height(height)?
            .with_context(|| format!("block {height} is missing"))?;
        let transaction = block
            .transactions
            .get(index)
            .with_context(|| format!("block {height} has no transaction {index}"))?
            .clone();
        Ok(Some((block, transaction)))
    }

    /// Pass the values of the rows whose key starts with `prefix` to `visit`,
    /// in key order, until it returns false.
    fn visit_rows(
        &self,
        prefix: &[u8],
        mut visit: impl FnMut(&[u8]) -> Result<bool>,
    ) -> Result<()> {
        let cf = self
            .db
            .cf_handle(CF_PACKAGE_STATUS)
            .context("cf package_status")?;
        let mode = rocksdb::IteratorMode::From(prefix, rocksdb::Direction::Forward);
        for item in self.db.iterator_cf(&cf, mode) {
            let (key, value) = item?;
            if !key.starts_with(prefix) || !visit(&value)? {
                break;
            }
        }
        Ok(())
    }

    fn events(
        &self,
        kind: u8,
        name: &str,
        from_height: u64,
        limit: usize,
    ) -> Result<Vec<ActivityEvent>> {
        let mut events = Vec::new();
        if limit == 0 {
            return Ok(events);
        }
        self.visit_rows(&subject_key(kind, name), |value| {
            let event: ActivityEvent =
                serde_json::from_slice(value).context("decode activity row")?;
            if event.block_height < from_height {
                return Ok(false);
            }
            events.push(event);
            Ok(events.len() < limit)
        })?;
        Ok(events)
    }

    /// The newest `limit` rows of `kinds` under any name of `subject`, at or
    /// above `from_height`: newest block first, its proposal before its
    /// transactions.
    fn events_of(
        &self,
        kinds: &[u8],
        subject: &ActivitySubject,
        from_height: u64,
        limit: usize,
    ) -> Result<Vec<ActivityEvent>> {
        let mut events = Vec::new();
        for name in &subject.names {
            for kind in kinds {
                events.extend(self.events(*kind, name, from_height, limit)?);
            }
        }
        events.sort_by_key(|event| {
            let transaction = event.kind != "propose";
            (
                std::cmp::Reverse(event.block_height),
                transaction,
                event.tx_index,
            )
        });
        events.truncate(limit);
        Ok(events)
    }

    /// The newest `limit` proposals and transactions of `subject` at or above
    /// `from_height`.
    pub fn activity_of(
        &self,
        subject: &ActivitySubject,
        from_height: u64,
        limit: usize,
    ) -> Result<Vec<ActivityEvent>> {
        self.events_of(&[PROPOSAL, ACTIVITY], subject, from_height, limit)
    }

    /// How many blocks `subject` proposed and how many transactions it has.
    pub fn activity_counts(&self, subject: &ActivitySubject) -> Result<(u64, u64)> {
        let (mut proposals, mut transactions) = (0u64, 0u64);
        for name in &subject.names {
            let proposed = self.stored_count(&subject_key(PROPOSAL_COUNT, name))?;
            proposals = proposals.saturating_add(proposed);
            let listed = self.stored_count(&subject_key(ACTIVITY_COUNT, name))?;
            transactions = transactions.saturating_add(listed);
        }
        Ok((proposals, transactions))
    }

    /// The newest `limit` blocks proposed by `subject`.
    pub fn latest_blocks_proposed_by(
        &self,
        subject: &ActivitySubject,
        limit: usize,
    ) -> Result<Vec<Block>> {
        self.events_of(&[PROPOSAL], subject, 0, limit)?
            .into_iter()
            .map(|event| {
                self.get_block_by_height(event.block_height)?
                    .with_context(|| format!("block {} is missing", event.block_height))
            })
            .collect()
    }

    /// Up to `limit` package ids that contain `query`, ignoring case.
    pub fn search_packages(&self, query: &str, limit: usize) -> Result<PackageMatches> {
        let query = query.to_ascii_lowercase();
        let mut found = PackageMatches::default();
        if query.is_empty() || limit == 0 {
            return Ok(found);
        }
        // One more than asked for shows that the list is not complete.
        let wanted = limit.saturating_add(1);
        let mut rows = 0;
        self.visit_rows(&word_key(&word(&query)), |value| {
            let canonical = std::str::from_utf8(value).context("package id is not UTF-8")?;
            found.add(canonical, &query);
            rows += 1;
            Ok(found.canonicals.len() < wanted && rows < MAX_ROWS_PER_SEARCH)
        })?;

        // Matches inside a word are not indexed: look through the ids
        // themselves, as far as the row budget goes.
        let cf = self.db.cf_handle(CF_PACKAGES).context("cf packages")?;
        let mut ids = self.db.raw_iterator_cf(&cf);
        ids.seek_to_first();
        while found.canonicals.len() < wanted {
            let Some(id) = ids.key() else { break };
            if rows >= MAX_ROWS_PER_SEARCH {
                found.truncated = true;
                break;
            }
            found.add(&String::from_utf8_lossy(id), &query);
            rows += 1;
            ids.next();
        }
        ids.status().context("read package ids")?;
        if found.canonicals.len() > limit {
            found.canonicals.truncate(limit);
            found.truncated = true;
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_words_start_at_every_word_of_the_name() {
        assert_eq!(
            package_words("npm:@Scope/left-pad@1.0.0"),
            ["npm:@scope/left-pad", "scope/left-pad", "left-pad", "pad"]
        );
        assert_eq!(package_words("pypi:a@1"), ["pypi:a", "a"]);
        let many = format!("npm:{}@1.0.0", "x-".repeat(200));
        let words = package_words(&many);
        assert_eq!(words.len(), MAX_WORDS_PER_PACKAGE);
        assert!(words.iter().all(|w| w.chars().count() <= MAX_WORD_CHARS));
    }

    #[test]
    fn an_address_is_looked_up_once_per_distinct_name() {
        let subject = ActivitySubject::new(["0xAA", "Node-1", "AB"]);
        assert_eq!(subject.names, ["0xaa", "node-1", "ab"]);
        let subject = ActivitySubject::new(["Node-1", "node-1", "", "AB"]);
        assert_eq!(subject.names, ["node-1", "ab"]);
        assert_eq!(ActivitySubject::new(["0xAA"]).names, ["0xaa"]);
    }
}
