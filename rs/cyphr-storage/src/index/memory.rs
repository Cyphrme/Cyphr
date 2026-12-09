//! In-memory [`Indexer`] implementation for testing.

use std::collections::{BTreeSet, HashMap};
use std::sync::RwLock;

use cyphr::PrincipalGenesis;
use cyphr::revoke::Cutoff;
use cyphr::state::TaggedDigest;

use super::types::*;
use super::{
    DeriveToken, Indexer, IndexerError, IndexerWrite, check_replacement, digest_entries, earlier,
    merge_holder,
};
use crate::blob::Blake3Hash;

/// Internal state for the memory indexer.
#[derive(Debug, Default)]
struct MemoryState {
    /// Principal summaries keyed by principal_id.
    principals: HashMap<PrincipalGenesis, PrincipalSummary>,
    /// Commit chains keyed by principal_id, ordered by sequence.
    commits: HashMap<PrincipalGenesis, Vec<CommitRef>>,
    /// Tip state keyed by principal_id.
    tips: HashMap<PrincipalGenesis, TipState>,
    /// Digest → entity reference lookup.
    digest_index: HashMap<String, Vec<EntityRef>>,
    /// The principals that introduced each key, by thumbprint.
    key_holders: HashMap<String, BTreeSet<PrincipalGenesis>>,
    /// Alias table: Principal Root variant → the principal id it names.
    /// Derived state; see [`Indexer::get_tip`] for the resolution rule.
    aliases: HashMap<PrincipalGenesis, PrincipalGenesis>,
    /// Principals whose PG is established (see [`Indexer::is_pg_established`]).
    established: std::collections::HashSet<PrincipalGenesis>,
    /// See [`IndexerWrite::set_quarantined`]; survives [`IndexerWrite::clear`].
    quarantined: Vec<(crate::blob::Blake3Hash, String)>,
    /// What each indexed commit wrote, by `(principal_id, sequence)`, so
    /// [`IndexerWrite::replace_chain_from`] can withdraw it.
    written: HashMap<(PrincipalGenesis, u64), Written>,
    /// Rival commits held beside each principal's chain.
    branches: HashMap<PrincipalGenesis, Vec<BranchRow>>,
    /// Each dead key's cutoff and the record that proves it, by thumbprint.
    deaths: HashMap<String, (Cutoff, Blake3Hash)>,
    /// Resync proofs held per principal.
    resyncs: HashMap<PrincipalGenesis, Vec<ResyncRow>>,
    /// Action manifests held per principal.
    actions: HashMap<PrincipalGenesis, std::collections::HashSet<Blake3Hash>>,
    /// Fork records held per principal.
    forks: HashMap<PrincipalGenesis, std::collections::HashSet<Blake3Hash>>,
    /// What each verifier URL is pinned to.
    pins: HashMap<String, PinRow>,
    /// How far each principal's chain was verified.
    positions: HashMap<PrincipalGenesis, PositionRow>,
}

/// The digest holders and PG aliases one indexed commit contributed.
#[derive(Debug)]
struct Written {
    entries: Vec<(String, EntityRef)>,
    pg: Vec<PrincipalGenesis>,
}

impl MemoryState {
    /// The stored principal id `id` names: itself if a principal is stored
    /// under it, else the principal its alias names, else `id` unchanged.
    fn canonical<'a>(&'a self, id: &'a PrincipalGenesis) -> &'a PrincipalGenesis {
        if self.tips.contains_key(id) {
            id
        } else {
            self.aliases.get(id).unwrap_or(id)
        }
    }
}

/// In-memory indexer backed by `HashMap`.
///
/// Thread-safe via `RwLock`. Suitable for tests and short-lived processes.
/// Implements the same [`Indexer`] trait as production backends.
pub struct MemoryIndexer {
    state: RwLock<MemoryState>,
}

impl MemoryIndexer {
    /// Create an empty in-memory indexer.
    pub fn new() -> Self {
        Self {
            state: RwLock::new(MemoryState::default()),
        }
    }
}

impl Default for MemoryIndexer {
    fn default() -> Self {
        Self::new()
    }
}

impl Indexer for MemoryIndexer {
    fn get_tip(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<Option<TipState>, IndexerError>> + Send {
        let principal_id = principal_id.clone();
        async move {
            let state = self
                .state
                .read()
                .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
            Ok(state.tips.get(state.canonical(&principal_id)).cloned())
        }
    }

    fn is_pg_established(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<bool, IndexerError>> + Send {
        let principal_id = principal_id.clone();
        async move {
            let state = self
                .state
                .read()
                .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
            Ok(state.established.contains(&principal_id))
        }
    }

    fn get_commit_chain(
        &self,
        principal_id: &PrincipalGenesis,
        from: Option<u64>,
        to: Option<u64>,
    ) -> impl std::future::Future<Output = Result<Vec<CommitRef>, IndexerError>> + Send {
        let principal_id = principal_id.clone();
        async move {
            let state = self
                .state
                .read()
                .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;

            let Some(commits) = state.commits.get(state.canonical(&principal_id)) else {
                return Ok(Vec::new());
            };

            let from_seq = from.unwrap_or(0);
            let to_seq = to.unwrap_or(u64::MAX);

            let chain: Vec<CommitRef> = commits
                .iter()
                .filter(|c| c.sequence >= from_seq && c.sequence <= to_seq)
                .cloned()
                .collect();

            Ok(chain)
        }
    }

    fn resolve_digest(
        &self,
        digest: &TaggedDigest,
    ) -> impl std::future::Future<Output = Result<Option<EntityRef>, IndexerError>> + Send {
        let key = digest.to_string();
        async move {
            let state = self
                .state
                .read()
                .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
            Ok(state
                .digest_index
                .get(&key)
                .and_then(|h| h.first().cloned()))
        }
    }

    fn resolve_digest_holders(
        &self,
        digest: &TaggedDigest,
    ) -> impl std::future::Future<Output = Result<Vec<EntityRef>, IndexerError>> + Send {
        let key = digest.to_string();
        async move {
            let state = self
                .state
                .read()
                .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
            Ok(state
                .digest_index
                .get(&key)
                .map_or_else(Vec::new, Clone::clone))
        }
    }

    fn is_blob_indexed(
        &self,
        hash: &Blake3Hash,
    ) -> impl std::future::Future<Output = Result<bool, IndexerError>> + Send {
        let key = hash.to_string();
        async move {
            let state = self
                .state
                .read()
                .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
            Ok(state.digest_index.contains_key(&key))
        }
    }

    fn is_key_held(
        &self,
        thumbprint: &str,
    ) -> impl std::future::Future<Output = Result<bool, IndexerError>> + Send {
        let thumbprint = thumbprint.to_string();
        async move {
            let state = self
                .state
                .read()
                .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
            Ok(state
                .key_holders
                .get(&thumbprint)
                .is_some_and(|held| !held.is_empty()))
        }
    }

    async fn key_holders(&self, thumbprint: &str) -> Result<Vec<PrincipalGenesis>, IndexerError> {
        let state = self
            .state
            .read()
            .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
        Ok(state
            .key_holders
            .get(thumbprint)
            .map_or_else(Vec::new, |held| held.iter().cloned().collect()))
    }

    fn principals_after(
        &self,
        cursor: Option<&PrincipalGenesis>,
        limit: usize,
    ) -> impl std::future::Future<Output = Result<Vec<PrincipalSummary>, IndexerError>> + Send {
        let cursor = cursor.map(ToString::to_string);
        async move {
            let state = self
                .state
                .read()
                .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
            let mut page: Vec<(String, PrincipalSummary)> = state
                .principals
                .iter()
                .map(|(id, summary)| (id.to_string(), summary.clone()))
                .filter(|(id, _)| cursor.as_ref().is_none_or(|after| id > after))
                .collect();
            page.sort_by(|a, b| a.0.cmp(&b.0));
            page.truncate(limit);
            Ok(page.into_iter().map(|(_, summary)| summary).collect())
        }
    }

    fn branches(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<Vec<BranchRow>, IndexerError>> + Send {
        let principal_id = principal_id.clone();
        async move {
            let state = self
                .state
                .read()
                .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
            let mut rows = state
                .branches
                .get(&principal_id)
                .map_or_else(Vec::new, Clone::clone);
            rows.sort_by_key(|r| (r.sequence, r.id.to_string()));
            Ok(rows)
        }
    }

    fn branch_count(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<usize, IndexerError>> + Send {
        let principal_id = principal_id.clone();
        async move {
            let state = self
                .state
                .read()
                .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
            Ok(state.branches.get(&principal_id).map_or(0, Vec::len))
        }
    }

    fn cutoff(
        &self,
        thumbprint: &coz::Thumbprint,
    ) -> impl std::future::Future<Output = Result<Option<Death>, IndexerError>> + Send {
        let key = thumbprint.to_b64();
        async move {
            let state = self
                .state
                .read()
                .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
            Ok(state.deaths.get(&key).copied())
        }
    }

    async fn death_count(&self) -> Result<u64, IndexerError> {
        let state = self
            .state
            .read()
            .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
        Ok(state.deaths.len() as u64)
    }

    fn resyncs(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<Vec<ResyncRow>, IndexerError>> + Send {
        let principal_id = principal_id.clone();
        async move {
            let state = self
                .state
                .read()
                .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
            let mut rows = state
                .resyncs
                .get(&principal_id)
                .map_or_else(Vec::new, Clone::clone);
            rows.sort_by_key(|r| r.pr.to_string());
            Ok(rows)
        }
    }

    async fn actions(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> Result<Vec<Blake3Hash>, IndexerError> {
        let state = self
            .state
            .read()
            .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
        let mut held: Vec<Blake3Hash> = state
            .actions
            .get(principal_id)
            .map_or_else(Vec::new, |held| held.iter().copied().collect());
        held.sort_by_key(|h| *h.as_bytes());
        Ok(held)
    }

    async fn fork_records(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> Result<Vec<Blake3Hash>, IndexerError> {
        let state = self
            .state
            .read()
            .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
        let mut held: Vec<Blake3Hash> = state
            .forks
            .get(principal_id)
            .map_or_else(Vec::new, |held| held.iter().copied().collect());
        held.sort_by_key(|h| *h.as_bytes());
        Ok(held)
    }

    async fn pin_of(&self, url: &str) -> Result<Option<PinRow>, IndexerError> {
        let state = self
            .state
            .read()
            .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
        Ok(state.pins.get(url).cloned())
    }

    async fn position_of(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> Result<Option<PositionRow>, IndexerError> {
        let state = self
            .state
            .read()
            .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
        Ok(state.positions.get(principal_id).cloned())
    }
}

/// Whether this commit is already indexed at its chain position
/// `(principal_id, sequence)`. A different commit at an indexed position is
/// fork evidence (I2: one writer, one linear chain), never a no-op.
fn is_indexed(state: &MemoryState, commit: &IndexableCommit) -> Result<bool, IndexerError> {
    let Some(held) = state
        .commits
        .get(&commit.principal_id)
        .and_then(|chain| chain.iter().find(|c| c.sequence == commit.sequence))
    else {
        return Ok(false);
    };
    if commit.primary()?.commit_id.to_string() == held.commit_id {
        return Ok(true);
    }
    Err(IndexerError::Consistency(format!(
        "principal {} already has commit {} at sequence {}; refusing a rival commit there",
        commit.principal_id, held.commit_id, commit.sequence
    )))
}

/// Refuse a commit whose PG alias claim would re-point an existing alias:
/// such a write names no new truth, it rewrites an old one. The only
/// exclusive claim; digests name sets of holders.
fn claims_conflict(state: &MemoryState, commit: &IndexableCommit) -> Result<(), IndexerError> {
    for pr in commit.pg.iter().filter(|pr| **pr != commit.principal_id) {
        let owner = state
            .aliases
            .get(pr)
            .or_else(|| state.principals.get_key_value(pr).map(|(k, _)| k));
        if owner.is_some_and(|o| *o != commit.principal_id) {
            return Err(IndexerError::Conflict(format!(
                "PG alias {pr} already names another principal; refusing to re-point it to {}",
                commit.principal_id
            )));
        }
    }
    Ok(())
}

/// Index `commit`, which no indexed commit holds the position of.
fn index_one(state: &mut MemoryState, commit: &IndexableCommit) -> Result<(), IndexerError> {
    let primary = commit.primary()?;
    claims_conflict(state, commit)?;
    let entries = digest_entries(commit)?;

    let primary_cid = primary.commit_id.to_string();
    let primary_pr = primary.pr.to_string();
    let primary_sr = commit.srs.first().map(ToString::to_string);
    let primary_ar = commit.ars.first().map(ToString::to_string);
    let primary_cr = primary.cr.map(ToString::to_string);

    // Build CommitRef.
    let commit_ref = CommitRef {
        commit_id: primary_cid.clone(),
        sequence: commit.sequence,
        pre: commit.pre.as_ref().map(ToString::to_string),
        pr: primary_pr.clone(),
        sr: primary_sr.clone(),
        ar: primary_ar.clone(),
        cr: primary_cr.clone(),
        blob_hashes: commit.blob_hashes.clone(),
        manifest: commit.manifest,
    };

    // Append to commit chain.
    state
        .commits
        .entry(commit.principal_id.clone())
        .or_default()
        .push(commit_ref);

    // Update or create principal summary.
    let commit_count = state
        .commits
        .get(&commit.principal_id)
        .map_or(0, |c| c.len() as u64);

    state
        .principals
        .entry(commit.principal_id.clone())
        .and_modify(|ps| {
            ps.pr = primary_pr.clone();
            ps.commit_count = commit_count;
            ps.last_updated = commit.timestamp;
        })
        .or_insert_with(|| PrincipalSummary {
            principal_id: commit.principal_id.clone(),
            pr: primary_pr.clone(),
            commit_count,
            created: commit.timestamp,
            last_updated: commit.timestamp,
        });

    // Alias each PG variant to the principal. The conflict check
    // above guarantees none names anyone else.
    for pr in &commit.pg {
        if *pr != commit.principal_id {
            state
                .aliases
                .insert(pr.clone(), commit.principal_id.clone());
        }
    }

    if !commit.pg.is_empty() {
        state.established.insert(commit.principal_id.clone());
    }

    // Update tip.
    state.tips.insert(
        commit.principal_id.clone(),
        TipState {
            principal_id: commit.principal_id.clone(),
            pr: primary_pr,
            sr: primary_sr,
            ar: primary_ar,
            cr: primary_cr,
            commit_id: primary_cid,
            commit_count,
            last_updated: commit.timestamp,
        },
    );

    // Every digest names its set of holders; arrival order is
    // invisible in the result (see `merge_holder`).
    for (digest, holder) in &entries {
        merge_holder(
            state.digest_index.entry(digest.clone()).or_default(),
            holder.clone(),
        );
    }

    // Index public keys.
    for key in &commit.keys {
        state
            .key_holders
            .entry(key.thumbprint.clone())
            .or_default()
            .insert(commit.principal_id.clone());
    }

    state.written.insert(
        (commit.principal_id.clone(), commit.sequence),
        Written {
            entries,
            pg: commit
                .pg
                .iter()
                .filter(|pr| **pr != commit.principal_id)
                .cloned()
                .collect(),
        },
    );
    Ok(())
}

impl IndexerWrite for MemoryIndexer {
    fn check_commit(
        &self,
        commit: &IndexableCommit,
        _token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send {
        let commit = commit.clone();
        async move {
            let state = self
                .state
                .read()
                .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
            if is_indexed(&state, &commit)? {
                return Ok(());
            }
            claims_conflict(&state, &commit)
        }
    }

    fn index_commit(
        &self,
        commit: &IndexableCommit,
        _token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send {
        let commit = commit.clone();
        async move {
            let mut state = self
                .state
                .write()
                .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;

            // Idempotency: keyed by chain position, not commit id.
            if is_indexed(&state, &commit)? {
                return Ok(());
            }

            index_one(&mut state, &commit)
        }
    }

    async fn replace_chain_from(
        &self,
        principal_id: &PrincipalGenesis,
        sequence: u64,
        commits: &[IndexableCommit],
        _token: &DeriveToken,
    ) -> Result<(), IndexerError> {
        let mut state = self
            .state
            .write()
            .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
        let held = state
            .commits
            .get(principal_id)
            .map_or(0, |c| c.len() as u64);
        check_replacement(principal_id, sequence, held, commits)?;
        for commit in commits {
            claims_conflict(&state, commit)?;
        }

        let state = &mut *state;
        let mut touched = std::collections::HashSet::new();
        for at in sequence..held {
            let Some(written) = state.written.remove(&(principal_id.clone(), at)) else {
                continue;
            };
            for (digest, holder) in written.entries {
                if let Some(holders) = state.digest_index.get_mut(&digest) {
                    holders.retain(|h| {
                        h.principal_id != holder.principal_id
                            || h.entity_type != holder.entity_type
                            || h.sequence < Some(sequence)
                    });
                }
                touched.insert((digest, holder.entity_type as u8));
            }
            for pr in &written.pg {
                state.aliases.remove(pr);
            }
            if !written.pg.is_empty() {
                state.established.remove(principal_id);
            }
        }
        // A kept commit may hold a withdrawn digest too (a repeated root):
        // the holder falls back to it.
        for at in 0..sequence {
            for (digest, holder) in state
                .written
                .get(&(principal_id.clone(), at))
                .map_or(&[][..], |w| w.entries.as_slice())
            {
                if touched.contains(&(digest.clone(), holder.entity_type as u8)) {
                    merge_holder(
                        state.digest_index.entry(digest.clone()).or_default(),
                        holder.clone(),
                    );
                }
            }
        }
        state.digest_index.retain(|_, holders| !holders.is_empty());
        if let Some(chain) = state.commits.get_mut(principal_id) {
            chain.truncate(sequence as usize);
        }
        if sequence == 0 {
            state.principals.remove(principal_id);
        }
        for commit in commits {
            index_one(state, commit)?;
        }
        Ok(())
    }

    async fn clear(&self, _token: &DeriveToken) -> Result<(), IndexerError> {
        let mut state = self
            .state
            .write()
            .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
        state.principals.clear();
        state.commits.clear();
        state.tips.clear();
        state.digest_index.clear();
        state.key_holders.clear();
        state.aliases.clear();
        state.established.clear();
        state.written.clear();
        state.branches.clear();
        state.deaths.clear();
        state.resyncs.clear();
        state.actions.clear();
        state.forks.clear();
        state.pins.clear();
        state.positions.clear();
        Ok(())
    }

    async fn set_quarantined(
        &self,
        manifests: &[(crate::blob::Blake3Hash, String)],
        _token: &DeriveToken,
    ) -> Result<(), IndexerError> {
        self.state
            .write()
            .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?
            .quarantined = manifests.to_vec();
        Ok(())
    }

    async fn quarantined(&self) -> Result<Vec<(crate::blob::Blake3Hash, String)>, IndexerError> {
        Ok(self
            .state
            .read()
            .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?
            .quarantined
            .clone())
    }

    async fn keep_branch(
        &self,
        principal_id: &PrincipalGenesis,
        row: &BranchRow,
        _token: &DeriveToken,
    ) -> Result<(), IndexerError> {
        let mut state = self
            .state
            .write()
            .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
        let rows = state.branches.entry(principal_id.clone()).or_default();
        rows.retain(|r| r.id != row.id);
        rows.push(row.clone());
        Ok(())
    }

    async fn drop_branch(
        &self,
        principal_id: &PrincipalGenesis,
        commit_id: &TaggedDigest,
        _token: &DeriveToken,
    ) -> Result<(), IndexerError> {
        let mut state = self
            .state
            .write()
            .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
        if let Some(rows) = state.branches.get_mut(principal_id) {
            rows.retain(|r| r.id != *commit_id);
        }
        Ok(())
    }

    async fn note_death(
        &self,
        thumbprint: &coz::Thumbprint,
        cutoff: Cutoff,
        record: Blake3Hash,
        _token: &DeriveToken,
    ) -> Result<(), IndexerError> {
        let mut state = self
            .state
            .write()
            .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
        let held = state
            .deaths
            .entry(thumbprint.to_b64())
            .or_insert((cutoff, record));
        *held = earlier(*held, (cutoff, record));
        Ok(())
    }

    async fn keep_resync(
        &self,
        principal_id: &PrincipalGenesis,
        row: &ResyncRow,
        _token: &DeriveToken,
    ) -> Result<(), IndexerError> {
        let mut state = self
            .state
            .write()
            .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
        let rows = state.resyncs.entry(principal_id.clone()).or_default();
        rows.retain(|r| r.pr != row.pr || r.signer != row.signer);
        rows.push(row.clone());
        Ok(())
    }

    async fn keep_action(
        &self,
        principal_id: &PrincipalGenesis,
        manifest: &Blake3Hash,
        entries: &[(String, EntityRef)],
        _token: &DeriveToken,
    ) -> Result<(), IndexerError> {
        let mut state = self
            .state
            .write()
            .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
        for (digest, holder) in entries {
            merge_holder(
                state.digest_index.entry(digest.clone()).or_default(),
                holder.clone(),
            );
        }
        state
            .actions
            .entry(principal_id.clone())
            .or_default()
            .insert(*manifest);
        Ok(())
    }

    async fn drop_action(
        &self,
        principal_id: &PrincipalGenesis,
        manifest: &Blake3Hash,
        entries: &[(String, EntityRef)],
        _token: &DeriveToken,
    ) -> Result<(), IndexerError> {
        let mut state = self
            .state
            .write()
            .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
        for (digest, holder) in entries {
            if let Some(holders) = state.digest_index.get_mut(digest) {
                holders.retain(|h| {
                    h.principal_id != holder.principal_id || h.entity_type != holder.entity_type
                });
                if holders.is_empty() {
                    state.digest_index.remove(digest);
                }
            }
        }
        if let Some(held) = state.actions.get_mut(principal_id) {
            held.remove(manifest);
        }
        Ok(())
    }

    async fn keep_fork_record(
        &self,
        principal_id: &PrincipalGenesis,
        record: &Blake3Hash,
        _token: &DeriveToken,
    ) -> Result<(), IndexerError> {
        let mut state = self
            .state
            .write()
            .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
        state
            .forks
            .entry(principal_id.clone())
            .or_default()
            .insert(*record);
        Ok(())
    }

    async fn keep_pin(
        &self,
        url: &str,
        row: &PinRow,
        _token: &DeriveToken,
    ) -> Result<(), IndexerError> {
        let mut state = self
            .state
            .write()
            .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
        state.pins.insert(url.to_owned(), row.clone());
        Ok(())
    }

    async fn keep_position(
        &self,
        principal_id: &PrincipalGenesis,
        row: &PositionRow,
        _token: &DeriveToken,
    ) -> Result<(), IndexerError> {
        let mut state = self
            .state
            .write()
            .map_err(|e| IndexerError::Backend(format!("lock poisoned: {e}")))?;
        state.positions.insert(principal_id.clone(), row.clone());
        Ok(())
    }
}
