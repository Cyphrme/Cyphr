//! # Retention quotas
//!
//! What one principal can make the store keep by offer: the caps on
//! retained rival lines, and the rule that keeps an offer the caps refuse
//! when it changes the principal's standing or fork point (rule X).

use cyphr::PrincipalGenesis;
use cyphr::fork::{Held, parent_of};
use cyphr::replay::CommitBundle;

use super::branches::{held_of, held_of_row, row_of};
use super::error::EngineError;
use super::records::{EmbeddedPin, RecordKind};
use super::{StorageEngine, commit_signer};
use crate::blob::BlobStore;
use crate::index::{BranchRow, DeriveToken, IndexableCommit, Indexer, IndexerWrite};

/// A commit that was ever canonical is never removed, by a cap or
/// otherwise: promotion retains each commit it displaces one for one and
/// without quota, and the caps below refuse a new rival at admission and
/// evict nothing. An embedding principal's pin names a state of this one
/// (SPEC 14.12), and finds it again only because nothing held is deleted.
///
/// Retained rival lines kept per principal. A line is a retained root and
/// the retained commits under it, at most [`BRANCH_DEPTH`] in all. A key
/// holder can mint any number of rivals at one position; the quotas bound
/// what one principal can make the store keep by offer: [`BRANCH_LIMIT`] *
/// [`BRANCH_DEPTH`] commits. An offer the quotas refuse is still kept when
/// it changes the principal's standing or fork point (rule X), which adds
/// at most two commits per chain position: the bound is 32 + 2h, h the
/// principal's chain length. A refused offer answers
/// [`EngineError::BranchLimit`] while the principal is Active and
/// [`EngineError::Errored`] in Error.
pub const BRANCH_LIMIT: usize = 16;

/// Retained lines one signer may open (the signer of a line's first
/// commit). The quota bounds what one key can have kept as junk, nothing
/// more: a key holder can fill it, and what it refuses is kept anyway when
/// it would change the standing or the fork point, so filling it keeps
/// nothing out that matters.
pub const BRANCH_PER_KEY: usize = 2;

/// Commits kept in one retained line, its root included. The fork rule
/// reads a line's root and whether one commit extends it; a further commit
/// changes no verdict, so a holder keeps a line to this size and refuses
/// what grows it.
pub const BRANCH_DEPTH: usize = 2;

/// Whether a rival commit `candidate`, signed by `signer`, may still be
/// retained beside `kept` by the
/// caps alone: an extension needs its line (the retained commits under one
/// root) below [`BRANCH_DEPTH`] in all; a commit that opens a line needs a
/// free line for its signer and for the principal. The caps count lines,
/// not commits. They never refuse what would change the standing or the
/// fork point: that is [`StorageEngine::keep_branch`]'s rule X.
pub(super) fn has_slot(
    kept: &[BranchRow],
    candidate: &Held,
    signer: &coz::Thumbprint,
) -> Result<bool, EngineError> {
    let held = kept
        .iter()
        .map(held_of_row)
        .collect::<Result<Vec<Held>, _>>()?;
    let root_of = |r: &Held| {
        let mut at = r;
        while let Some(up) = parent_of(&held, at) {
            at = up;
        }
        (at.position(), at.pr().clone())
    };
    if let Some(parent) = parent_of(&held, candidate) {
        let root = root_of(parent);
        return Ok(held.iter().filter(|r| root_of(r) == root).count() < BRANCH_DEPTH);
    }
    let mut lines = 0;
    let mut by_signer = 0;
    for (r, row) in held.iter().zip(kept) {
        if parent_of(&held, r).is_some() {
            continue;
        }
        lines += 1;
        by_signer += usize::from(row.signer == *signer);
    }
    Ok(lines < BRANCH_LIMIT && by_signer < BRANCH_PER_KEY)
}

impl<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage> StorageEngine<B, I, S> {
    /// Store a verified rival `commit` and its blobs behind
    /// [`BRANCH_MANIFEST_PREFIX`] and list it. A commit past the canonical
    /// head (one refused while the principal is in Error) is kept the same
    /// way. A rival that is the
    /// canonical commit or an already-kept branch is a no-op; one that
    /// opens a line past a key's [`BRANCH_PER_KEY`] or the principal's
    /// [`BRANCH_LIMIT`], or extends a line past [`BRANCH_DEPTH`], is
    /// [`EngineError::BranchLimit`] and stores nothing.
    pub(super) async fn keep_branch(
        &self,
        bundle: &CommitBundle,
        commit: IndexableCommit,
        embedded: &[EmbeddedPin],
    ) -> Result<(), EngineError> {
        self.keep_branch_with(bundle, commit, embedded, false).await
    }

    /// Whether retaining `commit` (and `also`, the extension offered with
    /// it) moves the principal's consensus or fork point: the test of
    /// rule X, run over the held commits plus the offer.
    pub(super) async fn changes_verdict(
        &self,
        principal_id: &PrincipalGenesis,
        offer: &[(&IndexableCommit, &[EmbeddedPin])],
    ) -> Result<bool, EngineError> {
        let lowest = offer.iter().map(|(c, _)| c.sequence).min();
        let before = self
            .assessed(principal_id, &self.held_with(principal_id, lowest).await?)
            .await?;
        let mut held = self.held_with(principal_id, lowest).await?;
        for (commit, embedded) in offer {
            held.push(held_of(commit, embedded)?);
        }
        let after = self.assessed(principal_id, &held).await?;
        Ok(after.consensus != before.consensus || after.fork_point != before.fork_point)
    }

    /// [`Self::keep_branch`], where `force` skips the caps (rule X has
    /// already found the offer changes the standing or the fork point). A
    /// single commit the caps would refuse is kept all the same when it
    /// changes either; a forced commit counts toward the quotas.
    pub(super) async fn keep_branch_with(
        &self,
        bundle: &CommitBundle,
        commit: IndexableCommit,
        embedded: &[EmbeddedPin],
        force: bool,
    ) -> Result<(), EngineError> {
        let tip = commit.primary()?.commit_id.clone();
        let canonical = self
            .chain(
                &commit.principal_id,
                Some(commit.sequence),
                Some(commit.sequence),
            )
            .await?;
        if canonical.first().is_some_and(|c| c.commit_id == tip) {
            return Ok(());
        }
        let signer = commit_signer(&commit)?;
        let rows = self.retained_rows(&commit.principal_id).await?;
        // This very commit is already retained.
        if rows
            .iter()
            .any(|b| b.id == tip && b.sequence == commit.sequence)
        {
            return Ok(());
        }
        let capped = !force && !has_slot(&rows, &held_of(&commit, embedded)?, &signer)?;
        if capped
            && !self
                .changes_verdict(&commit.principal_id, &[(&commit, embedded)])
                .await?
        {
            return Err(EngineError::BranchLimit {
                key: signer.to_b64(),
            });
        }
        let seen = self.receipt_time()?;
        let principal_id = commit.principal_id.clone();
        let (stored, manifest) = self
            .store_manifest(bundle, commit, RecordKind::BranchManifest, seen, embedded)
            .await?;
        // A retained rival makes the principal Error, and an attestor signs
        // a held statement over its heads (and their first-seen times) the
        // moment it is listed. A power cut that erased the rival would
        // restart the principal Active at the same height, to sign again
        // over different heads: durable before it is visible.
        self.persist_record().await?;
        self.note_self_revokes(&stored, seen, manifest).await?;
        self.indexer
            .keep_branch(
                &principal_id,
                &row_of(&stored, seen, manifest, embedded)?,
                &DeriveToken::new(),
            )
            .await?;
        // The retained set just changed, which can lower where the fork rule
        // reads from: read it now, under the write lock, so no reader pays
        // for it. A failure is the next reader's to meet.
        let _ = self.held(&principal_id).await;
        Ok(())
    }
}
