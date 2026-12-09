//! A store fault while the engine asks who signed a refused bundle (it reads
//! the retained rivals' keys) is the write's error, never a substitute
//! answer: the sender is not told the bundle's protocol refusal, and an
//! authenticated rival is not dropped, because a read failed.
//!
//! The seam is an indexer whose `branches` read fails once, at the n-th read
//! after it is armed, so each site that reads the retained rows is covered.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cyphr::PrincipalGenesis;
use cyphr::revoke::Cutoff;
use cyphr::state::TaggedDigest;
use cyphr_storage::blob::{Blake3Hash, MemoryBlobStore};
use cyphr_storage::engine::{EngineError, StorageEngine};
use cyphr_storage::index::{
    BranchRow, CommitRef, Death, DeriveToken, EntityRef, IndexableCommit, Indexer, IndexerError,
    IndexerWrite, MemoryIndexer, PrincipalSummary, ResyncRow, TipState,
};
use test_fixtures::PushWire as _;

use crate::common::*;

/// Fails the `fault_at`-th `branches` read counted from the last arming
/// (`fault_at` 0: never).
struct BranchesFaultOnce {
    inner: MemoryIndexer,
    fault_at: Arc<AtomicUsize>,
    reads: AtomicUsize,
}

impl BranchesFaultOnce {
    fn reads_reset(&self) {
        self.reads.store(0, Ordering::SeqCst);
    }
}

impl Indexer for BranchesFaultOnce {
    fn get_tip(
        &self,
        id: &PrincipalGenesis,
    ) -> impl Future<Output = Result<Option<TipState>, IndexerError>> + Send {
        self.inner.get_tip(id)
    }

    fn is_pg_established(
        &self,
        id: &PrincipalGenesis,
    ) -> impl Future<Output = Result<bool, IndexerError>> + Send {
        self.inner.is_pg_established(id)
    }

    fn get_commit_chain(
        &self,
        id: &PrincipalGenesis,
        from: Option<u64>,
        to: Option<u64>,
    ) -> impl Future<Output = Result<Vec<CommitRef>, IndexerError>> + Send {
        self.inner.get_commit_chain(id, from, to)
    }

    fn resolve_digest(
        &self,
        d: &TaggedDigest,
    ) -> impl Future<Output = Result<Option<EntityRef>, IndexerError>> + Send {
        self.inner.resolve_digest(d)
    }

    fn is_blob_indexed(
        &self,
        h: &Blake3Hash,
    ) -> impl Future<Output = Result<bool, IndexerError>> + Send {
        self.inner.is_blob_indexed(h)
    }

    fn is_key_held(&self, t: &str) -> impl Future<Output = Result<bool, IndexerError>> + Send {
        self.inner.is_key_held(t)
    }

    fn key_holders(
        &self,
        thumbprint: &str,
    ) -> impl std::future::Future<
        Output = Result<Vec<cyphr::PrincipalGenesis>, cyphr_storage::index::IndexerError>,
    > + Send {
        self.inner.key_holders(thumbprint)
    }

    fn principals_after(
        &self,
        cursor: Option<&PrincipalGenesis>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<PrincipalSummary>, IndexerError>> + Send {
        self.inner.principals_after(cursor, limit)
    }

    fn branches(
        &self,
        id: &PrincipalGenesis,
    ) -> impl Future<Output = Result<Vec<BranchRow>, IndexerError>> + Send {
        let at = self.fault_at.load(Ordering::SeqCst);
        let fail = at != 0 && self.reads.fetch_add(1, Ordering::SeqCst) + 1 == at;
        let inner = self.inner.branches(id);
        async move {
            if fail {
                return Err(IndexerError::Backend("injected branches fault".into()));
            }
            inner.await
        }
    }

    fn branch_count(
        &self,
        id: &PrincipalGenesis,
    ) -> impl Future<Output = Result<usize, IndexerError>> + Send {
        self.inner.branch_count(id)
    }

    fn cutoff(
        &self,
        t: &coz::Thumbprint,
    ) -> impl Future<Output = Result<Option<Death>, IndexerError>> + Send {
        self.inner.cutoff(t)
    }

    fn death_count(&self) -> impl Future<Output = Result<u64, IndexerError>> + Send {
        self.inner.death_count()
    }

    fn resyncs(
        &self,
        id: &PrincipalGenesis,
    ) -> impl Future<Output = Result<Vec<ResyncRow>, IndexerError>> + Send {
        self.inner.resyncs(id)
    }

    fn actions(
        &self,
        id: &cyphr::PrincipalGenesis,
    ) -> impl std::future::Future<
        Output = Result<Vec<cyphr_storage::blob::Blake3Hash>, cyphr_storage::index::IndexerError>,
    > + Send {
        self.inner.actions(id)
    }

    fn fork_records(
        &self,
        id: &cyphr::PrincipalGenesis,
    ) -> impl std::future::Future<
        Output = Result<Vec<cyphr_storage::blob::Blake3Hash>, cyphr_storage::index::IndexerError>,
    > + Send {
        self.inner.fork_records(id)
    }

    fn pin_of(
        &self,
        url: &str,
    ) -> impl std::future::Future<
        Output = Result<Option<cyphr_storage::index::PinRow>, cyphr_storage::index::IndexerError>,
    > + Send {
        self.inner.pin_of(url)
    }

    fn position_of(
        &self,
        id: &cyphr::PrincipalGenesis,
    ) -> impl std::future::Future<
        Output = Result<
            Option<cyphr_storage::index::PositionRow>,
            cyphr_storage::index::IndexerError,
        >,
    > + Send {
        self.inner.position_of(id)
    }
}

impl IndexerWrite for BranchesFaultOnce {
    fn check_commit(
        &self,
        c: &IndexableCommit,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.check_commit(c, t)
    }

    fn index_commit(
        &self,
        c: &IndexableCommit,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.index_commit(c, t)
    }

    fn replace_chain_from(
        &self,
        id: &PrincipalGenesis,
        sequence: u64,
        commits: &[IndexableCommit],
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.replace_chain_from(id, sequence, commits, t)
    }

    fn clear(&self, t: &DeriveToken) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.clear(t)
    }

    fn set_quarantined(
        &self,
        m: &[(Blake3Hash, String)],
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.set_quarantined(m, t)
    }

    fn quarantined(
        &self,
    ) -> impl Future<Output = Result<Vec<(Blake3Hash, String)>, IndexerError>> + Send {
        self.inner.quarantined()
    }

    fn keep_branch(
        &self,
        id: &PrincipalGenesis,
        row: &BranchRow,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.keep_branch(id, row, t)
    }

    fn drop_branch(
        &self,
        id: &PrincipalGenesis,
        commit: &TaggedDigest,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.drop_branch(id, commit, t)
    }

    fn note_death(
        &self,
        tmb: &coz::Thumbprint,
        cutoff: Cutoff,
        record: Blake3Hash,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.note_death(tmb, cutoff, record, t)
    }

    fn keep_resync(
        &self,
        id: &PrincipalGenesis,
        row: &ResyncRow,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.keep_resync(id, row, t)
    }

    fn keep_action(
        &self,
        id: &cyphr::PrincipalGenesis,
        manifest: &cyphr_storage::blob::Blake3Hash,
        entries: &[(String, cyphr_storage::index::EntityRef)],
        token: &cyphr_storage::index::DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), cyphr_storage::index::IndexerError>> + Send
    {
        self.inner.keep_action(id, manifest, entries, token)
    }

    fn drop_action(
        &self,
        id: &cyphr::PrincipalGenesis,
        manifest: &cyphr_storage::blob::Blake3Hash,
        entries: &[(String, cyphr_storage::index::EntityRef)],
        token: &cyphr_storage::index::DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), cyphr_storage::index::IndexerError>> + Send
    {
        self.inner.drop_action(id, manifest, entries, token)
    }

    fn keep_fork_record(
        &self,
        id: &cyphr::PrincipalGenesis,
        record: &cyphr_storage::blob::Blake3Hash,
        token: &cyphr_storage::index::DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), cyphr_storage::index::IndexerError>> + Send
    {
        self.inner.keep_fork_record(id, record, token)
    }

    fn keep_pin(
        &self,
        url: &str,
        row: &cyphr_storage::index::PinRow,
        token: &cyphr_storage::index::DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), cyphr_storage::index::IndexerError>> + Send
    {
        self.inner.keep_pin(url, row, token)
    }

    fn keep_position(
        &self,
        id: &cyphr::PrincipalGenesis,
        row: &cyphr_storage::index::PositionRow,
        token: &cyphr_storage::index::DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), cyphr_storage::index::IndexerError>> + Send
    {
        self.inner.keep_position(id, row, token)
    }
}

/// Submit a rival to a forked-over principal with the `fault_at`-th retained
/// read failing (0: none).
async fn submit_rival(fault_at: usize) -> Result<(), EngineError> {
    let rig = Rig::new(3).await;
    let cell = Arc::new(AtomicUsize::new(0));
    let indexer = BranchesFaultOnce {
        inner: MemoryIndexer::new(),
        fault_at: cell.clone(),
        reads: AtomicUsize::new(0),
    };
    let e = StorageEngine::new(MemoryBlobStore::new(), indexer);
    for s in &rig.states[..3] {
        e.push_wire(&rig.id, Some(rig.genesis.clone()), &last(s))
            .await
            .expect("canonical");
    }
    let rival = rig.line(1, 1, NOW + 100).await;
    e.indexer().reads_reset();
    cell.store(fault_at, Ordering::SeqCst);
    e.push_wire(&rig.id, Some(rig.genesis.clone()), &last(&rival[0]))
        .await
        .map(|_| ())
}

#[tokio::test]
async fn a_rival_is_refused_as_a_fork_without_a_fault() {
    assert!(
        matches!(
            submit_rival(0).await,
            Err(EngineError::Protocol(cyphr::Error::CommitMismatch))
        ),
        "the control"
    );
}

/// The first read of the retained rows is the repeat check, the second the
/// signer check: a fault at either is the write's error.
#[tokio::test]
async fn a_fault_reading_the_retained_rows_is_the_writes_error() {
    for at in [1, 2] {
        let answer = submit_rival(at).await;
        assert!(
            matches!(&answer, Err(e) if e.is_store_fault()),
            "a fault at read {at} was answered as a refusal: {answer:?}"
        );
    }
}
