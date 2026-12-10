//! An index fault while `ingest_pulled` reads how much of a resync's chain
//! the engine holds (`held_prefix`) is an error in that proof's answer, not
//! a silent fallback to "all of it held".
//!
//! The seam is an indexer whose `get_tip` fails once when armed. It
//! forwards every method, so a new `Indexer`/`IndexerWrite` method needs
//! a forwarding line each here: a compile-follow edit, not a change to what
//! is tested.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use cyphr::PrincipalGenesis;
use cyphr::revoke::Cutoff;
use cyphr::state::TaggedDigest;
use cyphr_storage::blob::{Blake3Hash, MemoryBlobStore};
use cyphr_storage::engine::{PulledOffer, ResyncOffer, StorageEngine};
use cyphr_storage::index::{
    BranchRow, CommitRef, Death, DeriveToken, EntityRef, IndexableCommit, Indexer, IndexerError,
    IndexerWrite, MemoryIndexer, PrincipalSummary, ResyncRow, TipState,
};
use test_fixtures::PushWire as _;
use test_fixtures::kit::pop_over;

use crate::common::*;

/// Fails the next `get_tip` once, after being armed.
struct TipFaultOnce {
    inner: MemoryIndexer,
    armed: Arc<AtomicBool>,
}

impl Indexer for TipFaultOnce {
    fn get_tip(
        &self,
        id: &PrincipalGenesis,
    ) -> impl Future<Output = Result<Option<TipState>, IndexerError>> + Send {
        let fail = self.armed.swap(false, Ordering::SeqCst);
        let inner = self.inner.get_tip(id);
        async move {
            if fail {
                return Err(IndexerError::Backend("injected get_tip fault".into()));
            }
            inner.await
        }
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
        self.inner.branches(id)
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

impl IndexerWrite for TipFaultOnce {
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

/// Control: with no fault the proof is accepted, so the fault is the only
/// difference in the test below.
#[tokio::test]
async fn a_resync_offered_without_a_fault_is_accepted() {
    let (answers, _) = offer_resync(false).await;
    assert!(answers.resyncs[0].is_ok(), "{:?}", answers.resyncs[0]);
}

#[tokio::test]
async fn an_index_fault_reading_the_held_prefix_is_the_proofs_error() {
    let (answers, _) = offer_resync(true).await;
    assert!(
        answers.resyncs[0].is_err(),
        "the fault vanished: {:?}",
        answers.resyncs[0]
    );
}

async fn offer_resync(fault: bool) -> (cyphr_storage::engine::PulledAnswers, Arc<AtomicBool>) {
    let rig = Rig::new(3).await;
    let armed = Arc::new(AtomicBool::new(false));
    let e = StorageEngine::new(
        MemoryBlobStore::new(),
        TipFaultOnce {
            inner: MemoryIndexer::new(),
            armed: armed.clone(),
        },
    );
    for s in &rig.states[..3] {
        e.push_wire(&rig.id, Some(rig.genesis.clone()), &last(s))
            .await
            .expect("canonical");
    }
    let l = rig.line(2, 2, NOW + 100).await;
    for p in &l {
        e.push_wire(&rig.id, Some(rig.genesis.clone()), &last(p))
            .await
            .expect("line");
    }
    let r = rig.line(2, 2, NOW + 200).await;
    for p in &r {
        let _ = e
            .push_wire(&rig.id, Some(rig.genesis.clone()), &last(p))
            .await;
    }
    let pop = serde_json::value::to_raw_value(&pop_over(
        &rig.golden,
        &l[1].pr_tagged().expect("pr"),
        NOW + 400,
    ))
    .expect("a raw proof");
    let chain: Vec<_> = l
        .iter()
        .map(|p| last(p).decode_commit().expect("a commit"))
        .collect();
    let offer = ResyncOffer {
        pops: std::slice::from_ref(&pop),
        chain: &chain,
    };
    let resyncs = [offer];
    armed.store(fault, Ordering::SeqCst);
    let answers = e
        .ingest_pulled(
            &rig.id,
            &PulledOffer {
                genesis: Some(&rig.genesis),
                commits: &[],
                actions: &[],
                branches: &[],
                resyncs: &resyncs,
            },
        )
        .await;
    (answers, armed)
}
