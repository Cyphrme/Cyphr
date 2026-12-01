//! A store fault while the engine asks who signed a refused bundle (it reads
//! the retained rivals' keys) is the write's error, never a substitute
//! answer: the sender is not told the bundle's protocol refusal, and an
//! authenticated rival is not dropped, because a read failed.
//!
//! The seam is an indexer whose `branches` read fails while armed.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use cyphr::PrincipalGenesis;
use cyphr::revoke::Cutoff;
use cyphr::state::TaggedDigest;
use cyphr_storage::blob::{Blake3Hash, MemoryBlobStore};
use cyphr_storage::engine::{EngineError, StorageEngine};
use cyphr_storage::index::{
    BranchRow, CommitRef, Death, DeriveToken, EntityRef, IndexableCommit, Indexer, IndexerError,
    IndexerWrite, MemoryIndexer, PrincipalSummary, PublicKeyInfo, ResyncRow, TipState,
};

mod common;

use common::*;

/// Fails every `branches` read once armed.
struct BranchesFaultOnce {
    inner: MemoryIndexer,
    armed: Arc<AtomicBool>,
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

    fn list_principals(
        &self,
    ) -> impl Future<Output = Result<Vec<PrincipalSummary>, IndexerError>> + Send {
        self.inner.list_principals()
    }

    fn is_blob_indexed(
        &self,
        h: &Blake3Hash,
    ) -> impl Future<Output = Result<bool, IndexerError>> + Send {
        self.inner.is_blob_indexed(h)
    }

    fn get_key(
        &self,
        t: &str,
    ) -> impl Future<Output = Result<Option<PublicKeyInfo>, IndexerError>> + Send {
        self.inner.get_key(t)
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
        let fail = self.armed.load(Ordering::SeqCst);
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
}

/// Control: unarmed, the rival is refused as the fork it is.
/// Fault: armed, the refusal is the store's fault.
async fn submit_rival(fault: bool) -> Result<(), EngineError> {
    let rig = Rig::new(3).await;
    let armed = Arc::new(AtomicBool::new(false));
    let e = StorageEngine::new(
        MemoryBlobStore::new(),
        BranchesFaultOnce {
            inner: MemoryIndexer::new(),
            armed: armed.clone(),
        },
    );
    for s in &rig.states[..3] {
        e.submit_commit(&rig.id, Some(rig.genesis.clone()), &last(s))
            .await
            .expect("canonical");
    }
    let rival = rig.line(1, 1, NOW + 100).await;
    armed.store(fault, Ordering::SeqCst);
    e.submit_commit(&rig.id, Some(rig.genesis.clone()), &last(&rival[0]))
        .await
        .map(|_| ())
}

#[tokio::test]
async fn a_rival_is_refused_as_a_fork_without_a_fault() {
    assert!(
        matches!(
            submit_rival(false).await,
            Err(EngineError::Protocol(cyphr::Error::CommitMismatch))
        ),
        "the control"
    );
}

#[tokio::test]
async fn a_fault_reading_the_retained_keys_is_the_writes_error() {
    let answer = submit_rival(true).await;
    assert!(
        matches!(&answer, Err(e) if e.is_store_fault()),
        "the fault was answered as a protocol refusal: {answer:?}"
    );
}
