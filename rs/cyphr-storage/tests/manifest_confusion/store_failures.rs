//! Failures after the blob store write leave nothing indexed.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use cyphr_storage::blob::{Blake3Hash, MemoryBlobStore};
use cyphr_storage::engine::StorageEngine;
use cyphr_storage::index::{
    CommitRef, DeriveToken, EntityRef, IndexableCommit, Indexer, IndexerError, IndexerWrite,
    MemoryIndexer, PrincipalSummary, TipState,
};
use test_fixtures::PushWire as _;

use crate::support::{genesis_of, load_golden, raw_blobs, wire};

/// A [`BlobStore`] that notes when anything was stored after being armed.
#[derive(Clone)]
struct ArmedBlobs {
    inner: MemoryBlobStore,
    armed: Arc<AtomicBool>,
    stored: Arc<AtomicBool>,
}

impl cyphr_storage::blob::BlobStore for ArmedBlobs {
    async fn persist(&self) -> Result<(), cyphr_storage::blob::BlobStoreError> {
        self.inner.persist().await
    }

    fn put(
        &self,
        data: &[u8],
    ) -> impl Future<Output = Result<Blake3Hash, cyphr_storage::blob::BlobStoreError>> + Send {
        let (inner, armed, stored) = (self.inner.clone(), self.armed.clone(), self.stored.clone());
        let data = data.to_vec();
        async move {
            let hash = cyphr_storage::blob::BlobStore::put(&inner, &data).await?;
            if armed.load(Ordering::SeqCst) {
                stored.store(true, Ordering::SeqCst);
            }
            Ok(hash)
        }
    }

    fn get(
        &self,
        hash: &Blake3Hash,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, cyphr_storage::blob::BlobStoreError>> + Send
    {
        cyphr_storage::blob::BlobStore::get(&self.inner, hash)
    }

    fn exists(
        &self,
        hash: &Blake3Hash,
    ) -> impl Future<Output = Result<bool, cyphr_storage::blob::BlobStoreError>> + Send {
        cyphr_storage::blob::BlobStore::exists(&self.inner, hash)
    }

    fn iter(
        &self,
    ) -> impl Future<
        Output = Result<
            Box<
                dyn Iterator<Item = Result<Blake3Hash, cyphr_storage::blob::BlobStoreError>> + Send,
            >,
            cyphr_storage::blob::BlobStoreError,
        >,
    > + Send {
        cyphr_storage::blob::BlobStore::iter(&self.inner)
    }
}

/// An [`Indexer`] whose `get_tip` fails once the blob store has stored
/// something while armed: the "index read fails after the bytes are
/// durable" fault.
struct TipFailsAfterStore {
    inner: MemoryIndexer,
    stored: Arc<AtomicBool>,
}

impl Indexer for TipFailsAfterStore {
    fn get_tip(
        &self,
        principal_id: &cyphr::PrincipalGenesis,
    ) -> impl Future<Output = Result<Option<TipState>, IndexerError>> + Send {
        let fail = self.stored.load(Ordering::SeqCst);
        let inner = self.inner.get_tip(principal_id);
        async move {
            if fail {
                return Err(IndexerError::Backend("injected get_tip fault".into()));
            }
            inner.await
        }
    }

    fn is_pg_established(
        &self,
        principal_id: &cyphr::PrincipalGenesis,
    ) -> impl Future<Output = Result<bool, IndexerError>> + Send {
        self.inner.is_pg_established(principal_id)
    }

    fn get_commit_chain(
        &self,
        principal_id: &cyphr::PrincipalGenesis,
        from: Option<u64>,
        to: Option<u64>,
    ) -> impl Future<Output = Result<Vec<CommitRef>, IndexerError>> + Send {
        self.inner.get_commit_chain(principal_id, from, to)
    }

    fn resolve_digest(
        &self,
        digest: &cyphr::state::TaggedDigest,
    ) -> impl Future<Output = Result<Option<EntityRef>, IndexerError>> + Send {
        self.inner.resolve_digest(digest)
    }

    fn is_blob_indexed(
        &self,
        hash: &Blake3Hash,
    ) -> impl Future<Output = Result<bool, IndexerError>> + Send {
        self.inner.is_blob_indexed(hash)
    }

    fn is_key_held(
        &self,
        thumbprint: &str,
    ) -> impl Future<Output = Result<bool, IndexerError>> + Send {
        self.inner.is_key_held(thumbprint)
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
        cursor: Option<&cyphr::PrincipalGenesis>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<PrincipalSummary>, IndexerError>> + Send {
        self.inner.principals_after(cursor, limit)
    }

    fn branches(
        &self,
        id: &cyphr::PrincipalGenesis,
    ) -> impl Future<Output = Result<Vec<cyphr_storage::index::BranchRow>, IndexerError>> + Send
    {
        self.inner.branches(id)
    }

    fn branch_count(
        &self,
        id: &cyphr::PrincipalGenesis,
    ) -> impl Future<Output = Result<usize, IndexerError>> + Send {
        self.inner.branch_count(id)
    }

    fn cutoff(
        &self,
        tmb: &coz::Thumbprint,
    ) -> impl Future<Output = Result<Option<cyphr_storage::index::Death>, IndexerError>> + Send
    {
        self.inner.cutoff(tmb)
    }

    fn death_count(&self) -> impl Future<Output = Result<u64, IndexerError>> + Send {
        self.inner.death_count()
    }

    fn resyncs(
        &self,
        id: &cyphr::PrincipalGenesis,
    ) -> impl Future<Output = Result<Vec<cyphr_storage::index::ResyncRow>, IndexerError>> + Send
    {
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

impl IndexerWrite for TipFailsAfterStore {
    fn check_commit(
        &self,
        commit: &IndexableCommit,
        token: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.check_commit(commit, token)
    }

    fn index_commit(
        &self,
        commit: &IndexableCommit,
        token: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.index_commit(commit, token)
    }

    fn replace_chain_from(
        &self,
        principal_id: &cyphr::PrincipalGenesis,
        sequence: u64,
        commits: &[IndexableCommit],
        token: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner
            .replace_chain_from(principal_id, sequence, commits, token)
    }

    fn clear(&self, token: &DeriveToken) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.clear(token)
    }

    fn set_quarantined(
        &self,
        manifests: &[(Blake3Hash, String)],
        token: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.set_quarantined(manifests, token)
    }

    fn quarantined(
        &self,
    ) -> impl Future<Output = Result<Vec<(Blake3Hash, String)>, IndexerError>> + Send {
        self.inner.quarantined()
    }

    fn keep_branch(
        &self,
        id: &cyphr::PrincipalGenesis,
        row: &cyphr_storage::index::BranchRow,
        token: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.keep_branch(id, row, token)
    }

    fn drop_branch(
        &self,
        id: &cyphr::PrincipalGenesis,
        commit: &cyphr::state::TaggedDigest,
        token: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.drop_branch(id, commit, token)
    }

    fn note_death(
        &self,
        tmb: &coz::Thumbprint,
        cutoff: cyphr::revoke::Cutoff,
        record: Blake3Hash,
        token: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.note_death(tmb, cutoff, record, token)
    }

    fn keep_resync(
        &self,
        id: &cyphr::PrincipalGenesis,
        row: &cyphr_storage::index::ResyncRow,
        token: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        self.inner.keep_resync(id, row, token)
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

/// engine-level scenario. Claim: once an action-only bundle's
/// blobs are durable, the submit cannot report an error, extending the
/// no-error-after-commit guarantee from commits to actions. The index
/// read that fails is the one after the blob write. Turns red if: the
/// response is built from a fallible read after the store.
#[tokio::test]
async fn action_only_no_error_after_store() {
    let (armed, stored) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let e = StorageEngine::new(
        ArmedBlobs {
            inner: MemoryBlobStore::new(),
            armed: armed.clone(),
            stored: stored.clone(),
        },
        TipFailsAfterStore {
            inner: MemoryIndexer::new(),
            stored: stored.clone(),
        },
    );
    // The vector's first line is its genesis commit; its last is one data
    // action on its own, which only a principal with a genesis commit takes.
    let fx = load_golden("actions", "single_action_promotes_ds");
    let (g, id) = genesis_of(&fx);
    let line = |i: usize| -> Vec<Vec<u8>> {
        raw_blobs(&fx["commits"][i])
            .iter()
            .map(|b| serde_json::to_vec(b).unwrap())
            .collect()
    };
    e.push_wire(&id, Some(g.clone()), &wire(&line(0)))
        .await
        .expect("genesis commit");
    let blobs = line(2);

    armed.store(true, Ordering::SeqCst);
    let result = e.push_wire(&id, Some(g), &wire(&blobs)).await;

    assert!(
        stored.load(Ordering::SeqCst),
        "control: the bundle's blobs were stored"
    );
    let result = result.expect("a stored action-only bundle must be reported as stored");
    assert_eq!(result.blob_hashes().len(), blobs.len());
    assert!(result.manifest_hash().is_none());
}
