//! A fault seam over a real engine's stores, shared by the verifier-store
//! conformance harnesses of the server and the CLI (each includes this file
//! by path): while the handle is on, every indexer method and every blob
//! method fails, as a disk that has gone away does.
//!
//! The indexer wrapper forwards every `Indexer` and `IndexerWrite` method.
//! The pin and position methods the verifier store adds are a compile-follow
//! edit: forward each with the same `down()` check, as the others do. That
//! is what makes a read fault reach `pinned` and `position`; it changes
//! nothing about what the suite tests.
#![allow(dead_code)]

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use cyphr::PrincipalGenesis;
use cyphr::revoke::Cutoff;
use cyphr::state::TaggedDigest;
use cyphr_storage::blob::{Blake3Hash, BlobStore, BlobStoreError};
use cyphr_storage::index::{
    BranchRow, CommitRef, Death, DeriveToken, EntityRef, IndexableCommit, Indexer, IndexerError,
    IndexerWrite, PinRow, PositionRow, PrincipalSummary, ResyncRow, TipState,
};

/// Whether the stores are down: shared by every wrapper of one engine.
pub type Down = Arc<AtomicBool>;

/// An indexer that fails every call while `down` is set.
pub struct Faulty<I> {
    pub inner: I,
    pub down: Down,
}

impl<I> Faulty<I> {
    fn down(&self) -> bool {
        self.down.load(Ordering::SeqCst)
    }
}

/// A blob store that fails every call while `down` is set.
pub struct FaultBlobs<B> {
    pub inner: B,
    pub down: Down,
}

impl<B> FaultBlobs<B> {
    fn check(&self) -> Result<(), BlobStoreError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(BlobStoreError::Io(std::io::Error::other("injected fault")));
        }
        Ok(())
    }
}

impl<B: BlobStore> BlobStore for FaultBlobs<B> {
    async fn put(&self, data: &[u8]) -> Result<Blake3Hash, BlobStoreError> {
        self.check()?;
        self.inner.put(data).await
    }

    async fn get(&self, hash: &Blake3Hash) -> Result<Option<Vec<u8>>, BlobStoreError> {
        self.check()?;
        self.inner.get(hash).await
    }

    async fn exists(&self, hash: &Blake3Hash) -> Result<bool, BlobStoreError> {
        self.check()?;
        self.inner.exists(hash).await
    }

    async fn persist(&self) -> Result<(), BlobStoreError> {
        self.check()?;
        self.inner.persist().await
    }

    async fn iter(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<Blake3Hash, BlobStoreError>> + Send>, BlobStoreError>
    {
        self.check()?;
        self.inner.iter().await
    }
}

impl<I: Indexer> Indexer for Faulty<I> {
    fn get_tip(
        &self,
        id: &PrincipalGenesis,
    ) -> impl Future<Output = Result<Option<TipState>, IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.get_tip(id);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn is_pg_established(
        &self,
        id: &PrincipalGenesis,
    ) -> impl Future<Output = Result<bool, IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.is_pg_established(id);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn get_commit_chain(
        &self,
        id: &PrincipalGenesis,
        from: Option<u64>,
        to: Option<u64>,
    ) -> impl Future<Output = Result<Vec<CommitRef>, IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.get_commit_chain(id, from, to);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn resolve_digest(
        &self,
        d: &TaggedDigest,
    ) -> impl Future<Output = Result<Option<EntityRef>, IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.resolve_digest(d);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn is_blob_indexed(
        &self,
        h: &Blake3Hash,
    ) -> impl Future<Output = Result<bool, IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.is_blob_indexed(h);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn is_key_held(&self, t: &str) -> impl Future<Output = Result<bool, IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.is_key_held(t);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn key_holders(
        &self,
        t: &str,
    ) -> impl Future<Output = Result<Vec<cyphr::PrincipalGenesis>, IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.key_holders(t);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn principals_after(
        &self,
        cursor: Option<&PrincipalGenesis>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<PrincipalSummary>, IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.principals_after(cursor, limit);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn branches(
        &self,
        id: &PrincipalGenesis,
    ) -> impl Future<Output = Result<Vec<BranchRow>, IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.branches(id);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn branch_count(
        &self,
        id: &PrincipalGenesis,
    ) -> impl Future<Output = Result<usize, IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.branch_count(id);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn cutoff(
        &self,
        t: &coz::Thumbprint,
    ) -> impl Future<Output = Result<Option<Death>, IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.cutoff(t);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn death_count(&self) -> impl Future<Output = Result<u64, IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.death_count();
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn resyncs(
        &self,
        id: &PrincipalGenesis,
    ) -> impl Future<Output = Result<Vec<ResyncRow>, IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.resyncs(id);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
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
        id: &PrincipalGenesis,
    ) -> impl Future<Output = Result<Vec<cyphr_storage::blob::Blake3Hash>, IndexerError>> + Send
    {
        let down = self.down();
        let ahead = self.inner.fork_records(id);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn pin_of(
        &self,
        url: &str,
    ) -> impl Future<Output = Result<Option<PinRow>, IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.pin_of(url);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn position_of(
        &self,
        id: &PrincipalGenesis,
    ) -> impl Future<Output = Result<Option<PositionRow>, IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.position_of(id);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }
}

impl<I: IndexerWrite> IndexerWrite for Faulty<I> {
    fn check_commit(
        &self,
        c: &IndexableCommit,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.check_commit(c, t);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn index_commit(
        &self,
        c: &IndexableCommit,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.index_commit(c, t);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn replace_chain_from(
        &self,
        id: &PrincipalGenesis,
        sequence: u64,
        commits: &[IndexableCommit],
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.replace_chain_from(id, sequence, commits, t);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn clear(&self, t: &DeriveToken) -> impl Future<Output = Result<(), IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.clear(t);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn set_quarantined(
        &self,
        m: &[(Blake3Hash, String)],
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.set_quarantined(m, t);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn quarantined(
        &self,
    ) -> impl Future<Output = Result<Vec<(Blake3Hash, String)>, IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.quarantined();
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn keep_branch(
        &self,
        id: &PrincipalGenesis,
        row: &BranchRow,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.keep_branch(id, row, t);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn drop_branch(
        &self,
        id: &PrincipalGenesis,
        commit: &TaggedDigest,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.drop_branch(id, commit, t);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn note_death(
        &self,
        tmb: &coz::Thumbprint,
        cutoff: Cutoff,
        record: Blake3Hash,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.note_death(tmb, cutoff, record, t);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn keep_resync(
        &self,
        id: &PrincipalGenesis,
        row: &ResyncRow,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.keep_resync(id, row, t);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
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
        id: &PrincipalGenesis,
        record: &cyphr_storage::blob::Blake3Hash,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.keep_fork_record(id, record, t);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn keep_pin(
        &self,
        url: &str,
        row: &PinRow,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.keep_pin(url, row, t);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }

    fn keep_position(
        &self,
        id: &PrincipalGenesis,
        row: &PositionRow,
        t: &DeriveToken,
    ) -> impl Future<Output = Result<(), IndexerError>> + Send {
        let down = self.down();
        let ahead = self.inner.keep_position(id, row, t);
        async move {
            if down {
                return Err(IndexerError::Backend("injected fault".into()));
            }
            ahead.await
        }
    }
}
