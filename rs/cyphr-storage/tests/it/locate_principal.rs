//! `locate_principal` keeps apart a digest no principal held and one that
//! several held: `GET /tip?pr=` answers the second 409, where the embedding
//! locator (`principal_named`) fails closed on both.
//!
//! Why storage-level: two honest chains never hold one Principal Root (a
//! PR is a function of the whole history), so no HTTP scenario reaches the
//! case. The seam is an indexer that names a second holder of a root; it
//! forwards every other method, so a new `Indexer`/`IndexerWrite` method
//! needs a forwarding line each here: a compile-follow edit, not a change to
//! what is tested.

use std::future::Future;

use cyphr::PrincipalGenesis;
use test_fixtures::PushWire as _;
use cyphr::revoke::Cutoff;
use cyphr::state::{HashAlg, TaggedDigest};
use cyphr_storage::blob::{Blake3Hash, MemoryBlobStore};
use cyphr_storage::engine::{Located, StorageEngine};
use cyphr_storage::index::{
    BranchRow, CommitRef, Death, DeriveToken, EntityRef, IndexableCommit, Indexer, IndexerError,
    IndexerWrite, MemoryIndexer, PrincipalSummary, ResyncRow, TipState,
};

use crate::common::*;

/// A [`MemoryIndexer`] that names a second, invented holder of `shared`'s
/// principal root, as an index would after a store fault or a collision.
struct TwinHolders {
    inner: MemoryIndexer,
    shared: TaggedDigest,
    twin: PrincipalGenesis,
}

impl Indexer for TwinHolders {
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

    fn resolve_digest_holders(
        &self,
        d: &TaggedDigest,
    ) -> impl Future<Output = Result<Vec<EntityRef>, IndexerError>> + Send {
        let held = self.inner.resolve_digest_holders(d);
        let twin = (*d == self.shared).then(|| self.twin.clone());
        async move {
            let mut holders = held.await?;
            if let Some(twin) = twin {
                let mut second = holders.first().cloned().ok_or_else(|| {
                    IndexerError::Backend("the shared root has no holder to copy".into())
                })?;
                second.pg = Some(twin);
                holders.push(second);
            }
            Ok(holders)
        }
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

impl IndexerWrite for TwinHolders {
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

/// Control: a root one principal held names that principal.
#[tokio::test]
async fn a_root_one_principal_held_names_it() {
    let (e, rig, shared, _) = engine_with_twin(false).await;
    assert_eq!(
        e.locate_principal(&shared).await.expect("locate"),
        Located::One(rig.id.clone())
    );
    assert_eq!(
        e.principal_named(&shared.to_string())
            .await
            .expect("named"),
        Some(rig.id)
    );
}

/// A root no principal held names none, and a root several held names
/// several; the embedding locator reads both as no principal.
#[tokio::test]
async fn a_root_several_principals_held_names_several() {
    let (e, _, shared, _) = engine_with_twin(true).await;
    assert_eq!(
        e.locate_principal(&shared).await.expect("locate"),
        Located::Several
    );
    assert_eq!(
        e.principal_named(&shared.to_string())
            .await
            .expect("named"),
        None,
        "the embedding locator fails closed (SPEC 10.3)"
    );
    let unknown = TaggedDigest::new(HashAlg::Sha256, vec![9; 32])
        .expect("a digest");
    assert_eq!(
        e.locate_principal(&unknown).await.expect("locate"),
        Located::None
    );
}

async fn engine_with_twin(
    twin_holds: bool,
) -> (
    StorageEngine<MemoryBlobStore, TwinHolders>,
    Rig,
    TaggedDigest,
    PrincipalGenesis,
) {
    let rig = Rig::new(3).await;
    let shared: TaggedDigest = rig.states[2]
        .pr_tagged()
        .expect("pr")
        .parse()
        .expect("a labelled root");
    let twin = PrincipalGenesis::from_digest(HashAlg::Sha256, vec![7; 32]).expect("an id");
    let e = StorageEngine::new(
        MemoryBlobStore::new(),
        TwinHolders {
            inner: MemoryIndexer::new(),
            // A digest no commit has, unless the twin is wanted.
            shared: if twin_holds {
                shared.clone()
            } else {
                TaggedDigest::new(HashAlg::Sha256, vec![8; 32]).expect("a digest")
            },
            twin: twin.clone(),
        },
    );
    for s in &rig.states[..3] {
        e.push_wire(&rig.id, Some(rig.genesis.clone()), &last(s))
            .await
            .expect("canonical");
    }
    (e, rig, shared, twin)
}
