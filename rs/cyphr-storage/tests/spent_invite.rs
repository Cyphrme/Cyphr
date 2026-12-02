//! A spent invite is one more record type in the engine's store, by the
//! pattern the revoke, resync, pin and position records follow (Q5): spent
//! once, refused on a second spend, and still spent after a restart and
//! after a rebuild from blobs alone.
//!
//! Red at eefca3e8: does not compile. The missing API, on `StorageEngine`:
//! - `spend_invite(&self, token_hash: &[u8; 32]) -> Result<(), EngineError>` (the SHA-256 of the
//!   invite token, as the server's invite file lists it; `Ok` the first time, an error for a hash
//!   already spent);
//! - `is_invite_spent(&self, token_hash: &[u8; 32]) -> Result<bool, EngineError>`.
//!
//! The admission database that holds this today lives in the server
//! (`cyphr-server/src/admission.rs`), so the engine has no notion of it.

use cyphr_blob_fjall::FjallBlobStore;
use cyphr_index_fjall::FjallIndexer;
use cyphr_storage::blob::{BlobStore, MemoryBlobStore};
use cyphr_storage::engine::StorageEngine;
use cyphr_storage::index::MemoryIndexer;

const A: [u8; 32] = [0xA1; 32];
const B: [u8; 32] = [0xB2; 32];

#[tokio::test]
async fn an_invite_is_spent_once() {
    let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    assert!(
        !e.is_invite_spent(&A).await.expect("read"),
        "unspent at first"
    );
    e.spend_invite(&A).await.expect("the first spend");
    assert!(e.is_invite_spent(&A).await.expect("read"));
    assert!(
        e.spend_invite(&A).await.is_err(),
        "a second spend of one token was accepted"
    );
    assert!(
        !e.is_invite_spent(&B).await.expect("read"),
        "spending one token spent another"
    );
    e.spend_invite(&B).await.expect("another token spends");
}

/// Across a restart (the same durable stores reopened by a new engine)
/// the spend stands.
#[tokio::test]
async fn a_spent_invite_survives_a_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (blobs, index) = (dir.path().join("blobs"), dir.path().join("index"));
    {
        let e = StorageEngine::new(
            FjallBlobStore::open(&blobs).expect("blobs"),
            FjallIndexer::open(&index).expect("index"),
        );
        e.spend_invite(&A).await.expect("spend");
    }
    let e = StorageEngine::new(
        FjallBlobStore::open(&blobs).expect("blobs"),
        FjallIndexer::open(&index).expect("index"),
    );
    assert!(e.is_invite_spent(&A).await.expect("read"), "forgotten");
    assert!(
        e.spend_invite(&A).await.is_err(),
        "spent again after a restart"
    );
    assert!(!e.is_invite_spent(&B).await.expect("read"));
}

/// The record is the truth (I1): an engine over a copy of the blobs and a
/// fresh, empty index rebuilds the spend, and nothing is quarantined.
#[tokio::test]
async fn a_spent_invite_survives_a_rebuild_from_blobs_alone() {
    let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    e.spend_invite(&A).await.expect("spend");

    let copy = MemoryBlobStore::new();
    for hash in e.blob_store().iter().await.expect("iter") {
        let blob = e
            .blob_store()
            .get(&hash.expect("hash"))
            .await
            .expect("get")
            .expect("blob");
        copy.put(&blob).await.expect("put");
    }
    let rebuilt = StorageEngine::new(copy, MemoryIndexer::new());
    let report = rebuilt
        .rebuild_index_from_scratch_with_report()
        .await
        .expect("rebuild");
    assert!(report.quarantined.is_empty(), "{:?}", report.quarantined);
    assert!(
        rebuilt.is_invite_spent(&A).await.expect("read"),
        "forgotten"
    );
    assert!(rebuilt.spend_invite(&A).await.is_err());
    assert!(!rebuilt.is_invite_spent(&B).await.expect("read"));
}
