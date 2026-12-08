//! A spent login challenge is one more engine record, like a spent invite:
//! spent once, and a rebuild from blobs alone neither quarantines nor
//! forgets it.

use cyphr_storage::blob::{BlobStore, MemoryBlobStore};
use cyphr_storage::engine::StorageEngine;
use cyphr_storage::index::MemoryIndexer;

/// Regression pin: a rebuild read the record as an engine blob of an
/// unknown version and quarantined it, so `verify-all` reported one failure
/// per login. Red if the rebuild has no arm for it; also red if a second
/// spend of one nonce is accepted.
#[tokio::test]
async fn a_spent_challenge_is_spent_once_and_a_rebuild_keeps_it_whole() {
    let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    assert!(e.spend_challenge("nonce-a").await.expect("first spend"));
    assert!(
        !e.spend_challenge("nonce-a").await.expect("second spend"),
        "a nonce spends once"
    );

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
        !rebuilt.spend_challenge("nonce-a").await.expect("respend"),
        "the rebuilt store forgot a spent challenge"
    );
}
