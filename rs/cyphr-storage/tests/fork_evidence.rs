//! What a verifier keeps of a principal's fork lives in the blob store (I1):
//! the evidence items it noted and the fact that it could not keep every
//! commit, per principal, exactly as noted. Rebuilding the index from the
//! blobs brings back what the index named, so nothing the index forgot is
//! lost.

mod common;
use common::*;
use cyphr_storage::blob::BlobStore;
use cyphr_storage::engine::{EngineError, RecordKind};
use cyphr_storage::index::{Indexer, IndexerWrite};

/// Claim: items are kept per principal, byte for byte, once each, in byte
/// order; the overflow fact is kept once and is the principal's alone.
///
/// Turns red if an item is altered, kept twice, read for another principal,
/// or the marker is read as another principal's or as an item.
#[tokio::test]
async fn items_and_the_overflow_fact_are_kept_per_principal() {
    let one = Rig::new(1).await;
    let two: cyphr::PrincipalGenesis = "SHA-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        .parse()
        .expect("labelled id");
    let e = one.engine();
    assert!(e.fork_items(&one.id).await.expect("reads").is_empty());
    assert!(!e.fork_overflowed(&one.id).await.expect("reads"));

    for item in [&b"b-item"[..], b"a-item", b"b-item", &[0, 255, 7]] {
        e.note_fork_item(&one.id, item).await.expect("notes");
    }
    e.note_fork_overflow(&one.id).await.expect("notes");
    e.note_fork_overflow(&one.id).await.expect("again");

    assert_eq!(
        e.fork_items(&one.id).await.expect("reads"),
        vec![vec![0, 255, 7], b"a-item".to_vec(), b"b-item".to_vec()],
    );
    assert!(e.fork_overflowed(&one.id).await.expect("reads"));
    assert!(e.fork_items(&two).await.expect("reads").is_empty());
    assert!(!e.fork_overflowed(&two).await.expect("reads"));
}

/// Claim (I1): after the index is cleared and rebuilt from the blob store,
/// the principal's items and overflow fact read back exactly as before.
///
/// Turns red if a fork record is not refilled into the index by a rebuild.
#[tokio::test]
async fn a_rebuild_from_the_blobs_reproduces_what_was_kept() {
    let rig = Rig::new(1).await;
    let e = rig.engine();
    e.note_fork_item(&rig.id, b"one").await.expect("notes");
    e.note_fork_item(&rig.id, b"two").await.expect("notes");
    e.note_fork_overflow(&rig.id).await.expect("notes");
    let before = e.fork_items(&rig.id).await.expect("reads");

    e.indexer()
        .clear(&cyphr_storage::index::DeriveToken::for_conformance_tests())
        .await
        .expect("clear");
    assert!(
        e.indexer()
            .fork_records(&rig.id)
            .await
            .expect("rows")
            .is_empty(),
        "the index forgot them"
    );
    e.rebuild_index_from_manifests().await.expect("rebuilds");

    assert_eq!(e.fork_items(&rig.id).await.expect("reads"), before);
    assert!(e.fork_overflowed(&rig.id).await.expect("reads"));
}

/// Claim: a row that names a record the blob store does not hold is a fault,
/// never an empty answer.
///
/// Turns red if a missing record reads as no evidence.
#[tokio::test]
async fn a_row_without_its_record_is_a_fault_not_absence() {
    let rig = Rig::new(1).await;
    let e = rig.engine();
    let missing = cyphr_storage::blob::Blake3Hash::from_bytes([9; 32]);
    e.indexer()
        .keep_fork_record(
            &rig.id,
            &missing,
            &cyphr_storage::index::DeriveToken::for_conformance_tests(),
        )
        .await
        .expect("row");
    assert!(matches!(
        e.fork_items(&rig.id).await,
        Err(EngineError::MalformedBlob(_))
    ));
    assert!(e.fork_overflowed(&rig.id).await.is_err());
}

/// Claim: a fork record that cannot be read fails the rebuild, so the
/// evidence or overflow fact it held cannot vanish unseen.
///
/// Turns red if a rebuild quarantines the record and carries on.
#[tokio::test]
async fn a_rebuild_does_not_drop_a_corrupt_fork_record() {
    let rig = Rig::new(1).await;
    let e = rig.engine();
    e.note_fork_item(&rig.id, b"one").await.expect("notes");
    let corrupt = [RecordKind::Fork.prefix(), b"{not a record"].concat();
    e.blob_store().put(&corrupt).await.expect("puts");

    assert!(matches!(
        e.rebuild_index_from_manifests().await,
        Err(EngineError::MalformedBlob(_))
    ));
}
