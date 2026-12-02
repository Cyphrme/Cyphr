//! A write when the engine's clock reads below 1 is refused, as the
//! core's `check_now` refuses it, and nothing of it is stored (D9: `seen`
//! is a required, positive time).
//!
//! Red at eefca3e8: does not compile.
//! `StorageEngine::with_clock(cyphr::principal::Clock)` (the engine's
//! source of `seen`; `system_clock` by default) is missing. At that tip
//! the write is stamped `seen: 0` and accepted.

use cyphr_storage::blob::{BlobStore, MemoryBlobStore};
use cyphr_storage::engine::COMMIT_MANIFEST_PREFIX;

mod common;
use common::*;

/// A write when the clock reads below 1 is refused (as the core's
/// `check_now` refuses it), and nothing of it is stored; with a sane
/// clock the same write is accepted and its manifest records that clock.
#[tokio::test]
async fn a_write_with_the_clock_below_one_is_refused() {
    let rig = Rig::new(1).await;
    for clock in [0i64, -5] {
        let e = rig
            .engine()
            .with_clock(if clock == 0 { || 0 } else { || -5 });
        let answer = rig.submit(&e, &last(&rig.states[0])).await;
        assert!(answer.is_err(), "clock {clock}: the write was accepted");
        assert_eq!(
            e.stored_bytes(),
            0,
            "clock {clock}: a refusal stores nothing"
        );
    }
    let e = rig.engine().with_clock(|| 1_700_000_123);
    rig.submit(&e, &last(&rig.states[0]))
        .await
        .expect("a sane clock is accepted");
    let seen = manifest_seen(e.blob_store()).await;
    assert_eq!(seen, Some(1_700_000_123));
}

/// The `seen` of the one commit manifest `store` holds.
async fn manifest_seen(store: &MemoryBlobStore) -> Option<i64> {
    for hash in store.iter().await.expect("iter") {
        let bytes = store
            .get(&hash.expect("hash"))
            .await
            .expect("get")
            .expect("blob");
        if let Some(json) = bytes.strip_prefix(COMMIT_MANIFEST_PREFIX) {
            let m: serde_json::Value = serde_json::from_slice(json).expect("json");
            return m["seen"].as_i64();
        }
    }
    None
}
