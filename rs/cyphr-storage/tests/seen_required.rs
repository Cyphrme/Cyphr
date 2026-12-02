//! A commit manifest records when this node first saw the commit (`seen`),
//! and a self-revoke's cutoff is that time: the manifest without it is
//! malformed, never read as "seen at the epoch" (D9). An engine write
//! stamps `seen` from a clock that reads at least 1.
//!
//! Red at eefca3e8:
//! - `a_manifest_without_seen_is_quarantined`: the manifest is indexed (`seen` is `Option`, absent
//!   reads as 0), so the quarantine assertion fails;
//! - `a_self_revoke_without_seen_makes_no_epoch_cutoff`: the key is dead from `Cutoff(0)`, where
//!   every signature of it ever is refused;
//! - the clock floor is in `clock_floor.rs`, which needs an API that is missing;
//! - `a_legacy_manifest_is_quarantined_not_read`: the rebuild fails whole with
//!   `EngineError::LegacyManifest`.
//!
//! Frame conflict on the last: D9 deletes the legacy-manifest branch and
//! says "the forged-blob refusal stays", while red test 6 says a legacy
//! manifest is quarantined. The two existing tests that assert the
//! `LegacyManifest` error (`manifest_confusion::
//! rebuild_refuses_legacy_manifest_shaped_wire_blobs`,
//! `stored_versions::legacy_store_shared_manifest_is_refused_naming_
//! reingest`) cannot all stand with test 6. This file follows test 6.

use cyphr::revoke::Cutoff;
use cyphr_storage::blob::{Blake3Hash, BlobStore, MemoryBlobStore};
use cyphr_storage::engine::{COMMIT_MANIFEST_PREFIX, EngineError, QuarantineReason, StorageEngine};
use cyphr_storage::index::MemoryIndexer;

mod common;
use common::*;

/// Every blob of `store`.
async fn blobs_of(store: &MemoryBlobStore) -> Vec<(Blake3Hash, Vec<u8>)> {
    let mut out = Vec::new();
    for hash in store.iter().await.expect("iter") {
        let hash = hash.expect("hash");
        out.push((hash, store.get(&hash).await.expect("get").expect("blob")));
    }
    out
}

/// The commit manifests of `blobs`: hash, and JSON of the manifest.
fn commit_manifests(blobs: &[(Blake3Hash, Vec<u8>)]) -> Vec<(Blake3Hash, serde_json::Value)> {
    blobs
        .iter()
        .filter_map(|(h, b)| {
            let json = b.strip_prefix(COMMIT_MANIFEST_PREFIX)?;
            Some((*h, serde_json::from_slice(json).expect("manifest json")))
        })
        .collect()
}

/// A store holding `blobs` with the commit manifest of sequence `at`
/// rewritten by `edit` (its old blob dropped); returns the store and the
/// new manifest's hash.
async fn with_edited_manifest(
    blobs: &[(Blake3Hash, Vec<u8>)],
    at: u64,
    edit: impl Fn(&mut serde_json::Value),
) -> (MemoryBlobStore, Blake3Hash) {
    let store = MemoryBlobStore::new();
    let mut edited = None;
    for (hash, bytes) in blobs {
        if let Some(json) = bytes.strip_prefix(COMMIT_MANIFEST_PREFIX) {
            let mut value: serde_json::Value = serde_json::from_slice(json).expect("json");
            if value["commit"]["sequence"] == at {
                edit(&mut value);
                let mut out = COMMIT_MANIFEST_PREFIX.to_vec();
                serde_json::to_writer(&mut out, &value).expect("json");
                edited = Some(store.put(&out).await.expect("put"));
                continue;
            }
        }
        let _ = hash;
        store.put(bytes).await.expect("put");
    }
    (store, edited.expect("a manifest at that sequence"))
}

#[tokio::test]
async fn a_manifest_without_seen_is_quarantined() {
    let rig = Rig::new(2).await;
    let e = rig.fed(1).await;
    let blobs = blobs_of(e.blob_store()).await;
    assert!(
        commit_manifests(&blobs)
            .iter()
            .all(|(_, m)| m["seen"].is_i64()),
        "control: the engine records `seen` in every manifest"
    );

    let (store, hash) = with_edited_manifest(&blobs, 1, |m| {
        m.as_object_mut().expect("object").remove("seen");
    })
    .await;
    let rebuilt = StorageEngine::new(store, MemoryIndexer::new());
    let report = rebuilt.rebuild_index_with_report().await.expect("rebuild");
    assert!(
        report
            .quarantined
            .iter()
            .any(|q| q.manifest == hash && matches!(q.reason, QuarantineReason::Malformed(_))),
        "a manifest with no `seen` was read: {:?}",
        report.quarantined
    );
}

/// A key a commit revokes by its own signature is dead from the commit's
/// `seen`: control with `seen`, and with it removed the manifest is
/// quarantined and the key is not dead from the epoch.
#[tokio::test]
async fn a_self_revoke_without_seen_makes_no_epoch_cutoff() {
    let rig = Rig::new(2).await;
    let e = rig.fed(1).await;
    let k = &rig.keys[0];
    let mut legit = rig.states[1].fork().await.expect("fork");
    revoke_in_chain(&mut legit, k, &rig.golden, NOW + 10).await;
    rig.submit(&e, &last(&legit)).await.expect("c2 revokes K");
    let blobs = blobs_of(e.blob_store()).await;
    let seen = commit_manifests(&blobs)
        .into_iter()
        .find(|(_, m)| m["commit"]["sequence"] == 2)
        .and_then(|(_, m)| m["seen"].as_i64())
        .expect("the revoking commit's manifest records seen");
    assert!(seen >= 1);

    let copy = {
        let (s, _) = with_edited_manifest(&blobs, 2, |_| {}).await;
        s
    };
    let rebuilt = StorageEngine::new(copy, MemoryIndexer::new());
    rebuilt.rebuild_index_with_report().await.expect("rebuild");
    assert_eq!(
        rebuilt.cutoff_of(&k.tmb).await.expect("cutoff"),
        Some(Cutoff(seen)),
        "control: the cutoff of a self-revoke is its manifest's `seen`"
    );

    let (store, hash) = with_edited_manifest(&blobs, 2, |m| {
        m.as_object_mut().expect("object").remove("seen");
    })
    .await;
    let rebuilt = StorageEngine::new(store, MemoryIndexer::new());
    let report = rebuilt.rebuild_index_with_report().await.expect("rebuild");
    assert!(
        report.quarantined.iter().any(|q| q.manifest == hash),
        "the manifest with no `seen` is quarantined: {:?}",
        report.quarantined
    );
    assert_ne!(
        rebuilt.cutoff_of(&k.tmb).await.expect("cutoff"),
        Some(Cutoff(0)),
        "a manifest with no `seen` killed a key from the epoch"
    );
}

/// `K` revokes itself inside a commit that `finalizer` closes.
async fn revoke_in_chain(p: &mut cyphr::Principal, k: &Kp, finalizer: &Kp, now: i64) {
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": k.alg, "now": now, "rvk": now, "tmb": k.tmb.to_b64(),
        "typ": "cyphr.me/cyphr/key/revoke"
    }))
    .expect("pay");
    let (sig, cad) = coz::sign_json(&pay, &k.alg, &k.prv, &k.pubb).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &k.alg).expect("czd");
    let mut scope = p.begin_commit();
    scope
        .verify_and_apply(&pay, &sig, czd, None)
        .expect("applies");
    scope
        .finalize_with_software(&signer_of(finalizer), now, "cyphr.me")
        .await
        .expect("finalizes");
}

/// A manifest of the shape before manifests had a keyspace (a `kind` and a
/// `commit`, kept as a plain blob) is quarantined, and the rebuild reads
/// the rest: it is no longer a reason to fail the whole rebuild.
#[tokio::test]
async fn a_legacy_manifest_is_quarantined_not_read() {
    let rig = Rig::new(2).await;
    let e = rig.fed(1).await;
    let blobs = blobs_of(e.blob_store()).await;
    let mut legacy = commit_manifests(&blobs)
        .into_iter()
        .find(|(_, m)| m["commit"]["sequence"] == 1)
        .map(|(_, m)| m)
        .expect("manifest");
    let object = legacy.as_object_mut().expect("object");
    for field in ["shape", "seen", "embedded"] {
        object.remove(field);
    }
    let plain = serde_json::to_vec(&legacy).expect("json");

    let store = MemoryBlobStore::new();
    for (_, bytes) in blobs
        .iter()
        .filter(|(_, b)| !b.starts_with(COMMIT_MANIFEST_PREFIX))
    {
        store.put(bytes).await.expect("put");
    }
    let hash = store.put(&plain).await.expect("put");
    let rebuilt = StorageEngine::new(store, MemoryIndexer::new());
    let report = match rebuilt.rebuild_index_with_report().await {
        Ok(report) => report,
        Err(EngineError::LegacyManifest { .. }) => {
            panic!("a legacy manifest fails the whole rebuild instead of being quarantined")
        },
        Err(other) => panic!("rebuild: {other}"),
    };
    assert!(
        report.quarantined.iter().any(|q| q.manifest == hash),
        "the legacy manifest is not listed: {:?}",
        report.quarantined
    );
    assert!(
        rebuilt.get_tip(&rig.id).await.expect("tip").is_none(),
        "a legacy manifest was read"
    );
}
