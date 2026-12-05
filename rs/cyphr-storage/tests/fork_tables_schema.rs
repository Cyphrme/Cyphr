//! An index written at the previous schema version (before the fork tables
//! existed) is refused and rebuilt on open, and the engine's answers about
//! the fork state afterwards equal the answers before: the retained
//! rivals, the naked revoke and the resync proof come back from the blobs.

use std::path::Path;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_blob_fjall::FjallBlobStore;
use cyphr_index_fjall::FjallIndexer;
use cyphr_storage::engine::StorageEngine;

mod common;

use common::*;

type Durable = StorageEngine<FjallBlobStore, FjallIndexer>;

fn open(blobs: &Path, index: &Path) -> Durable {
    StorageEngine::new(
        FjallBlobStore::open(blobs).expect("blobs"),
        FjallIndexer::open(index).expect("index"),
    )
}

fn pop_over(signer: &Kp, id: &str, now: i64) -> serde_json::Value {
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": signer.alg, "id": id, "now": now,
        "tmb": signer.tmb.to_b64(), "typ": "cyphr.me/cyphr/resync/create"
    }))
    .expect("pay");
    let (sig, _) = coz::sign_json(&pay, &signer.alg, &signer.prv, &signer.pubb).expect("sign");
    serde_json::json!({
        "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay"),
        "sig": Base64UrlUnpadded::encode_string(&sig),
    })
}

fn revoke_of(k: &Kp, rvk: i64) -> serde_json::Value {
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": k.alg, "now": rvk, "rvk": rvk, "tmb": k.tmb.to_b64(),
        "typ": "cyphr.me/cyphr/key/revoke"
    }))
    .expect("pay");
    let (sig, _) = coz::sign_json(&pay, &k.alg, &k.prv, &k.pubb).expect("sign");
    serde_json::json!({
        "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay"),
        "sig": Base64UrlUnpadded::encode_string(&sig),
        "keys": [{"alg": k.alg, "pub": Base64UrlUnpadded::encode_string(&k.pubb)}],
    })
}

async fn submit(
    rig: &Rig,
    e: &Durable,
    b: &cyphr::replay::WireBundle,
) -> Result<(), cyphr_storage::engine::EngineError> {
    e.submit_commit(&rig.id, Some(rig.genesis.clone()), b)
        .await
        .map(|_| ())
}

/// Every answer the fork state decides, as comparable data.
async fn answers(rig: &Rig, e: &Durable, dead: &Kp) -> String {
    let a = e.assess(&rig.id).await.expect("assess");
    let branches: Vec<_> = e
        .list_branches(&rig.id)
        .await
        .expect("branches")
        .into_iter()
        .map(|b| (b.sequence, b.tip, b.canonical))
        .collect();
    format!(
        "{:?} {:?} {:?} {:?} revoked={} count={} resyncs={:?}",
        a.consensus,
        a.heads,
        a.fork_point,
        branches,
        e.is_revoked(&dead.tmb.to_b64()).await.expect("revoked"),
        e.revoked_count().await.expect("count"),
        e.resyncs(&rig.id).await.expect("resyncs"),
    )
}

/// Rewrite the index's meta record to `version`, as an index of an older
/// build would be stamped.
fn age_index(index_dir: &Path, version: u64) {
    use fjall::{Database, KeyspaceCreateOptions, PersistMode};
    let db = Database::builder(index_dir).open().expect("raw open");
    let meta = db
        .keyspace("index_meta", KeyspaceCreateOptions::default)
        .expect("meta");
    let raw = meta.get(b"index-meta").unwrap().expect("a stamped record");
    let mut rec: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    rec["version"] = version.into();
    meta.insert(b"index-meta", serde_json::to_vec(&rec).unwrap())
        .unwrap();
    db.persist(PersistMode::SyncAll).expect("persist");
}

#[tokio::test]
async fn an_index_of_the_previous_schema_is_rebuilt_with_the_same_answers() {
    let rig = Rig::new(3).await;
    let (blobs, index) = (
        tempfile::tempdir().expect("dir"),
        tempfile::tempdir().expect("dir"),
    );
    let (l, r) = (
        rig.line(2, 2, NOW + 100).await,
        rig.line(2, 2, NOW + 200).await,
    );
    let dead = &rig.keys[0];

    let e = open(blobs.path(), index.path());
    for s in &rig.states[..3] {
        submit(&rig, &e, &last(s)).await.expect("canonical");
    }
    for p in l.iter().chain(&r) {
        let _ = submit(&rig, &e, &last(p)).await;
    }
    e.record_revoke_json(&revoke_of(dead, NOW + 50), NOW + 300)
        .await
        .expect("revoke");
    let pop = pop_over(&rig.golden, &l[1].pr_tagged().expect("pr"), NOW + 400);
    e.submit_resync_json(&rig.id, &pop, &[])
        .await
        .expect("resync");
    let before = answers(&rig, &e, dead).await;
    assert!(
        before.contains("revoked=true count=1"),
        "premise: the fork state is held: {before}"
    );
    drop(e);

    age_index(index.path(), 8);
    let reopened = open(blobs.path(), index.path());
    assert_eq!(answers(&rig, &reopened, dead).await, before);
}
