//! The fork state an engine answers from does not depend on how it came
//! to hold it (I1): the retained rivals, the naked revokes and the resync
//! proofs give the same answers live, after a restart that keeps the index,
//! and after the index is deleted and rebuilt from the blobs; and a rival
//! is judged the same at any fork depth whatever the engine keeps of past
//! states.
//!
//! These hold at fb0ef78d, where the engine rebuilds its maps at open, and
//! must hold when the maps become index tables: they are the guard K2's
//! moves are made under, not red tests.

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

/// Live, after a restart with the index kept, and after the index is
/// deleted, the answers are the same, in Error with a rival and a revoke
/// and again once a resync proof has settled the fork.
#[tokio::test]
async fn fork_state_answers_survive_restart_and_index_loss() {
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
    let in_error = answers(&rig, &e, dead).await;
    assert!(in_error.starts_with("Error"), "premise: {in_error}");
    drop(e);

    let kept = open(blobs.path(), index.path());
    assert_eq!(answers(&rig, &kept, dead).await, in_error, "restart");
    drop(kept);

    std::fs::remove_dir_all(index.path()).expect("delete the index");
    std::fs::create_dir(index.path()).expect("empty index");
    let rebuilt = open(blobs.path(), index.path());
    assert_eq!(answers(&rig, &rebuilt, dead).await, in_error, "rebuild");

    let pop = pop_over(&rig.golden, &l[1].pr_tagged().expect("pr"), NOW + 400);
    rebuilt
        .submit_resync_json(&rig.id, &pop, &[])
        .await
        .expect("resync");
    let settled = answers(&rig, &rebuilt, dead).await;
    assert!(settled.starts_with("Active"), "premise: {settled}");
    drop(rebuilt);

    let again = open(blobs.path(), index.path());
    assert_eq!(answers(&rig, &again, dead).await, settled, "restart");
    drop(again);
    std::fs::remove_dir_all(index.path()).expect("delete the index");
    std::fs::create_dir(index.path()).expect("empty index");
    let rebuilt = open(blobs.path(), index.path());
    assert_eq!(answers(&rig, &rebuilt, dead).await, settled, "rebuild");
}

/// A rival over a fork point at any depth under the tip gets the same
/// answer from an engine that keeps recent states as from one that keeps
/// none, so every rival is verified from storage.
#[tokio::test]
async fn a_rival_is_judged_the_same_at_any_depth_whatever_the_engine_keeps() {
    let rig = Rig::new(6).await;
    for fork_point in 0..5 {
        let rival = rig.line(fork_point, 1, NOW + 100).await;
        let mut seen = Vec::new();
        for kept in [0, 1, 64] {
            let e = rig.fed(5).await.with_kept_states(kept);
            let outcome = rig.submit(&e, &last(&rival[0])).await;
            let a = e.assess(&rig.id).await.expect("assess");
            seen.push(format!(
                "{outcome:?} {:?} {:?} {:?}",
                a.consensus, a.heads, a.fork_point
            ));
        }
        assert!(
            seen.windows(2).all(|w| w[0] == w[1]),
            "fork at {fork_point}: {seen:#?}"
        );
    }
}
