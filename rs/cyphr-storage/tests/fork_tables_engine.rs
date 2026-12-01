//! The engine keeps its fork state in the index's tables, not in maps of
//! its own (I1, R3): what it retains as rival branches, the naked revokes
//! it accepts and the resync proofs it holds are each a row the index can
//! be asked for, and the rows name blobs that are in the store.
//!
//! Red until `Indexer` gains `branches`, `branch_count`, `cutoff`,
//! `death_count` and `resyncs`.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::revoke::Cutoff;
use cyphr_storage::blob::BlobStore;
use cyphr_storage::index::Indexer;

mod common;

use common::*;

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

/// A principal in Error (two lines of two commits over commit 2), the
/// retained rival line, a naked revoke of one of its keys and a resync
/// proof that settles the fork.
#[tokio::test]
async fn the_index_holds_what_the_engine_retained_revoked_and_resynced() {
    let rig = Rig::new(3).await;
    let e = rig.fed(2).await;
    let l = rig.line(2, 2, NOW + 100).await;
    let r = rig.line(2, 2, NOW + 200).await;
    for p in &l {
        rig.submit(&e, &last(p)).await.expect("first line");
    }
    for p in &r {
        let _ = rig.submit(&e, &last(p)).await;
    }
    assert!(rig.verdict(&e).await.0, "premise: both extended is Error");

    let listed = e.list_branches(&rig.id).await.expect("branches");
    let retained: Vec<_> = listed.iter().filter(|b| !b.canonical).collect();
    assert!(!retained.is_empty(), "premise: a rival is retained");
    let ix = e.indexer();
    assert_eq!(
        ix.branch_count(&rig.id).await.expect("count"),
        retained.len(),
        "the branch table and the engine's list agree"
    );
    assert_eq!(
        ix.branches(&rig.id).await.expect("rows").len(),
        retained.len()
    );

    let dead = &rig.keys[0];
    assert_eq!(ix.death_count().await.expect("count"), 0);
    e.record_revoke_json(&revoke_of(dead, NOW + 50), NOW + 300)
        .await
        .expect("revoke");
    let (cutoff, record) = ix
        .cutoff(&dead.tmb)
        .await
        .expect("cutoff")
        .expect("the revoked key has a row");
    assert_eq!(cutoff, Cutoff(NOW + 300), "the cutoff is the receipt time");
    assert!(
        e.blob_store().exists(&record).await.expect("exists"),
        "the row names the revoke record, a blob in the store"
    );
    assert_eq!(ix.death_count().await.expect("count"), 1);

    assert!(ix.resyncs(&rig.id).await.expect("rows").is_empty());
    let pop = pop_over(&rig.golden, &l[1].pr_tagged().expect("pr"), NOW + 400);
    e.submit_resync_json(&rig.id, &pop, &[])
        .await
        .expect("resync");
    assert_eq!(ix.resyncs(&rig.id).await.expect("rows").len(), 1);
}
