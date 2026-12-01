//! The engine holds no fork state in memory: after it ingests N principals,
//! each with a retained rival, a naked revoke and a resync proof, none of
//! its in-memory stores (the branch map, the death set, the resync set) has
//! an entry, for any N (I1: the index tables and the blobs are the state).
//!
//! The seam named for this, under `test-utils` beside `kept_hits` and
//! `forks_cached`, each an entry count of the structure at
//! `engine/branches.rs:419`, `engine/death.rs:44` and `engine/resync.rs:15`:
//!
//! - `StorageEngine::resident_branches() -> usize`: retained rivals held in the branch map;
//! - `StorageEngine::resident_deaths() -> usize`: keys in the death set;
//! - `StorageEngine::resident_resyncs() -> usize`: proofs in the resync set.
//!
//! Red by not compiling until they exist, then red while any of the three
//! grows with N. An implementation that keeps a bounded cache instead
//! reports its size and must show it does not grow with N: the assertion
//! is against N, so it compares N = 1 with N = 5 as well as with zero.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_storage::Genesis;
use cyphr_storage::blob::MemoryBlobStore;
use cyphr_storage::index::MemoryIndexer;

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

/// Ingest `n` principals, each its own genesis key: a genesis commit, two
/// lines of two commits over it (Error), a naked revoke of a key it holds
/// and a resync proof asserting one line's tip. Returns the three counts.
async fn counts_after(n: usize) -> (usize, usize, usize) {
    let e = StorageEngine::<MemoryBlobStore, MemoryIndexer>::new(
        MemoryBlobStore::new(),
        MemoryIndexer::new(),
    );
    for i in 0..n {
        let k = fresh_kp();
        let genesis = Genesis::Implicit(key_of(&k));
        let id = cyphr_storage::engine::genesis_principal_id(&genesis).expect("id");
        let mut base = cyphr::Principal::implicit(key_of(&k))
            .await
            .expect("genesis");
        let now = NOW + 1000 * i as i64;
        base.commit_genesis(&signer_of(&k), &[], now, "cyphr.me")
            .await
            .expect("genesis commit");
        let line = |salt: i64| {
            let base = &base;
            let k = &k;
            async move {
                let mut p = base.fork().await.expect("fork");
                let mut out = Vec::new();
                for j in 0..2 {
                    create_key(&mut p, k, &fresh_kp(), now + salt + j).await;
                    out.push(last(&p));
                }
                (p, out)
            }
        };
        let (l_tip, l) = line(100).await;
        let (_, r) = line(200).await;
        let sub = |b| {
            let (e, id, genesis) = (&e, &id, &genesis);
            async move { e.submit_commit(id, Some(genesis.clone()), b).await }
        };
        let first = last(&base);
        sub(&first).await.expect("genesis");
        for b in &l {
            sub(b).await.expect("line");
        }
        for b in &r {
            let _ = sub(b).await;
        }
        let victim = fresh_kp();
        e.record_revoke_json(&revoke_of(&victim, now + 50), now + 300)
            .await
            .expect("revoke");
        let pop = pop_over(&k, &l_tip.pr_tagged().expect("pr"), now + 400);
        e.submit_resync_json(&id, &pop, &[]).await.expect("resync");
    }
    (
        e.resident_branches(),
        e.resident_deaths(),
        e.resident_resyncs(),
    )
}

use cyphr_storage::engine::StorageEngine;

#[tokio::test]
async fn no_in_memory_fork_store_has_a_length_that_depends_on_the_principals() {
    let one = counts_after(1).await;
    let five = counts_after(5).await;
    assert_eq!(one, five, "a store grows with N: N=1 {one:?}, N=5 {five:?}");
    assert_eq!(five, (0, 0, 0), "the in-memory stores are gone");
}
