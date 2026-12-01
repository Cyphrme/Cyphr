//! The engine holds no unbounded structure for what it ingests: after it
//! ingests N principals, each with a retained rival, a naked revoke and a
//! resync proof, every structure it does hold (the fork-read cache, the
//! kept states, the rival search's state cache) stands at or under its
//! capacity, for N above that capacity (I1: the index tables and the
//! blobs are the state, and what memory holds is a bounded read cache).
//! That the fork state itself is rows of the index is pinned by
//! `fork_tables_engine.rs`.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
/// Each structure's capacity, below the number of principals ingested.
const CAPACITY: usize = 2;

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
/// and a resync proof asserting one line's tip. Returns what the engine
/// holds in memory: (fork reads, kept states, cached states).
async fn counts_after(n: usize) -> (usize, usize, usize) {
    let e = StorageEngine::<MemoryBlobStore, MemoryIndexer>::new(
        MemoryBlobStore::new(),
        MemoryIndexer::new(),
    )
    .with_kept_states(CAPACITY);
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
    (e.forks_cached(), e.kept_len(), e.state_cache_len())
}

use cyphr_storage::engine::StorageEngine;

#[tokio::test]
async fn every_structure_the_engine_holds_stays_within_its_capacity() {
    let counts = counts_after(CAPACITY + 3).await;
    assert!(
        counts.0 <= CAPACITY && counts.1 <= CAPACITY && counts.2 <= CAPACITY,
        "(fork reads, kept states, cached states) {counts:?} over capacity {CAPACITY}"
    );
}
