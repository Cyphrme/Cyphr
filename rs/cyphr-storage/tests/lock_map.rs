//! The per-principal lock map is bounded by what is in flight, not by
//! what was ever written: an entry lives only while someone holds or
//! waits for it, whether it names a principal or a named point (a revoked
//! key, a pinned principal).
//!
//! Red at eefca3e8: does not compile, `StorageEngine::lock_entries`
//! (test-utils; the number of entries in the engine's lock map) is
//! missing. At that tip the map keeps one entry per principal ever
//! written and one per revoke, so `lock_entries()` would be 2N after the
//! writes below.

use cyphr::replay::WireBundle;
use cyphr_storage::Genesis;
use cyphr_storage::blob::MemoryBlobStore;
use cyphr_storage::engine::{StorageEngine, genesis_principal_id};
use cyphr_storage::index::MemoryIndexer;

mod common;
use common::*;

fn wall() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs(),
    )
    .expect("secs")
}

fn naked_revoke(k: &Kp, rvk: i64) -> serde_json::Value {
    use coz::base64ct::{Base64UrlUnpadded, Encoding};
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": k.alg, "now": rvk, "rvk": rvk, "tmb": k.tmb.to_b64(),
        "typ": "cyphr.me/cyphr/key/revoke"
    }))
    .expect("pay");
    let (sig, _) = coz::sign_json(&pay, &k.alg, &k.prv, &k.pubb).expect("sign");
    serde_json::json!({
        "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay json"),
        "sig": Base64UrlUnpadded::encode_string(&sig),
        "keys": [{"alg": k.alg, "pub": Base64UrlUnpadded::encode_string(&k.pubb)}],
    })
}

/// A principal of its own: a genesis commit by a fresh key.
async fn principal(k: &Kp) -> (cyphr::PrincipalGenesis, Genesis, WireBundle) {
    let genesis = Genesis::Implicit(key_of(k));
    let id = genesis_principal_id(&genesis).expect("id");
    let mut p = cyphr::Principal::implicit(key_of(k))
        .await
        .expect("genesis");
    p.commit_genesis(&signer_of(k), &[], NOW, "cyphr.me")
        .await
        .expect("genesis commit");
    (id, genesis, last(&p))
}

/// After writes to N principals and N revokes, with none in flight, the
/// map is empty.
#[tokio::test]
async fn the_lock_map_is_empty_when_nothing_is_in_flight() {
    for n in [1usize, 8, 40] {
        let e = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
        for _ in 0..n {
            let k = fresh_kp();
            let (id, genesis, bundle) = principal(&k).await;
            e.submit_commit(&id, Some(genesis), &bundle)
                .await
                .expect("genesis");
            e.record_revoke_json(&naked_revoke(&k, NOW), wall())
                .await
                .expect("revoke");
        }
        assert_eq!(
            e.lock_entries(),
            0,
            "{n} principals written and revoked, none in flight"
        );
    }
}

/// Two writers of one principal still serialize: both finish, the chain
/// holds exactly the one commit that won the position, and the map is
/// empty again.
#[tokio::test]
async fn two_writers_of_one_principal_still_serialize() {
    let rig = Rig::new(2).await;
    let e = rig.fed(0).await;
    let (a, b) = (
        last(&rig.states[1]),
        last(&rig.line(0, 1, NOW + 500).await[0]),
    );
    let (ra, rb) = tokio::join!(rig.submit(&e, &a), rig.submit(&e, &b));
    assert_eq!(
        usize::from(ra.is_ok()) + usize::from(rb.is_ok()),
        1,
        "exactly one of two rivals for a position takes it: {ra:?} {rb:?}"
    );
    let tip = e.get_tip(&rig.id).await.expect("tip").expect("a tip");
    assert_eq!(tip.commit_count, 2, "no write was lost or doubled");
    assert_eq!(e.lock_entries(), 0);
}
