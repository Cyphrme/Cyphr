//! Keying of stored principals by identity: a principal with no nonce is
//! keyed by its genesis PR, one with a nonce in its genesis commit by its
//! PG, and the index is a cache the blobs rebuild.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::PrincipalGenesis;
use cyphr::replay::WireBundle;
use cyphr_storage::engine::genesis_principal_id;
use test_fixtures::PushWire as _;
use test_fixtures::bundle::genesis_bundle;

use crate::common::*;

fn engine() -> Engine {
    Engine::new(
        cyphr_storage::blob::MemoryBlobStore::new(),
        cyphr_storage::index::MemoryIndexer::new(),
    )
}

/// The wire bundle of commit `i` of `p` (SPEC 4.6.2).
fn commit_wire(p: &cyphr::Principal, i: usize) -> WireBundle {
    WireBundle::of_commit(p.commits().nth(i).expect("commit"))
}

fn signed(g: &Kp, pay: serde_json::Value) -> (Vec<u8>, Vec<u8>, coz::Czd) {
    let bytes = serde_json::to_vec(&pay).expect("pay");
    let (sig, cad) = test_fixtures::sign_unchecked(&g.alg, g.prv(), &bytes).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &g.alg).expect("czd");
    (bytes, sig, czd)
}

/// A principal on `g` whose genesis commit (SPEC 5.1) is: `g` creates
/// itself, inserts `nonce` at the KT root, then `principal/create` (whose
/// PG includes the nonce), followed by `later` commits each inserting one
/// more nonce. Returns it with its key (the PR after the genesis commit)
/// and its PG.
async fn nonce_principal(
    g: &Kp,
    nonce: u8,
    later: u8,
) -> (cyphr::Principal, PrincipalGenesis, PrincipalGenesis) {
    let nonce_pay = |n: u8, now: i64| {
        serde_json::json!({
            "alg": g.alg,
            "id": format!("SHA-256:{}", Base64UrlUnpadded::encode_string(&[n; 32])),
            "now": now, "tmb": g.tmb.to_b64(), "typ": "cyphr.me/cyphr/AT/KT/nonce/create",
        })
    };
    let mut p = cyphr::Principal::implicit(g.key()).await.expect("genesis");
    let mut scope = p.begin_commit();
    scope
        .create_genesis_keys(&g.signer(), &[], NOW, "cyphr.me")
        .await
        .expect("genesis key/create");
    let (pay, sig, czd) = signed(g, nonce_pay(nonce, NOW));
    scope
        .verify_and_apply(&pay, &sig, czd, None)
        .expect("nonce");
    let pg = scope.genesis_id().await.expect("PG");
    scope
        .create_principal(&g.signer(), NOW, "cyphr.me")
        .await
        .expect("principal/create");
    scope
        .finalize_with_software(&g.signer(), NOW, "cyphr.me")
        .await
        .expect("finalize genesis");
    let post_genesis = PrincipalGenesis::from_initial(p.pr()).expect("pr as an id");
    for n in 1..=later {
        let now = NOW + i64::from(n);
        let (pay, sig, czd) = signed(g, nonce_pay(nonce.wrapping_add(n), now));
        let mut scope = p.begin_commit();
        scope
            .verify_and_apply(&pay, &sig, czd, None)
            .expect("nonce");
        scope
            .finalize_with_software(&g.signer(), now, "cyphr.me")
            .await
            .expect("finalize");
    }
    (p, post_genesis, pg)
}

/// Canonical id and commit count of each of `pgs`, as the engine serves them.
async fn resolve_all(
    engine: &Engine,
    pgs: &[PrincipalGenesis],
) -> Vec<(PrincipalGenesis, Option<u64>)> {
    let mut out = Vec::new();
    for pg in pgs {
        let id = engine.canonical_principal_id(pg).await.expect("resolve");
        let count = engine
            .get_tip(pg)
            .await
            .expect("tip")
            .map(|t| t.commit_count);
        out.push((id, count));
    }
    out
}

async fn resolve_one(engine: &Engine, id: &PrincipalGenesis) -> PrincipalGenesis {
    engine.canonical_principal_id(id).await.expect("resolve")
}

/// Claim (I1 and SPEC be0663f 5.1 l764): two principals on one key that
/// differ only by a nonce are two stored principals, each addressed by its
/// own PG, and the index is a cache: after `rebuild_index_from_scratch`
/// from the blobs alone both still resolve, to different ids, with their
/// own commit counts. Turns red if storage keys by the genesis-key tmb
/// (the second principal's commit 0 collides with the first's) or if the
/// rebuilt layout merges them. Control: a PG is not the key's tmb. End to
/// end through `submit_commit` with real signed commits and the durable
/// recovery path. Why storage-level too: the server tests share a red
/// prerequisite (nonce routing) that would mask a keying defect.
#[tokio::test]
async fn rekey_nonce_siblings_stay_distinct_through_a_reindex() {
    let pool = test_fixtures::Pool::load_default();
    let g = Kp::of(&pool, "golden");
    let tmb_id = genesis_principal_id(&cyphr_storage::Genesis::Implicit(g.key())).expect("id");
    let engine = engine();
    let built = [
        nonce_principal(&g, 0x11, 1).await,
        nonce_principal(&g, 0x22, 1).await,
    ];
    assert_ne!(built[0].2, built[1].2, "control: nonces must differ the PG");
    assert_ne!(built[0].2, tmb_id, "control: a PG is not the key's tmb");

    for (p, _, key) in &built {
        for i in 0..2 {
            let r = engine.push_wire(key, None, &commit_wire(p, i)).await;
            assert!(r.is_ok(), "commit {i} of {key} refused: {r:?}");
        }
    }
    let pgs = [built[0].2.clone(), built[1].2.clone()];
    let before = resolve_all(&engine, &pgs).await;
    assert_ne!(before[0].0, before[1].0, "two PGs, one stored principal");
    assert!(before.iter().all(|(_, c)| *c == Some(2)), "{before:?}");
    assert!(
        engine.get_tip(&tmb_id).await.expect("tip").is_none(),
        "the bare key id names a stored principal, but none has no nonce"
    );
    engine.rebuild_index_from_scratch().await.expect("reindex");
    assert_eq!(
        resolve_all(&engine, &pgs).await,
        before,
        "the reindex changed identity"
    );
}

/// Claim: a principal with no nonce is stored under its genesis PR (its PG:
/// the tmb, for an implicit genesis), so it gets the same key on every
/// server, reports that key as its id, and a reindex from the blobs
/// reproduces it. Turns red when the key follows the claim or is the PR
/// after commit 0 (a rev-2 keying), or when the report names anything but
/// the key.
#[tokio::test]
async fn rekey_no_nonce_principal_is_keyed_by_its_genesis_pr() {
    let pool = test_fixtures::Pool::load_default();
    let g = Kp::of(&pool, "golden");
    let tmb = genesis_principal_id(&cyphr_storage::Genesis::Implicit(g.key())).expect("id");
    let mut p = cyphr::Principal::implicit(g.key()).await.expect("genesis");
    let blobs = genesis_bundle(&mut p, &g, &[], NOW)
        .await
        .expect("genesis commit");
    let pr = PrincipalGenesis::from_initial(p.pr()).expect("pr as an id");
    assert_ne!(pr, tmb, "premise: commit 0 moves the PR off the tmb");
    let e = engine();
    let reported = e
        .push_wire(&tmb, None, &blobs)
        .await
        .expect("under tmb")
        .principal_id()
        .clone();
    assert_eq!(reported, tmb, "report is the key");
    assert_eq!(resolve_one(&e, &tmb).await, tmb);
    assert!(
        e.get_tip(&pr).await.expect("tip").is_none(),
        "the PR after commit 0 is no key"
    );
    e.rebuild_index_from_scratch().await.expect("reindex");
    assert_eq!(resolve_one(&e, &tmb).await, tmb);
}

/// Claim: a nonce principal is keyed and reported by its PG, which the
/// nonce in its genesis commit already makes unique (SPEC 5.1 step 3 and
/// "a nonce embedding for a unique PG"): not the genesis tmb, and not the
/// PR after its genesis commit. The reported id stays the PG on every
/// later commit: one id per durable keyspace. Turns red when the key or
/// the report is the post-genesis PR or the tmb.
#[tokio::test]
async fn rekey_nonce_principal_is_keyed_and_reported_by_its_pg() {
    let pool = test_fixtures::Pool::load_default();
    let g = Kp::of(&pool, "golden");
    let tmb = genesis_principal_id(&cyphr_storage::Genesis::Implicit(g.key())).expect("id");
    let (p, post_genesis, pg) = nonce_principal(&g, 0x66, 2).await;
    assert_ne!(
        post_genesis, pg,
        "premise: the PG differs from the post-genesis PR"
    );
    assert_ne!(tmb, pg, "premise: the nonce differs the PG from the tmb");
    let engine = engine();
    let mut reported = Vec::new();
    for i in 0..3 {
        let r = engine.push_wire(&pg, None, &commit_wire(&p, i)).await;
        reported.push(r.expect("commit").principal_id().clone());
    }
    assert_eq!(reported, vec![pg.clone(); 3], "report is the PG");
    assert_eq!(engine.canonical_principal_id(&pg).await.expect("id"), pg);
    let tip = engine.get_tip(&pg).await.expect("tip").expect("stored");
    assert_eq!((tip.principal_id, tip.commit_count), (pg.clone(), 3));
    for other in [&post_genesis, &tmb] {
        assert!(
            engine.get_tip(other).await.expect("tip").is_none(),
            "{other} is no key"
        );
    }
}

/// Claim: a nonce principal claimed by its bare tmb is refused (the tmb is
/// the identity of the single-key, no-nonce principal only), and nothing
/// is stored. Turns red when it is accepted.
#[tokio::test]
async fn rekey_nonce_principal_claimed_by_bare_tmb_is_refused() {
    let pool = test_fixtures::Pool::load_default();
    let g = Kp::of(&pool, "golden");
    let tmb = genesis_principal_id(&cyphr_storage::Genesis::Implicit(g.key())).expect("id");
    let (p, ..) = nonce_principal(&g, 0x55, 0).await;
    let engine = engine();
    let got = engine.push_wire(&tmb, None, &commit_wire(&p, 0)).await;
    assert!(got.is_err(), "accepted: {got:?}");
    assert!(
        cyphr_storage::index::conformance::all_principals(engine.indexer())
            .await
            .expect("list")
            .is_empty()
    );
}
