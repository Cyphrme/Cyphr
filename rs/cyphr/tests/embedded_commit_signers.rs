//! History replay judges an embedded signer at the commit's own `now`; a
//! new submission is judged at B's tip (the engine's
//! `backdated_commit_by_a_removed_key_is_refused` and the core's
//! `a_removed_key_of_b_cannot_newly_authorize_and_old_verdicts_stand` pin that half).

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::replay::WireBundle;
use cyphr::signer::SoftwareSigner;
use cyphr::{Key, Principal, Tip, TipSource, Tracking};
use serde_json::json;

const T: i64 = 1_700_000_000;

struct Kp {
    alg: String,
    pubb: Vec<u8>,
    prv: Vec<u8>,
    tmb: coz::Thumbprint,
}

fn pool_key(name: &str) -> Kp {
    let path =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/keys/pool.toml");
    let pool = test_fixtures::Pool::load(&path).expect("pool");
    let pk = pool.get(name).expect("key in pool");
    let d = |s: &str| Base64UrlUnpadded::decode_vec(s).expect("b64");
    Kp {
        alg: pk.alg.clone(),
        pubb: d(&pk.pub_key),
        // A key only ever introduced (never a signer) has no private half.
        prv: pk.prv.as_deref().map(d).unwrap_or_default(),
        tmb: pk.compute_tmb().expect("tmb"),
    }
}

fn key_of(k: &Kp) -> Key {
    Key::new(k.alg.clone(), k.tmb.clone(), k.pubb.clone()).expect("key binds its tmb")
}

fn software(k: &Kp) -> SoftwareSigner {
    SoftwareSigner::new(&k.alg, &k.prv, &k.pubb, &k.tmb)
}

type Signed = (Vec<u8>, Vec<u8>, coz::Czd);

fn tmb_id(k: &Kp) -> String {
    Base64UrlUnpadded::encode_string(k.tmb.as_bytes())
}

fn sign(k: &Kp, typ: &str, id: &str, now: i64) -> Signed {
    let mut pay = json!({"alg": k.alg, "id": id, "now": now,
        "tmb": tmb_id(k), "typ": format!("cyphr.me/cyphr/{typ}")});
    pay.as_object_mut().expect("object").sort_keys();
    let v = serde_json::to_vec(&pay).expect("pay");
    let (sig, cad) = coz::sign_json(&v, &k.alg, &k.prv, &k.pubb).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &k.alg).expect("czd");
    (v, sig, czd)
}

async fn commit(
    p: &mut Principal,
    signer: &Kp,
    parts: Signed,
    sidecar: Option<Key>,
    now: i64,
) -> cyphr::error::Result<()> {
    let (pay, sig, czd) = parts;
    let mut scope = p.begin_commit();
    scope.verify_and_apply(&pay, &sig, czd, sidecar)?;
    scope
        .finalize_with_software(&software(signer), now, "cyphr.me")
        .await
        .map(|_| ())
}

/// `by` signs a `key/create` of `new` on `p`.
async fn adds(p: &mut Principal, by: &Kp, new: &Kp, now: i64) -> cyphr::error::Result<()> {
    commit(
        p,
        by,
        sign(by, "key/create", &tmb_id(new), now),
        Some(key_of(new)),
        now,
    )
    .await
}

/// A fake source answering each request with the held tip that names the
/// member, and counting the requests: a walk that does not stop shows as a
/// count that grows. Keyed by member, so a resolver may ask for any depth
/// in any order.
struct Tips {
    tips: Vec<Tip>,
    asked: usize,
}

impl Tips {
    fn of(tips: &[&Tip]) -> Self {
        Self {
            tips: tips.iter().map(|t| (*t).clone()).collect(),
            asked: 0,
        }
    }
}

impl TipSource for Tips {
    async fn tip(&mut self, member: &str) -> Option<Tip> {
        self.asked += 1;
        let id: cyphr::state::TaggedDigest = member.parse().ok()?;
        self.tips.iter().find(|t| t.names(&id)).cloned()
    }
}

/// `p` follows its members from the tips given; returns the requests made.
async fn follow(p: &mut Principal, tips: &[&Tip]) -> usize {
    let mut src = Tips::of(tips);
    p.follow_embedded(&mut src).await;
    src.asked
}

async fn principal(first: &Kp, others: &[&Kp]) -> Principal {
    let mut p = Principal::implicit(key_of(first)).await.expect("principal");
    let keys: Vec<Key> = others.iter().map(|k| key_of(k)).collect();
    p.commit_genesis(&software(first), &keys, T, "cyphr.me")
        .await
        .expect("genesis");
    p
}

/// `host` (finalized by `by`) puts `member`'s PR in its Key Tree and
/// reveals it with `tracking`.
async fn embed(host: &mut Principal, by: &Kp, member: &Principal, tracking: Tracking, now: i64) {
    let pr = member.pr_tagged().expect("PR");
    commit(
        host,
        by,
        sign(by, "AT/KT/nonce/create", &pr, now),
        None,
        now,
    )
    .await
    .expect("embeds");
    host.reveal_embedded(&pr, tracking).expect("reveals");
}

/// Backs the history rule (SPEC 6.5, 10.7): a commit an embedded principal's
/// key signed is judged, when history is replayed, by what B's key history
/// said at the commit's own `now`, not by B's tip. `carol` signs a commit on
/// A at T + 10 while B holds her; B deletes her at T + 20; a verifier that
/// replays A's history and follows B's tip at T + 30 still accepts the
/// commit, and reaches the PR A reached.
///
/// Control: the same replay against a tip taken before the deletion accepts
/// it, so the rig is sound.
///
/// Turns red because a replayed commit is judged against B's tip, where
/// `carol` is gone: `UnknownKey`.
#[tokio::test]
#[ignore = "RED(history-replays-at-commit-now): a replayed commit's embedded signer is judged at \
            B's tip, where carol is gone"]
async fn a_replayed_commit_is_judged_at_its_own_now() {
    let (alice, bob, carol) = (pool_key("alice"), pool_key("bob"), pool_key("carol"));
    let mut b = principal(&bob, &[&carol]).await;
    let mut a = principal(&alice, &[]).await;
    embed(&mut a, &alice, &b, Tracking::Follow, T + 1).await;
    follow(&mut a, &[&Tip::new(&b, T + 5)]).await;
    adds(&mut a, &carol, &pool_key("key_a"), T + 10)
        .await
        .expect("carol signs while B holds her");
    let history: Vec<WireBundle> = a.commits().map(WireBundle::of_commit).collect();
    let reached = a.pr().clone();
    let member = b.pr_tagged().expect("B PR");

    let before = Tip::new(&b, T + 15);
    commit(
        &mut b,
        &bob,
        sign(&bob, "key/delete", &tmb_id(&carol), T + 20),
        None,
        T + 20,
    )
    .await
    .expect("B deletes carol");
    let after = Tip::new(&b, T + 30);

    for (tip, name) in [(&before, "before"), (&after, "after")] {
        let mut fresh = Principal::implicit(key_of(&alice)).await.expect("A");
        for (i, bundle) in history.iter().enumerate() {
            if i == 2 {
                fresh
                    .reveal_embedded(&member, Tracking::Follow)
                    .expect("reveals");
                follow(&mut fresh, &[tip]).await;
            }
            let replayed =
                cyphr::replay::replay_held(&mut fresh, &bundle.decode().expect("decode")).await;
            if i == 2 {
                assert!(
                    replayed.is_ok(),
                    "commit {i} replays against B's tip {name} the deletion: {:?}",
                    replayed.err().map(|e| e.to_string())
                );
            } else {
                replayed.expect("the commits before replay");
            }
        }
        assert_eq!(fresh.pr(), &reached, "the replay reaches A's PR ({name})");
    }
}
