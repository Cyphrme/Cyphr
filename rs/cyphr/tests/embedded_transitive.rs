//! Embedding is transitive (SPEC 10.3), judged conjunctively at every hop
//! (10.5), each member following its own tip (10.7). A embeds B, B embeds
//! C; a key of C signs for A while both hops hold it. Every test drives
//! the wire: cozies are verified and applied on A through the public
//! commit API, with a fake [`TipSource`] standing in for retrieval.

use std::collections::VecDeque;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::signer::SoftwareSigner;
use cyphr::{Error, Key, Principal, Tip, TipSource, Tracking};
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

/// A fake source handing out queued tips, one per request, and counting
/// the requests: a walk that does not stop shows as a count that grows.
#[derive(Default)]
struct Fake {
    tips: VecDeque<Tip>,
    asked: usize,
}

impl TipSource for Fake {
    async fn tip(&mut self, _member: &str) -> Option<Tip> {
        self.asked += 1;
        self.tips.pop_front()
    }
}

async fn follow(p: &mut Principal, tip: Tip) {
    let mut src = Fake::default();
    src.tips.push_back(tip);
    p.follow_embedded(&mut src).await;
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

/// A (`alice`) embeds B (`bob`, `carol`) embeds C (`eve`, `diana_es384`),
/// both hops followed.
struct Chain {
    a: Principal,
    b: Principal,
    c: Principal,
    alice: Kp,
    carol: Kp,
    eve: Kp,
    dan: Kp,
}

async fn chain(c_hop: impl FnOnce(&Principal) -> Tracking) -> Chain {
    let (alice, bob, carol) = (pool_key("alice"), pool_key("bob"), pool_key("carol"));
    let (eve, dan) = (pool_key("eve_ed25519"), pool_key("diana_es384"));
    let c = principal(&eve, &[&dan]).await;
    let mut b = principal(&bob, &[&carol]).await;
    let tracking = c_hop(&c);
    let following = matches!(tracking, Tracking::Follow);
    embed(&mut b, &bob, &c, tracking, T + 1).await;
    if following {
        follow(&mut b, Tip::new(&c, T + 5)).await;
    }
    let mut a = principal(&alice, &[]).await;
    embed(&mut a, &alice, &b, Tracking::Follow, T + 2).await;
    follow(&mut a, Tip::new(&b, T + 6)).await;
    Chain {
        a,
        b,
        c,
        alice,
        carol,
        eve,
        dan,
    }
}

/// Backs SPEC 10.3 ("Authorization is transitively conferred through
/// embedding") and 10.5: a key of C signs for A through B while A follows
/// B and B follows C. Control: B's own key signs for A, so the wiring is
/// sound and only the second hop is missing.
///
/// Turns red because the core resolves one level: a signer is looked up
/// among B's own keys only, so a key of C is `UnknownKey` on A.
#[tokio::test]
#[ignore = "RED(embedding-is-transitive): a signer is resolved in B's own keys only, so C's key is \
            UnknownKey on A"]
async fn a_key_of_c_signs_for_a_through_b() {
    let Chain {
        mut a, carol, dan, ..
    } = chain(|_| Tracking::Follow).await;
    adds(&mut a, &carol, &pool_key("key_b"), T + 10)
        .await
        .expect("control: B's own key signs for A");

    let granted = adds(&mut a, &dan, &pool_key("key_a"), T + 11).await;
    assert!(
        matches!(granted, Ok(())),
        "C's key must sign for A through B: {granted:?}"
    );
}

/// Backs SPEC 10.7 and 10.5 at depth: once C deletes `dan` and both hops
/// are refreshed, A's next coz by `dan` is refused; the commit `dan` made
/// before stays (verdicts do not change after the fact).
///
/// Turns red at the control: `dan` cannot sign for A before the deletion
/// either, because the second hop does not exist.
#[tokio::test]
#[ignore = "RED(embedding-is-transitive): the control commit by C's key is UnknownKey, the second \
            hop does not exist"]
async fn a_key_c_removed_cannot_newly_sign_for_a() {
    let Chain {
        mut a,
        mut b,
        mut c,
        eve,
        dan,
        ..
    } = chain(|_| Tracking::Follow).await;
    let before = adds(&mut a, &dan, &pool_key("key_a"), T + 10).await;
    assert!(
        matches!(before, Ok(())),
        "control: dan signs while C holds him: {before:?}"
    );
    let accepted = (a.pr().clone(), a.commits().count());

    commit(
        &mut c,
        &eve,
        sign(&eve, "key/delete", &tmb_id(&dan), T + 20),
        None,
        T + 20,
    )
    .await
    .expect("C deletes dan");
    follow(&mut b, Tip::new(&c, T + 25)).await;
    follow(&mut a, Tip::new(&b, T + 26)).await;

    let refused = adds(&mut a, &dan, &pool_key("golden"), T + 30).await;
    assert!(
        matches!(refused, Err(Error::UnknownKey)),
        "a removed key of C cannot newly sign for A: {refused:?}"
    );
    assert_eq!((a.pr().clone(), a.commits().count()), accepted);
    assert!(
        a.is_key_active(&pool_key("key_a").tmb),
        "the earlier verdict stands"
    );
}

/// Backs SPEC 10.7: a member B pinned never updates. B pins C at a state
/// holding `dan`; C then deletes `dan`; `dan` still signs for A through B.
///
/// Turns red at the first signature for the same reason as the tests
/// above: the second hop does not exist.
#[tokio::test]
#[ignore = "RED(embedding-is-transitive): a pinned member's keys are not resolved through B, so \
            C's key is UnknownKey on A"]
async fn a_member_b_pinned_never_updates_at_depth() {
    let Chain {
        mut a,
        mut c,
        eve,
        dan,
        ..
    } = chain(|c| Tracking::Pin(Box::new(Tip::new(c, T + 5)))).await;
    commit(
        &mut c,
        &eve,
        sign(&eve, "key/delete", &tmb_id(&dan), T + 20),
        None,
        T + 20,
    )
    .await
    .expect("C deletes dan");

    let granted = adds(&mut a, &dan, &pool_key("key_a"), T + 30).await;
    assert!(
        matches!(granted, Ok(())),
        "B's pin of C holds dan, whatever C did since: {granted:?}"
    );
}

/// Backs SPEC 11.1 with 10.5: C in `Error` refuses only what passes
/// through C. A's own key and B's own key still sign for A; C's key is
/// `EmbeddedErrored`, not `UnknownKey`.
///
/// Turns red at the last assertion: C's key is `UnknownKey` today.
#[tokio::test]
#[ignore = "RED(embedding-is-transitive): an errored C is not reached, so its key is UnknownKey \
            rather than EmbeddedErrored"]
async fn an_errored_c_refuses_only_what_passes_through_it() {
    let Chain {
        mut a,
        mut b,
        c,
        alice,
        carol,
        dan,
        ..
    } = chain(|_| Tracking::Follow).await;
    follow(&mut b, Tip::new(&c, T + 8).in_error()).await;
    follow(&mut a, Tip::new(&b, T + 9)).await;

    adds(&mut a, &alice, &pool_key("key_b"), T + 10)
        .await
        .expect("A's own key still signs");
    adds(&mut a, &carol, &pool_key("golden"), T + 11)
        .await
        .expect("B's own key still signs");
    let refused = adds(&mut a, &dan, &pool_key("key_a"), T + 12).await;
    assert!(
        matches!(refused, Err(Error::EmbeddedErrored)),
        "a key through an errored C is refused as errored: {refused:?}"
    );
}

/// Pin for SPEC 10.3 ("embedding stops recursion at the point of cycle"):
/// A embeds B and B embeds A; every key of A and of B signs for A, nothing
/// is refused for closing the cycle, and the tips asked for are bounded by
/// the members, never growing with a walk that does not stop.
///
/// Green today because one level is resolved. Turns red if a resolver
/// that recurses is added without truncating at the point of cycle: a
/// signer is refused or the count of requests grows.
#[tokio::test]
async fn a_two_cycle_terminates_and_refuses_nothing() {
    let (alice, bob, carol) = (pool_key("alice"), pool_key("bob"), pool_key("carol"));
    let mut a = principal(&alice, &[]).await;
    let mut b = principal(&bob, &[&carol]).await;
    embed(&mut a, &alice, &b, Tracking::Follow, T + 1).await;
    embed(&mut b, &bob, &a, Tracking::Follow, T + 2).await;
    let mut src = Fake::default();
    src.tips.push_back(Tip::new(&b, T + 5));
    a.follow_embedded(&mut src).await;
    let mut back = Fake::default();
    back.tips.push_back(Tip::new(&a, T + 6));
    b.follow_embedded(&mut back).await;
    assert_eq!((src.asked, back.asked), (1, 1), "one request per member");

    for (by, now) in [(&alice, T + 10), (&bob, T + 11), (&carol, T + 12)] {
        let key =
            pool_key(["key_a", "key_b", "golden"][usize::try_from(now - T - 10).expect("small")]);
        let granted = adds(&mut a, by, &key, now).await;
        assert!(
            matches!(granted, Ok(())),
            "every key of A and B signs: {granted:?}"
        );
    }
    assert_eq!(src.asked, 1, "signing asks for no more tips");
}
