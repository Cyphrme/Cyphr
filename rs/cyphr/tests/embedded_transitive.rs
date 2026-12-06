//! Embedding is transitive (SPEC 10.3), judged conjunctively at every hop
//! (10.5), each member following its own tip (10.7). A embeds B, B embeds
//! C; a key of C signs for A while both hops hold it. Every test drives
//! the wire: cozies are verified and applied on A through the public
//! commit API, with a fake [`TipSource`] standing in for retrieval.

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
        follow(&mut b, &[&Tip::new(&c, T + 5)]).await;
    }
    let mut a = principal(&alice, &[]).await;
    embed(&mut a, &alice, &b, Tracking::Follow, T + 2).await;
    follow(&mut a, &[&Tip::new(&b, T + 6), &Tip::new(&c, T + 5)]).await;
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
    let c_now = Tip::new(&c, T + 25);
    follow(&mut b, &[&c_now]).await;
    follow(&mut a, &[&Tip::new(&b, T + 26), &c_now]).await;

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
    let errored = Tip::new(&c, T + 8).in_error();
    follow(&mut b, &[&errored]).await;
    follow(&mut a, &[&Tip::new(&b, T + 9), &errored]).await;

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
    let (tip_a, tip_b) = (Tip::new(&a, T + 6), Tip::new(&b, T + 5));
    let forward = follow(&mut a, &[&tip_b, &tip_a]).await;
    let back = follow(&mut b, &[&tip_a, &tip_b]).await;
    assert!(
        forward <= 2 && back <= 2,
        "the walk stops at the point of cycle: {forward} and {back} requests"
    );

    for (by, now) in [(&alice, T + 10), (&bob, T + 11), (&carol, T + 12)] {
        let key =
            pool_key(["key_a", "key_b", "golden"][usize::try_from(now - T - 10).expect("small")]);
        let granted = adds(&mut a, by, &key, now).await;
        assert!(
            matches!(granted, Ok(())),
            "every key of A and B signs: {granted:?}"
        );
    }
}

/// Backs the record a storage engine keeps with an admitted commit: the
/// path names each hop a key was authorized through, from A down, and is
/// empty of A's own keys.
///
/// Turns red if the path stops at B, or names a hop that did not authorize.
#[tokio::test]
async fn the_authorizing_path_names_each_hop() {
    let Chain {
        a,
        b,
        c,
        alice,
        carol,
        dan,
        ..
    } = chain(|_| Tracking::Follow).await;
    let (b_pr, c_pr) = (b.pr_tagged().expect("B"), c.pr_tagged().expect("C"));
    assert_eq!(a.authorizing_path(&alice.tmb), None, "A's own key");
    assert_eq!(a.authorizing_path(&carol.tmb), Some(vec![b_pr.clone()]));
    assert_eq!(a.authorizing_path(&dan.tmb), Some(vec![b_pr, c_pr]));
    assert_eq!(a.authorizing_path(&fresh().tmb), None, "a stranger");
}

/// Backs the submission rule (SPEC 6.5, 10.7): a new commit is judged at
/// the tip and at its own `now`, and the key must be valid at both, so
/// what is admitted is what a replay at `now` accepts. C creates `late`
/// at T + 50; a commit of A by `late` dated T + 40 is refused although
/// `late` is C's key at the tip, and one dated T + 60 is accepted.
///
/// Turns red because a submission is judged by the tip alone: the commit
/// dated before the key existed is admitted, then fails replay.
#[tokio::test]
async fn a_submission_dated_before_the_key_existed_is_refused() {
    let Chain {
        mut a,
        mut b,
        mut c,
        eve,
        ..
    } = chain(|_| Tracking::Follow).await;
    let late = fresh();
    adds(&mut c, &eve, &late, T + 50).await.expect("C adds late");
    let tip_c = Tip::new(&c, T + 55);
    follow(&mut b, &[&tip_c]).await;
    follow(&mut a, &[&Tip::new(&b, T + 56), &tip_c]).await;

    let early = adds(&mut a, &late, &fresh(), T + 40).await;
    assert!(
        matches!(early, Err(Error::UnknownKey)),
        "dated before the key existed: {early:?}"
    );
    let on_time = adds(&mut a, &late, &fresh(), T + 60).await;
    assert!(matches!(on_time, Ok(())), "dated after it: {on_time:?}");
}

/// Backs SPEC 10.7 and 10.5 on a diamond: A embeds B1 and B2, both embed
/// C, B1 pinned C at a state holding `dan` and B2 follows C, which has
/// since deleted `dan`. One member, C, is reached at two states by two
/// paths; `dan` signs for A through B1's pin (acceptance wins over B2's
/// refusal). A registry holding one view per member cannot say both.
///
/// Turns red if C's views collapse to one, so the stale pin of B1 or the
/// followed tip of B2 is lost.
#[tokio::test]
async fn one_member_reached_at_two_states_by_two_paths() {
    let (alice, bob, carol) = (pool_key("alice"), pool_key("bob"), pool_key("carol"));
    let (eve, dan, other) = (pool_key("eve_ed25519"), pool_key("diana_es384"), fresh());
    let mut c = principal(&eve, &[&dan]).await;
    let mut b1 = principal(&bob, &[&carol]).await;
    let mut b2 = principal(&other, &[]).await;
    embed(
        &mut b1,
        &bob,
        &c,
        Tracking::Pin(Box::new(Tip::new(&c, T + 5))),
        T + 1,
    )
    .await;
    embed(&mut b2, &other, &c, Tracking::Follow, T + 1).await;
    let mut a = principal(&alice, &[]).await;
    embed(&mut a, &alice, &b1, Tracking::Follow, T + 2).await;
    embed(&mut a, &alice, &b2, Tracking::Follow, T + 3).await;
    commit(
        &mut c,
        &eve,
        sign(&eve, "key/delete", &tmb_id(&dan), T + 20),
        None,
        T + 20,
    )
    .await
    .expect("C deletes dan");
    let c_now = Tip::new(&c, T + 25);
    follow(&mut b2, &[&c_now]).await;
    follow(
        &mut a,
        &[&Tip::new(&b1, T + 26), &Tip::new(&b2, T + 26), &c_now],
    )
    .await;

    let granted = adds(&mut a, &dan, &pool_key("key_a"), T + 30).await;
    assert!(
        matches!(granted, Ok(())),
        "B1's pin of C holds dan whatever B2 sees: {granted:?}"
    );
}

/// Pin for SPEC 10.3 ("stops recursion at the point of cycle"): B pins an
/// old state of A that holds `carol`, then A removes `carol`. The way back
/// to A through B contributes no key, so `carol` is refused on A, not
/// resurrected by B's stale view of A.
///
/// Turns red if the walk descends into a principal already on its way.
#[tokio::test]
async fn a_back_edge_never_resurrects_a_removed_key() {
    let (alice, bob, carol) = (pool_key("alice"), pool_key("bob"), pool_key("carol"));
    let mut a = principal(&alice, &[&carol]).await;
    let mut b = principal(&bob, &[]).await;
    embed(&mut a, &alice, &b, Tracking::Follow, T + 1).await;
    embed(
        &mut b,
        &bob,
        &a,
        Tracking::Pin(Box::new(Tip::new(&a, T + 2))),
        T + 2,
    )
    .await;
    commit(
        &mut a,
        &alice,
        sign(&alice, "key/delete", &tmb_id(&carol), T + 5),
        None,
        T + 5,
    )
    .await
    .expect("A removes carol");
    follow(&mut a, &[&Tip::new(&b, T + 6)]).await;

    let refused = adds(&mut a, &carol, &pool_key("key_a"), T + 10).await;
    assert!(
        matches!(refused, Err(Error::UnknownKey)),
        "a removed key is not resurrected through the back-edge: {refused:?}"
    );
}

/// A signing key made for the test, not from the pool.
fn fresh() -> Kp {
    let pair = coz::Alg::Ed25519.generate_keypair();
    let tmb = pair
        .alg
        .compute_thumbprint(&pair.pub_bytes)
        .expect("ed25519 thumbprint");
    Kp {
        alg: pair.alg.name().to_string(),
        pubb: pair.pub_bytes,
        prv: pair.prv_bytes,
        tmb,
    }
}

/// Pin for SPEC 10.5 ("acceptance wins"): A embeds B, whose C is errored,
/// and embeds C directly with a healthy view. `dan` signs for A through the
/// direct path; the errored path through B takes nothing away.
///
/// Green today because the direct path is one level. Turns red if depth
/// lets a refusal through B override the grant through the direct member.
#[tokio::test]
async fn a_refusing_path_never_removes_a_grant_another_path_makes() {
    let Chain {
        mut a,
        mut b,
        c,
        alice,
        dan,
        ..
    } = chain(|_| Tracking::Follow).await;
    embed(&mut a, &alice, &c, Tracking::Follow, T + 3).await;
    let errored = Tip::new(&c, T + 8).in_error();
    follow(&mut b, &[&errored]).await;
    let healthy = Tip::new(&c, T + 9);
    // The source answers each request in turn; the direct member gets the
    // healthy tip, whatever the walk through B asks for.
    follow(&mut a, &[&Tip::new(&b, T + 9), &healthy]).await;

    let granted = adds(&mut a, &dan, &pool_key("key_a"), T + 12).await;
    assert!(
        matches!(granted, Ok(())),
        "the direct path grants dan: {granted:?}"
    );
}

/// Backs SPEC 10.3 ("stops recursion at the point of cycle") for a
/// three-cycle: A embeds B, B embeds C, C embeds A. The walk stops at the
/// back-edge, and every key of the three signs for A, once, through the
/// path on which it first appears.
///
/// Turns red because keys of C are `UnknownKey` on A (one level only).
/// A count of requests that grows past the members shows a walk that does
/// not stop.
#[tokio::test]
async fn a_three_cycle_terminates_and_every_key_signs_once() {
    let (alice, bob, carol) = (pool_key("alice"), pool_key("bob"), pool_key("carol"));
    let (eve, dan) = (pool_key("eve_ed25519"), pool_key("diana_es384"));
    let mut a = principal(&alice, &[]).await;
    let mut b = principal(&bob, &[&carol]).await;
    let mut c = principal(&eve, &[&dan]).await;
    embed(&mut a, &alice, &b, Tracking::Follow, T + 1).await;
    embed(&mut b, &bob, &c, Tracking::Follow, T + 2).await;
    embed(&mut c, &eve, &a, Tracking::Follow, T + 3).await;
    for round in 0..3 {
        let (ta, tb, tc) = (
            Tip::new(&a, T + 5 + round),
            Tip::new(&b, T + 5 + round),
            Tip::new(&c, T + 5 + round),
        );
        let asked = [
            follow(&mut c, &[&ta, &tb, &tc]).await,
            follow(&mut b, &[&ta, &tb, &tc]).await,
            follow(&mut a, &[&ta, &tb, &tc]).await,
        ];
        assert!(
            asked.iter().all(|n| *n <= 4),
            "the walk stops at the point of cycle: {asked:?} requests"
        );
    }

    let news = [
        pool_key("key_a"),
        pool_key("key_b"),
        pool_key("golden"),
        fresh(),
        fresh(),
    ];
    for (i, (by, who)) in [
        (&alice, "alice"),
        (&bob, "bob"),
        (&carol, "carol"),
        (&eve, "eve"),
        (&dan, "dan"),
    ]
    .into_iter()
    .enumerate()
    {
        let granted = adds(
            &mut a,
            by,
            &news[i],
            T + 20 + i64::try_from(i).expect("small"),
        )
        .await;
        assert!(
            matches!(granted, Ok(())),
            "{who} signs for A in a three-cycle: {granted:?}"
        );
    }
}

/// A chain of `hops` principals under A, each embedding the next, every
/// hop followed. Returns A and the key of the deepest principal.
async fn ladder(hops: usize) -> (Principal, Kp) {
    let keys: Vec<Kp> = (0..=hops).map(|_| fresh()).collect();
    let mut tips: Vec<Tip> = Vec::new();
    let mut below: Option<Principal> = None;
    for (i, key) in keys.iter().enumerate().rev() {
        let mut p = principal(key, &[]).await;
        if let Some(child) = &below {
            embed(&mut p, key, child, Tracking::Follow, T + 1).await;
            follow(&mut p, &tips.iter().collect::<Vec<_>>()).await;
        }
        tips.push(Tip::new(&p, T + 2 + i64::try_from(i).expect("small")));
        below = Some(p);
    }
    let deepest = keys.into_iter().next_back().expect("a key");
    (below.expect("A"), deepest)
}

/// Backs the depth bound (the engine's `EMBED_DEPTH` of 16, kept): a key
/// 15 hops below A signs for A, and one 18 hops below does not. The edge
/// itself is left to the implementer: whether 16 hops grants is an
/// off-by-one the spec does not state.
///
/// Turns red at the first assertion: no depth past one is resolved.
#[tokio::test]
async fn the_depth_bound_grants_inside_and_refuses_outside() {
    let (mut inside, deep) = ladder(15).await;
    let granted = adds(&mut inside, &deep, &fresh(), T + 100).await;
    assert!(
        matches!(granted, Ok(())),
        "a key 15 hops down signs for A: {granted:?}"
    );

    let (mut outside, too_deep) = ladder(18).await;
    let refused = adds(&mut outside, &too_deep, &fresh(), T + 100).await;
    assert!(
        matches!(refused, Err(Error::UnknownKey)),
        "a key 18 hops down grants nothing: {refused:?}"
    );
}

/// Pins the edge of the depth bound ([`cyphr::MAX_EMBED_DEPTH`]): a key 16
/// hops below A signs for A, and one 17 hops below does not.
///
/// Turns red if the bound is off by one in either direction.
#[tokio::test]
async fn the_depth_bound_edge_is_sixteen_hops() {
    assert_eq!(cyphr::MAX_EMBED_DEPTH, 16);
    let (mut at_edge, deep) = ladder(16).await;
    let granted = adds(&mut at_edge, &deep, &fresh(), T + 100).await;
    assert!(
        matches!(granted, Ok(())),
        "a key 16 hops down signs for A: {granted:?}"
    );

    let (mut past, too_deep) = ladder(17).await;
    let refused = adds(&mut past, &too_deep, &fresh(), T + 100).await;
    assert!(
        matches!(refused, Err(Error::UnknownKey)),
        "a key 17 hops down grants nothing: {refused:?}"
    );
}

/// Pins the retrieval budget: a follow that may retrieve one member asks
/// the source once, B is reached and C is dropped, so B's own keys sign
/// for A and a key of C does not; `kt_digests` lists what A embeds.
///
/// Turns red if the budget is not charged per retrieval or an unreached
/// member keeps its stale view.
#[tokio::test]
async fn a_follow_spends_its_retrieval_budget_and_drops_the_rest() {
    let Chain {
        mut a,
        b,
        c,
        carol,
        dan,
        ..
    } = chain(|_| Tracking::Follow).await;
    assert_eq!(a.kt_digests(), vec![b.pr_tagged().expect("B PR")]);

    let tips = [Tip::new(&b, T + 40), Tip::new(&c, T + 40)];
    let mut src = Tips::of(&tips.iter().collect::<Vec<_>>());
    let reports = a.follow_embedded_within(&mut src, 1).await;
    assert_eq!(src.asked, 1, "one retrieval, then the budget is spent");
    assert!(
        matches!(reports.as_slice(), [r] if matches!(r.status, cyphr::EmbedStatus::Followed { .. })),
        "B was reached: {reports:?}"
    );
    adds(&mut a, &carol, &pool_key("key_b"), T + 50)
        .await
        .expect("B's own key signs");
    let refused = adds(&mut a, &dan, &pool_key("key_a"), T + 51).await;
    assert!(
        matches!(refused, Err(Error::UnknownKey)),
        "C was past the budget and grants nothing: {refused:?}"
    );
}

mod oracle {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

    use super::*;

    /// A random embedding graph: node 0 is A. `emb[i][j]` means `i`
    /// embeds `j`; `removed[i]` means `i` deleted its second key;
    /// `errored[i]` marks `i` in Error (ignored for A).
    #[derive(Debug, Clone)]
    struct Graph {
        n: usize,
        emb: Vec<Vec<bool>>,
        removed: Vec<bool>,
        errored: Vec<bool>,
    }

    fn graphs() -> impl Strategy<Value = Graph> {
        (1usize..=5).prop_flat_map(|n| {
            (
                proptest::collection::vec(proptest::collection::vec(any::<bool>(), n), n),
                proptest::collection::vec(any::<bool>(), n),
                proptest::collection::vec(any::<bool>(), n),
            )
                .prop_map(move |(emb, removed, errored)| Graph {
                    n,
                    emb,
                    removed,
                    errored,
                })
        })
    }

    /// A direct reading of the rule: `key` of principal `owner` (`which`
    /// 0 is its genesis key, 1 its second key) signs for `i` if it is an
    /// active key of `i`, or some member of `i` not on the path grants it
    /// under that member's own state. A member in Error grants nothing,
    /// nor anything below it.
    fn grants(g: &Graph, i: usize, owner: usize, which: usize, path: &[usize]) -> bool {
        let own = owner == i && (which == 0 || !g.removed[i]);
        let reached = i == 0 || !g.errored[i];
        if reached && own {
            return true;
        }
        let mut below = path.to_vec();
        below.push(i);
        (0..g.n).any(|j| {
            i != j
                && g.emb[i][j]
                && !below.contains(&j)
                && !g.errored[j]
                && grants(g, j, owner, which, &below)
        })
    }

    async fn verdicts(g: &Graph) -> Vec<(usize, usize, bool, bool)> {
        let keys: Vec<(Kp, Kp)> = (0..g.n).map(|_| (fresh(), fresh())).collect();
        let mut ps: Vec<Principal> = Vec::new();
        for (first, second) in &keys {
            ps.push(principal(first, &[second]).await);
        }
        let named: Vec<String> = ps.iter().map(|p| p.pr_tagged().expect("PR")).collect();
        for i in 0..g.n {
            for j in 0..g.n {
                if i != j && g.emb[i][j] {
                    let by = &keys[i].0;
                    let parts = sign(by, "AT/KT/nonce/create", &named[j], T + 1);
                    commit(&mut ps[i], by, parts, None, T + 1)
                        .await
                        .expect("embeds");
                    ps[i]
                        .reveal_embedded(&named[j], Tracking::Follow)
                        .expect("reveals");
                }
            }
            if g.removed[i] {
                let by = &keys[i].0;
                let parts = sign(by, "key/delete", &tmb_id(&keys[i].1), T + 2);
                commit(&mut ps[i], by, parts, None, T + 2)
                    .await
                    .expect("deletes");
            }
        }
        for round in 0..g.n {
            let tips: Vec<Tip> = ps
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    let tip = Tip::new(p, T + 5 + i64::try_from(round).expect("small"));
                    if g.errored[i] { tip.in_error() } else { tip }
                })
                .collect();
            let all: Vec<&Tip> = tips.iter().collect();
            for p in &mut ps {
                follow(p, &all).await;
            }
        }
        let mut a = ps.swap_remove(0);
        let mut out = Vec::new();
        for (owner, (first, second)) in keys.iter().enumerate() {
            for (which, key) in [first, second].into_iter().enumerate() {
                let new = fresh();
                let (pay, sig, czd) = sign(key, "key/create", &tmb_id(&new), T + 50);
                let mut scope = a.begin_commit();
                let got = scope
                    .verify_and_apply(&pay, &sig, czd, Some(key_of(&new)))
                    .is_ok();
                drop(scope);
                out.push((owner, which, got, grants(g, 0, owner, which, &[])));
            }
        }
        out
    }

    /// Backs SPEC 10.3, 10.5 and 10.7 over random graphs of one to five
    /// principals, with cycles, removals and Error marks: the core's
    /// verdict for every key of every principal equals a direct reading of
    /// the rule with back-edges cut. A fixed seed makes the cases the same
    /// on every run. 24 cases at about a tenth of a second each.
    ///
    /// Turns red because a key two or more hops below A is refused by the
    /// core and granted by the rule.
    #[test]
    fn the_core_agrees_with_the_rule_over_random_graphs() {
        let config = Config {
            cases: 24,
            max_shrink_iters: 32,
            failure_persistence: None,
            ..Config::default()
        };
        let mut runner =
            TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &[7; 32]));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let result = runner.run(&graphs(), |g| {
            let seen = runtime.block_on(verdicts(&g));
            for (owner, which, core, rule) in seen {
                prop_assert_eq!(
                    core,
                    rule,
                    "key {} of principal {} in {:?}",
                    which,
                    owner,
                    g
                );
            }
            Ok(())
        });
        assert!(result.is_ok(), "{result:?}");
    }
}
