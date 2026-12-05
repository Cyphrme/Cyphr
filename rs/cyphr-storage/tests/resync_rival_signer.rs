//! A resync PoP (SPEC 15.8 item 2) cannot reopen a fork the principal
//! already resolved by extension (item 1) with a key that exists only on
//! the abandoned branch: "Keys that were only added in the abandoned
//! branch are not part of KR". The scene: the chain G, key_a, key_b; the
//! owner deletes key_a and extends (Active on that line); a rival over the
//! same state, signed by key_a, adds `eve`; `eve` signs a PoP for the
//! rival's tip. The signer is held, but only on the line the owner left.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::replay::WireBundle;
use cyphr_storage::blob::BlobStore;
use cyphr_storage::engine::{Consensus, EngineError};
use proptest::prelude::*;

mod common;

use common::*;

/// A resync PoP (SPEC 13) by `signer` at `now` over the PR `id`.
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

fn pop(signer: &Kp, tip: &cyphr::Principal, now: i64) -> serde_json::Value {
    pop_over(signer, &tip.pr_tagged().expect("pr"), now)
}

/// `signer` deletes `gone` in a commit of its own.
async fn delete_key(p: &mut cyphr::Principal, signer: &Kp, gone: &Kp, now: i64) {
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": signer.alg, "id": gone.tmb.to_b64(), "now": now,
        "tmb": signer.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/delete"
    }))
    .expect("pay");
    let (sig, cad) = coz::sign_json(&pay, &signer.alg, &signer.prv, &signer.pubb).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &signer.alg).expect("czd");
    let mut scope = p.begin_commit();
    scope
        .verify_and_apply(&pay, &sig, czd, None)
        .expect("applies");
    scope
        .finalize_with_software(&signer_of(signer), now, "cyphr.me")
        .await
        .expect("finalizes");
}

async fn blob_count(e: &Engine) -> usize {
    e.blob_store().iter().await.expect("iter").count()
}

/// The chain G, key_a (`keys[0]`), key_b (`keys[1]`); the honest line over
/// it deletes key_a and extends (two commits); the rival over the same
/// state is one commit by key_a adding `eve`.
struct Scene {
    rig: Rig,
    eve: Kp,
    honest: Vec<cyphr::Principal>,
    rival: cyphr::Principal,
}

impl Scene {
    async fn new() -> Scene {
        let rig = Rig::new(3).await;
        let eve = fresh_kp();
        let mut h = rig.states[2].fork().await.expect("fork");
        delete_key(&mut h, &rig.golden, &rig.keys[0], NOW + 100).await;
        let h3 = h.fork().await.expect("fork");
        create_key(&mut h, &rig.golden, &fresh_kp(), NOW + 101).await;
        let h4 = h.fork().await.expect("fork");
        let mut r = rig.states[2].fork().await.expect("fork");
        create_key(&mut r, &rig.keys[0], &eve, NOW + 200).await;
        Scene {
            rig,
            eve,
            honest: vec![h3, h4],
            rival: r,
        }
    }

    /// An engine holding the chain and the honest line: Active on it.
    async fn resolved(&self) -> Engine {
        let e = self.rig.fed(2).await;
        for p in &self.honest {
            self.rig
                .submit(&e, &last(p))
                .await
                .expect("the honest line extends the tip");
        }
        assert!(
            !e.is_errored(&self.rig.id).await.expect("verdict"),
            "premise: the honest extension resolves the fork"
        );
        e
    }

    fn honest_tip(&self) -> String {
        commit_id(&self.honest[1])
    }

    fn eve_pop(&self) -> serde_json::Value {
        pop(&self.eve, &self.rival, NOW + 900)
    }
}

/// What a refusal must leave: heads, verdict, held PoPs and blobs.
async fn standing(rig: &Rig, e: &Engine) -> (Vec<String>, Consensus, usize, usize) {
    let a = e.assess(&rig.id).await.expect("assess");
    let pops = e.resyncs(&rig.id).await.expect("resyncs").len();
    (a.heads, a.consensus, pops, blob_count(e).await)
}

/// T1, pin. The PoP is signed by a key held only on a rival line the
/// engine does not yet hold and carries that line: refused as an unknown
/// signer, with heads, verdict, held PoPs and blobs as before. This shape
/// is already refused today by the early held-key check in
/// `refuse_resync_early` (the key is held by nobody the engine knows);
/// removing its `UnknownKey` refusal turns this red.
#[tokio::test]
async fn a_pop_by_a_rival_only_key_cannot_reopen_a_resolved_fork() {
    let s = Scene::new().await;
    let e = s.resolved().await;
    let before = standing(&s.rig, &e).await;
    assert_eq!(before.0, vec![s.honest_tip()], "premise: honest head");

    let carried = e
        .submit_resync_json(&s.rig.id, &s.eve_pop(), &[last(&s.rival)])
        .await;
    assert!(
        matches!(
            carried,
            Err(EngineError::Protocol(cyphr::Error::UnknownKey))
        ),
        "a rival-only signer is refused, got {carried:?}"
    );
    assert_eq!(
        standing(&s.rig, &e).await,
        before,
        "a refusal stores nothing"
    );
}

/// T1, the shape where the rival is already retained and the PoP carries
/// no line.
#[tokio::test]
async fn a_pop_by_a_rival_only_key_over_a_retained_rival_is_refused() {
    let s = Scene::new().await;
    let e = s.resolved().await;
    let _ = s.rig.submit(&e, &last(&s.rival)).await;
    let before = standing(&s.rig, &e).await;
    assert_eq!(before.0, vec![s.honest_tip()], "premise: honest head");

    let got = e.submit_resync_json(&s.rig.id, &s.eve_pop(), &[]).await;
    assert!(
        matches!(got, Err(EngineError::Protocol(cyphr::Error::UnknownKey))),
        "a rival-only signer is refused, got {got:?}"
    );
    assert_eq!(
        standing(&s.rig, &e).await,
        before,
        "a refusal stores nothing"
    );
}

/// T2, control. The owner's PoP for the honest tip, by a key of the kept
/// line, is stored once and changes no head or verdict; a repeat stores
/// nothing.
#[tokio::test]
async fn the_owners_pop_for_the_kept_line_changes_nothing() {
    let s = Scene::new().await;
    let e = s.resolved().await;
    let before = e.assess(&s.rig.id).await.expect("assess");
    let p = pop(&s.rig.golden, &s.honest[1], NOW + 900);

    let first = e
        .submit_resync_json(&s.rig.id, &p, &[])
        .await
        .expect("the owner's PoP is accepted");
    assert!(first.stored && !first.promoted, "{first:?}");
    let after = e.assess(&s.rig.id).await.expect("assess");
    assert_eq!(
        (after.heads, after.consensus),
        (before.heads, before.consensus)
    );
    let again = e
        .submit_resync_json(&s.rig.id, &p, &[])
        .await
        .expect("a repeat is accepted");
    assert!(!again.stored && !again.promoted, "{again:?}");
}

/// T3, control. In an unresolved fork (both branches extended: Error) a PoP
/// by a key active on its own tip's line resolves it: the refusal of a
/// rival-only signer does not touch the exit.
#[tokio::test]
async fn a_pop_in_an_unresolved_fork_still_resolves_it() {
    let rig = Rig::new(3).await;
    let l = rig.line(2, 2, NOW + 100).await;
    let r = rig.line(2, 2, NOW + 200).await;
    let e = rig.fed(2).await;
    for p in &l {
        rig.submit(&e, &last(p)).await.expect("first line extends");
    }
    for p in &r {
        let _ = rig.submit(&e, &last(p)).await;
    }
    assert!(rig.verdict(&e).await.0, "premise: both extended is Error");

    let p = pop(&rig.keys[1], &r[1], NOW + 900);
    let got = e
        .submit_resync_json(&rig.id, &p, &[])
        .await
        .expect("the exit stays open");
    assert!(got.promoted, "{got:?}");
    let a = e.assess(&rig.id).await.expect("assess");
    assert_eq!(
        (a.consensus, a.heads),
        (Consensus::Active, vec![commit_id(&r[1])])
    );
}

/// How the rival and the PoP reach the engine after the honest extension.
#[derive(Debug, Clone)]
struct Order {
    /// The rival commit is offered (and refused as a fork) before the PoP.
    rival_first: bool,
    /// The PoP carries the rival line (needed when the rival is not held).
    carries: bool,
    /// The PoP is offered twice.
    twice: bool,
}

fn orders() -> impl Strategy<Value = Order> {
    (any::<bool>(), any::<bool>(), any::<bool>()).prop_map(|(rival_first, carries, twice)| Order {
        rival_first,
        // A PoP for a tip nobody holds is not accepted without its line.
        carries: carries || !rival_first,
        twice,
    })
}

async fn run_order(o: Order) {
    let s = Scene::new().await;
    let e = s.resolved().await;
    let rival: Vec<WireBundle> = vec![last(&s.rival)];
    if o.rival_first {
        let _ = s.rig.submit(&e, &rival[0]).await;
    }
    let line: &[WireBundle] = if o.carries { &rival } else { &[] };
    for _ in 0..if o.twice { 2 } else { 1 } {
        let _ = e.submit_resync_json(&s.rig.id, &s.eve_pop(), line).await;
    }
    let a = e.assess(&s.rig.id).await.expect("assess");
    assert_eq!(
        a.heads,
        vec![s.honest_tip()],
        "{o:?}: the honest tip stays the head"
    );
    assert_eq!(a.consensus, Consensus::Active, "{o:?}");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]
    /// T4. Whatever the order of the rival and the rival-only signer's PoP
    /// after the honest extension, the honest tip stays the head.
    #[test]
    fn the_honest_head_survives_every_delivery_order(o in orders()) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(run_order(o));
    }
}

/// At a fork only a key in the key set at the shared `pre` selects a
/// branch. The two-step bypass: after the owner resolves the fork by
/// extension, `eve` (added only on the rival) extends the rival and signs
/// a PoP for its new tip. Neither act selects or contests a branch, so the
/// principal stays Active on the honest tip.
#[tokio::test]
async fn a_rival_only_key_extending_and_signing_a_pop_selects_nothing() {
    let s = Scene::new().await;
    let e = s.resolved().await;
    let mut r = s.rival.fork().await.expect("fork");
    create_key(&mut r, &s.eve, &fresh_kp(), NOW + 300).await;
    let _ = s.rig.submit(&e, &last(&s.rival)).await;
    let _ = s.rig.submit(&e, &last(&r)).await;
    let p = pop(&s.eve, &r, NOW + 900);
    let _ = e.submit_resync_json(&s.rig.id, &p, &[]).await;

    let a = e.assess(&s.rig.id).await.expect("assess");
    assert_eq!(
        (a.consensus, a.heads),
        (Consensus::Active, vec![s.honest_tip()]),
        "eve's extension and PoP select nothing"
    );

    // The fork state is rebuilt from the blobs alone: the introduced keys
    // and the PoP's signer are read back, and the verdict is the same.
    let restarted = Engine::new(
        e.blob_store().clone(),
        cyphr_storage::index::MemoryIndexer::new(),
    );
    restarted
        .rebuild_index_from_scratch()
        .await
        .expect("rebuild from blobs");
    let b = restarted.assess(&s.rig.id).await.expect("assess");
    assert_eq!(
        (b.consensus, b.heads),
        (Consensus::Active, vec![s.honest_tip()]),
        "a rebuild reads what the live engine read"
    );
}

/// A key added after the fork on the owner's own branch cannot settle an
/// unresolved fork by PoP: it is that branch's state, part of the key set
/// only once the branch is selected.
#[tokio::test]
async fn a_key_added_after_the_fork_cannot_settle_it_by_pop() {
    let rig = Rig::new(3).await;
    let late = fresh_kp();
    let mut cur = rig.states[2].fork().await.expect("fork");
    create_key(&mut cur, &rig.golden, &late, NOW + 100).await;
    let l1 = cur.fork().await.expect("fork");
    create_key(&mut cur, &rig.golden, &fresh_kp(), NOW + 101).await;
    let l2 = cur.fork().await.expect("fork");
    let r = rig.line(2, 2, NOW + 200).await;
    let e = rig.fed(2).await;
    for p in [&l1, &l2] {
        rig.submit(&e, &last(p)).await.expect("first line extends");
    }
    for p in &r {
        let _ = rig.submit(&e, &last(p)).await;
    }
    assert!(rig.verdict(&e).await.0, "premise: both extended is Error");

    let _ = e
        .submit_resync_json(&rig.id, &pop(&late, &l2, NOW + 900), &[])
        .await;
    assert!(
        rig.verdict(&e).await.0,
        "a post-fork key's PoP must leave the fork unresolved"
    );
}
