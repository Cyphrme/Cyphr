//! The `resync/create` exit (SPEC 15.8 item 2) at the
//! engine: a proof of possession (`id` = the PR of the asserted tip, signed
//! by a key active there, `now` required) selects one child at a fork, and
//! the verdict, heads and chain are `assessment` over everything held, with
//! the held PoPs asserted, in every order and after a rebuild.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::replay::WireBundle;
use cyphr_storage::blob::BlobStore;
use cyphr_storage::engine::{BRANCH_PER_KEY, EngineError};
use test_fixtures::kit::pop_over;

mod common;

use common::*;

/// A PoP asserting the tip `tip`.
fn pop(signer: &Kp, tip: &cyphr::Principal, now: i64) -> serde_json::Value {
    pop_over(signer, &tip.pr_tagged().expect("pr"), now)
}

/// A self-signed naked revoke of `k` (SPEC 6.4) as of `rvk`.
fn revoke_of(k: &Kp, rvk: i64) -> serde_json::Value {
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": k.alg, "now": rvk, "rvk": rvk, "tmb": k.tmb.to_b64(),
        "typ": "cyphr.me/cyphr/key/revoke"
    }))
    .expect("pay");
    let (sig, _) = test_fixtures::sign_unchecked(&k.alg, k.prv(), &pay).expect("sign");
    serde_json::json!({
        "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay"),
        "sig": Base64UrlUnpadded::encode_string(&sig),
        "keys": [{"alg": k.alg, "pub": Base64UrlUnpadded::encode_string(&k.pubb)}],
    })
}

fn bundles(ps: &[cyphr::Principal]) -> Vec<WireBundle> {
    ps.iter().map(last).collect()
}

impl Rig {
    /// `StorageEngine::submit_resync` under the principal lock. `line`
    /// carries the commits from a held commit up to the asserted tip when
    /// the tip is not held.
    async fn submit_resync(
        &self,
        e: &Engine,
        pop: &serde_json::Value,
        line: &[WireBundle],
    ) -> Result<(), EngineError> {
        e.submit_resync_json(&self.id, pop, line).await.map(|_| ())
    }

    /// Every blob the engine holds.
    async fn blobs(&self, e: &Engine) -> usize {
        e.blob_store().iter().await.expect("iter").count()
    }

    async fn heads(&self, e: &Engine) -> Vec<String> {
        e.assess(&self.id)
            .await
            .expect("assess")
            .heads
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    }

    async fn tip_id(&self, e: &Engine) -> String {
        e.get_tip(&self.id)
            .await
            .expect("tip")
            .expect("stored")
            .commit_id
            .to_string()
    }

    /// The canonical fork this file starts from: the chain through
    /// commit 2, then the lines `l` and `r` of two commits each over it,
    /// both extended: Error at 3.
    async fn forked(&self, l: &[cyphr::Principal], r: &[cyphr::Principal]) -> Engine {
        let e = self.fed(2).await;
        for p in l {
            self.submit(&e, &last(p))
                .await
                .expect("the first line extends the tip");
        }
        // A rival is retained and answered as a fork, so the answers are not
        // the premise: the verdict below is.
        for p in r {
            let _ = self.submit(&e, &last(p)).await;
        }
        assert!(self.verdict(&e).await.0, "premise: both extended is Error");
        e
    }
}

/// What the engine answers once everything is delivered: the verdict, its
/// fork point and, while Active, the heads and the chain's tip.
async fn standing(
    rig: &Rig,
    e: &Engine,
) -> (bool, Option<(u64, Option<String>)>, Vec<String>, String) {
    let (error, fp) = rig.verdict(e).await;
    let heads = if error {
        Vec::new()
    } else {
        rig.heads(e).await
    };
    let tip = if error {
        String::new()
    } else {
        rig.tip_id(e).await
    };
    (error, fp, heads, tip)
}

/// One step of a hand-off.
#[derive(Clone, Copy)]
enum Offer {
    /// Position `.1` of line `.0`.
    Commit(usize, usize),
    /// PoP number `.0`.
    Pop(usize),
}

/// A random interleaving that keeps each line in order (a branch hands its
/// root before its extension) and the PoPs anywhere.
fn interleave(seed: u64, lines: usize, pops: usize) -> Vec<Offer> {
    let mut next = vec![0usize; lines];
    let mut left_pops: Vec<usize> = (0..pops).collect();
    let mut out = Vec::new();
    let mut s = seed | 1;
    let mut rnd = |n: usize| {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        (s % n as u64) as usize
    };
    while next.iter().any(|&n| n < 2) || !left_pops.is_empty() {
        let mut live: Vec<Option<usize>> = (0..lines).filter(|&l| next[l] < 2).map(Some).collect();
        live.extend(left_pops.iter().map(|_| None));
        match live[rnd(live.len())] {
            Some(l) => {
                out.push(Offer::Commit(l, next[l]));
                next[l] += 1;
            },
            None => out.push(Offer::Pop(left_pops.remove(rnd(left_pops.len())))),
        }
    }
    out
}

/// Hand `e` the offers in order the way carriers do: a refused extension
/// is re-offered with its root, and a PoP whose tip is not held is
/// re-offered at the end with the line up to its tip (`lines[l]` over the
/// chain, `pops[i] = (pop, l)`).
async fn deliver(
    rig: &Rig,
    e: &Engine,
    order: &[Offer],
    lines: &[Vec<cyphr::Principal>],
    pops: &[(serde_json::Value, usize)],
) {
    let mut deferred = Vec::new();
    for o in order {
        match *o {
            Offer::Commit(l, i) => {
                let b = last(&lines[l][i]);
                if rig.submit(e, &b).await.is_err() && i == 1 {
                    let _ = rig.submit_pair(e, &last(&lines[l][0]), &b).await;
                }
            },
            Offer::Pop(n) => {
                if rig.submit_resync(e, &pops[n].0, &[]).await.is_err() {
                    deferred.push(n);
                }
            },
        }
    }
    for n in deferred {
        let line = bundles(&lines[pops[n].1]);
        rig.submit_resync(e, &pops[n].0, &line)
            .await
            .expect("a PoP offered with its line is accepted");
    }
}

/// R5, selection. Three lines by one key over the tip C_2 (more rivals
/// than its quota keeps) and a PoP on the first line's tip: in every
/// hand-off order the principal is Active with that tip as its head and
/// its chain's tip, a rebuild from the blobs agrees, and so does an engine
/// fed in another order. Catches a verdict that depends on which offers
/// the caps kept, a PoP that only works when its tip arrived first, and a
/// live state a rebuild does not reproduce.
// @docket: sc-l2822 :: scripts/docket-run sc-l2822
#[tokio::test]
async fn a_pop_selects_the_asserted_line_in_every_order() {
    const { assert!(3 > BRANCH_PER_KEY, "the lines must exceed one key's quota") };
    let rig = Rig::new(3).await;
    let lines = [
        rig.line(2, 2, NOW + 100).await,
        rig.line(2, 2, NOW + 200).await,
        rig.line(2, 2, NOW + 300).await,
    ];
    let want = commit_id(&lines[0][1]);
    let pops = [(pop(&rig.keys[0], &lines[0][1], NOW + 900), 0)];
    let mut seen = None;
    for seed in 1..=16u64 {
        let e = rig.fed(2).await;
        deliver(&rig, &e, &interleave(seed, 3, 1), &lines, &pops).await;
        let got = standing(&rig, &e).await;
        assert_eq!(
            got,
            (false, None, vec![want.clone()], want.clone()),
            "seed {seed}: Active on the asserted line"
        );
        e.rebuild_index_from_scratch().await.expect("rebuild");
        assert_eq!(
            standing(&rig, &e).await,
            got,
            "seed {seed}: a rebuild agrees"
        );
        assert_eq!(
            seen.get_or_insert(got.clone()),
            &got,
            "seed {seed}: order changed it"
        );
    }
}

/// R5, error for good. PoPs on two lines' tips: in every order the
/// principal is Error at the one fork point, no further commit on either
/// line or further PoP leaves it, and a rebuild agrees. Catches a PoP
/// race that the first arrival wins.
#[tokio::test]
async fn pops_in_two_lines_are_error_in_every_order() {
    let rig = Rig::new(3).await;
    let lines = [
        rig.line(2, 2, NOW + 100).await,
        rig.line(2, 2, NOW + 200).await,
        rig.line(2, 2, NOW + 300).await,
    ];
    let pops = [
        (pop(&rig.keys[0], &lines[0][1], NOW + 900), 0),
        (pop(&rig.keys[1], &lines[1][1], NOW + 901), 1),
    ];
    let fork_point = Some((3, Some(rig.states[2].pr_tagged().expect("pr"))));
    for seed in 1..=16u64 {
        let e = rig.fed(2).await;
        deliver(&rig, &e, &interleave(seed, 3, 2), &lines, &pops).await;
        assert_eq!(
            rig.verdict(&e).await,
            (true, fork_point.clone()),
            "seed {seed}"
        );
        e.rebuild_index_from_scratch().await.expect("rebuild");
        assert_eq!(
            rig.verdict(&e).await,
            (true, fork_point.clone()),
            "seed {seed}: rebuilt"
        );

        let more = rig.ext(&lines[0][1], 1, NOW + 950, &rig.golden).await;
        let _ = rig.submit(&e, &last(&more[0])).await;
        let again = pop(&rig.keys[1], &lines[0][1], NOW + 960);
        let _ = rig.submit_resync(&e, &again, &[]).await;
        assert_eq!(
            rig.verdict(&e).await,
            (true, fork_point.clone()),
            "seed {seed}: no exit"
        );
    }
}

/// R6. A PoP that must be refused stores nothing and leaves the verdict,
/// and a valid one for the same tip is accepted (so a refusal is not the
/// absent route): the signer is not active at the tip, the signer is
/// revoked at `now`, the tip is not held and no line comes, and `id` is no
/// PR of this principal.
// @docket: sc-l2822 :: scripts/docket-run sc-l2822
#[tokio::test]
async fn an_unfit_pop_is_refused_and_stores_nothing() {
    let rig = Rig::new(5).await;
    let l = rig.line(2, 2, NOW + 100).await;
    let r = rig.line(2, 2, NOW + 200).await;
    let unheld = rig.line(2, 2, NOW + 300).await;
    let stranger = {
        let k = Kp::generate();
        let mut p = cyphr::Principal::implicit(k.key()).await.expect("genesis");
        p.commit_genesis(&k.signer(), &[], NOW, "cyphr.me")
            .await
            .expect("commit");
        p.pr_tagged().expect("pr")
    };
    let tip = l[1].pr_tagged().expect("pr");
    let at = NOW + 2000;

    let e = rig.forked(&l, &r).await;
    // Premise: keys[0] and keys[1] are active at the tip; keys[2] is made
    // only by a later commit of the canonical chain.
    let fit = pop(&rig.keys[1], &l[1], at);
    let before = (rig.blobs(&e).await, rig.verdict(&e).await);
    type Kind = fn(&EngineError) -> bool;
    let arms: [(&str, serde_json::Value, Vec<WireBundle>, Kind); 3] = [
        (
            "signer not active at the tip",
            pop(&rig.keys[2], &l[1], at),
            vec![],
            |e| matches!(e, EngineError::Protocol(cyphr::Error::UnknownKey)),
        ),
        (
            "tip not held and no line",
            pop(&rig.keys[1], &unheld[1], at),
            vec![],
            |e| matches!(e, EngineError::NotFound(_)),
        ),
        (
            "id is no PR of this principal",
            pop_over(&rig.keys[1], &stranger, at),
            vec![],
            |e| matches!(e, EngineError::NotFound(_)),
        ),
    ];
    for (why, bad, line, kind) in &arms {
        let refused = rig.submit_resync(&e, bad, line).await;
        assert!(
            refused.as_ref().is_err_and(kind),
            "{why}: refused with the wrong kind: {refused:?}"
        );
        assert_eq!(
            (rig.blobs(&e).await, rig.verdict(&e).await),
            before,
            "{why}: nothing stored"
        );
    }
    e.record_revoke_json(&revoke_of(&rig.keys[0], NOW + 1000), NOW + 1000)
        .await
        .expect("revoke");
    let revoked = pop(&rig.keys[0], &l[1], at);
    let before = (rig.blobs(&e).await, rig.verdict(&e).await);
    let refused = rig.submit_resync(&e, &revoked, &[]).await;
    assert!(
        matches!(refused, Err(EngineError::DeadKey { .. })),
        "a revoked signer at `now`: refused: {refused:?}"
    );
    assert_eq!(
        (rig.blobs(&e).await, rig.verdict(&e).await),
        before,
        "revoked: nothing stored"
    );

    rig.submit_resync(&e, &fit, &[])
        .await
        .expect("the fit PoP is accepted");
    assert_eq!(
        rig.heads(&e).await,
        vec![commit_id(&l[1])],
        "it selects {tip}"
    );
}

/// R7. A tip past the retained depth is accepted with its line, the line
/// becoming the chain whether it is longer or shorter than the chain it
/// displaces, and the displaced commits are kept as evidence. Catches a
/// promotion that needs equal lengths, and a PoP the caps refuse for a
/// line they would not keep.
#[tokio::test]
async fn a_tip_past_retained_depth_is_promoted_with_its_line() {
    // (displaced chain commits above C_2, selected line commits)
    for (displaced, selected) in [(2usize, 4usize), (5, 3)] {
        let rig = Rig::new(3 + displaced).await;
        let line = rig.line(2, selected, NOW + 100).await;
        let e = rig.fed(2 + displaced).await;
        let sel = rig.keys[0].tmb.to_b64();
        let tip_pop = pop(&rig.keys[0], &line[selected - 1], NOW + 900);
        let tip_id = commit_id(&line[selected - 1]);
        let refused = rig.submit_resync(&e, &tip_pop, &[]).await;
        assert!(
            matches!(refused, Err(EngineError::NotFound(_))),
            "{displaced}/{selected}: the tip is not held and no line comes: {refused:?}"
        );
        rig.submit_resync(&e, &tip_pop, &bundles(&line))
            .await
            .unwrap_or_else(|err| panic!("{displaced}/{selected}: {sel} with its line: {err}"));
        assert_eq!(
            rig.heads(&e).await,
            vec![tip_id.clone()],
            "{displaced}/{selected}"
        );
        assert_eq!(
            rig.tip_id(&e).await,
            tip_id,
            "{displaced}/{selected}: the line is the chain"
        );
        for s in &rig.states[3..] {
            assert!(
                rig.holds(&e, s).await,
                "{displaced}/{selected}: displaced commit kept"
            );
        }
        e.rebuild_index_from_scratch().await.expect("rebuild");
        assert_eq!(
            rig.tip_id(&e).await,
            tip_id,
            "{displaced}/{selected}: rebuilt"
        );
    }
}

/// R8. A proof is identified by `(tip, signer)`: PoPs for one tip by
/// different keys each store one record, and a PoP re-sent by a signer
/// whose proof is held, at any `now`, stores nothing. Catches a store that
/// grows with every re-sent PoP, and one that drops a second signer's.
#[tokio::test]
async fn one_record_is_stored_per_tip_and_signer() {
    let rig = Rig::new(4).await;
    let l = rig.line(2, 2, NOW + 100).await;
    let r = rig.line(2, 2, NOW + 200).await;
    let e = rig.forked(&l, &r).await;
    let first = pop(&rig.keys[0], &l[1], NOW + 900);
    let base = rig.blobs(&e).await;
    rig.submit_resync(&e, &first, &[]).await.expect("accepted");
    let one = rig.blobs(&e).await;
    assert_eq!(one, base + 1, "the first PoP is one record");
    for k in 0..6i64 {
        let signer = &rig.keys[(k % 3) as usize];
        let _ = rig
            .submit_resync(&e, &pop(signer, &l[1], NOW + 901 + k), &[])
            .await;
        let _ = rig.submit_resync(&e, &first, &[]).await;
    }
    let held = rig.blobs(&e).await;
    assert!(
        one < held && held <= one + 2,
        "one record per further signer: {one} -> {held}"
    );
    for k in 0..6i64 {
        let signer = &rig.keys[(k % 3) as usize];
        let _ = rig
            .submit_resync(&e, &pop(signer, &l[1], NOW + 950 + k), &[])
            .await;
    }
    assert_eq!(
        rig.blobs(&e).await,
        held,
        "later PoPs by a signer already held store nothing"
    );
}

/// A PoP from a key the principal never held is refused before
/// any line work: the answer is the same whether the carried line verifies
/// or breaks at its second commit, so it was decided without reading the
/// line, and it is not the answer a held signer gets over the same broken
/// line (which is a line error). Today the whole line is verified first,
/// under the principal's write lock, so the cost of a refusal grows with
/// the line a stranger chooses. Nothing is stored either way. This is
/// deliberately not a timing bound: the observable is which refusal comes
/// back.
#[tokio::test]
async fn a_pop_from_a_never_held_key_is_refused_before_any_line_work() {
    let rig = Rig::new(3).await;
    let line = rig.line(2, 6, NOW + 100).await;
    let e = rig.fed(2).await;
    let genuine = bundles(&line);
    let mut broken = genuine.clone();
    broken[1] = genuine[4].clone();
    let at = NOW + 2000;
    let stranger = Kp::generate();
    let base = rig.blobs(&e).await;

    let stranger_pop = pop(&stranger, &line[5], at);
    let over_genuine = rig
        .submit_resync(&e, &stranger_pop, &genuine)
        .await
        .expect_err("a never-held signer is refused")
        .to_string();
    let over_broken = rig
        .submit_resync(&e, &stranger_pop, &broken)
        .await
        .expect_err("a never-held signer is refused")
        .to_string();
    assert_eq!(
        over_genuine, over_broken,
        "the refusal must not depend on the line, or the line was read first"
    );
    let held_pop = pop(&rig.keys[0], &line[5], at);
    let held_over_broken = rig
        .submit_resync(&e, &held_pop, &broken)
        .await
        .expect_err("a broken line is refused")
        .to_string();
    assert_ne!(
        over_broken, held_over_broken,
        "a held signer over a broken line gets a line error, not the stranger's refusal"
    );
    assert_eq!(rig.blobs(&e).await, base, "nothing is stored");
}

/// SPEC 15.8: an action held for a key that only the abandoned branch
/// added stops counting once the other branch is promoted, and a rebuild
/// agrees. Catches a held action that outlives its signer's removal from
/// the key timeline the promotion makes the chain.
#[tokio::test]
async fn an_action_signed_by_a_key_of_the_abandoned_branch_stops_counting() {
    let rig = Rig::new(3).await;
    let x = Kp::generate();
    let mut a = rig.states[2].fork().await.expect("fork");
    create_key(&mut a, &rig.golden, &x, NOW + 100).await;
    let a1 = a.fork().await.expect("fork");
    create_key(&mut a, &rig.golden, &Kp::generate(), NOW + 101).await;
    let a2 = a.fork().await.expect("fork");
    let b = rig.line(2, 2, NOW + 200).await;

    let e = rig.fed(2).await;
    for s in [&a1, &a2] {
        rig.submit(&e, &last(s)).await.expect("the chain extends");
    }
    let pay = serde_json::json!({
        "alg": x.alg, "now": NOW + 150, "tmb": x.tmb.to_b64(), "typ": "cyphr.me/app/post/create",
    });
    let (sig, _) = x.sign_bytes(&serde_json::to_vec(&pay).expect("pay"));
    let blob = serde_json::to_vec(&serde_json::json!({
        "pay": pay, "sig": Base64UrlUnpadded::encode_string(&sig),
    }))
    .expect("blob");
    rig.submit(&e, &WireBundle::actions(vec![blob]))
        .await
        .expect("the action is held");
    let counted = async || {
        let genesis = rig.genesis.clone();
        e.load_principal(&rig.id, genesis)
            .await
            .expect("load")
            .action_count()
    };
    assert_eq!(counted().await, 1, "premise: its signer is on the chain");
    let served = async || e.get_patch(&rig.id, None, None).await.expect("patch");
    assert_eq!(
        served().await.actions.len(),
        1,
        "premise: the action is served"
    );

    for s in &b {
        let _ = rig.submit(&e, &last(s)).await;
    }
    assert!(rig.verdict(&e).await.0, "premise: both extended is Error");
    rig.submit_resync(&e, &pop(&rig.golden, &b[1], NOW + 900), &[])
        .await
        .expect("the proof promotes the other branch");
    assert_eq!(rig.tip_id(&e).await, commit_id(&b[1]), "premise: promoted");

    assert_eq!(
        counted().await,
        0,
        "the abandoned branch's key is no signer"
    );
    // Not counting is not enough: a data action from a bad fork is not kept,
    // so it is not served either, before or after a rebuild.
    assert!(
        served().await.actions.is_empty(),
        "the abandoned branch's action is not served"
    );
    e.rebuild_index_from_scratch().await.expect("rebuild");
    assert_eq!(counted().await, 0, "a rebuild agrees");
    assert!(
        served().await.actions.is_empty(),
        "a rebuild does not serve it"
    );
}
