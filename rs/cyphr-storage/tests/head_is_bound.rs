//! `StorageEngine::head_is_bound`: whether a peer's attested head is bound
//! to a branch of the patch it served, judged against what this engine
//! holds. The three conditions are the server's today
//! (`cyphr-server/src/gossip.rs`, `head_is_bound`), moved to the engine
//! where their inputs are:
//!
//! 1. the head is the last commit id of the branch `line`;
//! 2. the entries of the line this engine holds chain, each extending the held entry before it
//!    (`fork::Held::extends`);
//! 3. a head not held is bound only when the engine holds the line to the cap and every entry past
//!    the cap is one it does not hold and the cap refused (`refused_by_cap`).
//!
//! Red until the method exists.

use cyphr::state::TaggedDigest;

mod common;

use common::*;

fn id(p: &cyphr::Principal) -> TaggedDigest {
    commit_id(p).parse().expect("a tagged commit id")
}

fn ids(ps: &[cyphr::Principal]) -> Vec<TaggedDigest> {
    ps.iter().map(id).collect()
}

/// Commit 2 canonical, a held canonical line `l` and a retained rival
/// line `r` over it, both of two commits: Error at 3.
async fn forked(rig: &Rig, l: &[cyphr::Principal], r: &[cyphr::Principal]) -> Engine {
    let e = rig.fed(2).await;
    for p in l {
        rig.submit(&e, &last(p)).await.expect("canonical line");
    }
    for p in r {
        let _ = rig.submit(&e, &last(p)).await;
    }
    for p in r {
        assert!(rig.holds(&e, p).await, "premise: the rival line is held");
    }
    e
}

#[tokio::test]
async fn a_held_branch_whose_last_entry_is_the_head_is_bound() {
    let rig = Rig::new(3).await;
    let (l, r) = (
        rig.line(2, 2, NOW + 100).await,
        rig.line(2, 2, NOW + 200).await,
    );
    let e = forked(&rig, &l, &r).await;
    let line = ids(&r);

    let bound = e
        .head_is_bound(&rig.id, &line[1], &line, &[false, false])
        .await
        .expect("answer");

    assert!(bound);
}

#[tokio::test]
async fn a_head_that_is_not_the_last_entry_of_the_line_is_not_bound() {
    let rig = Rig::new(3).await;
    let (l, r) = (
        rig.line(2, 2, NOW + 100).await,
        rig.line(2, 2, NOW + 200).await,
    );
    let e = forked(&rig, &l, &r).await;
    let line = ids(&r);

    let bound = e
        .head_is_bound(&rig.id, &line[0], &line, &[false, false])
        .await
        .expect("answer");

    assert!(!bound);
}

/// Both entries are held, but the second does not extend the first: it
/// sits on the other line.
#[tokio::test]
async fn held_entries_that_do_not_chain_are_not_bound() {
    let rig = Rig::new(3).await;
    let (l, r) = (
        rig.line(2, 2, NOW + 100).await,
        rig.line(2, 2, NOW + 200).await,
    );
    let e = forked(&rig, &l, &r).await;
    let line = vec![id(&l[1]), id(&r[1])];

    let bound = e
        .head_is_bound(&rig.id, &line[1], &line, &[false, false])
        .await
        .expect("answer");

    assert!(!bound);
}

/// A head the engine does not hold is bound only when the cap, and nothing
/// else, is why: the same line is bound when the cap refused its last entry
/// and is not when nothing refused it.
#[tokio::test]
async fn an_unheld_head_is_bound_only_by_a_cap_refusal() {
    let rig = Rig::new(3).await;
    let l = rig.line(2, 2, NOW + 100).await;
    let r = rig.line(2, 3, NOW + 200).await;
    let e = forked(&rig, &l, &r[..2]).await;
    assert!(
        !rig.holds(&e, &r[2]).await,
        "premise: the third commit of the line is past the cap and not held"
    );
    let line = ids(&r);

    let refused = e
        .head_is_bound(&rig.id, &line[2], &line, &[false, false, true])
        .await
        .expect("answer");
    let unrefused = e
        .head_is_bound(&rig.id, &line[2], &line, &[false, false, false])
        .await
        .expect("answer");

    assert!(refused, "the cap answered the entry past it");
    assert!(!unrefused, "nothing says why the engine does not hold it");
}

/// Nothing of the line is held and nothing was refused: not bound, however
/// the line is shaped.
#[tokio::test]
async fn a_line_the_engine_holds_none_of_is_not_bound() {
    let rig = Rig::new(3).await;
    let e = rig.fed(2).await;
    let line = ids(&rig.line(2, 3, NOW + 300).await);

    let bound = e
        .head_is_bound(&rig.id, &line[2], &line, &[false; 3])
        .await
        .expect("answer");

    assert!(!bound);
}
