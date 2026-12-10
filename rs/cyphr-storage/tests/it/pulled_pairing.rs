//! `ingest_pulled` pairs a branch commit a cap refused alone with the next
//! commit *offered*. The server flattens every branch of a peer's fork into
//! one list, so the next commit offered after one branch's last can be the
//! first commit of a different branch, not its child.
//!
//! Property (metamorphic): the answer to a branch commit does not depend on
//! which unrelated branch the peer lists after it.

use cyphr_storage::engine::{EngineError, PulledOffer};

use crate::common::*;

/// Commit 2 canonical, canonical line `l`, a rival line `r` of three
/// commits (the third is past the depth cap) and a second rival line `s`
/// of two. Offered as `[r0, r1, r2]` the cap answers `r2`; offered as
/// `[r0, r1, r2, s0, s1]` `r2` is paired with `s0`, which is not its child.
#[tokio::test]
async fn a_cap_refusal_is_not_answered_by_the_next_branchs_root() {
    let rig = Rig::new(3).await;
    let l = rig.line(2, 2, NOW + 100).await;
    let r = rig.line(2, 3, NOW + 200).await;
    let s = rig.line(2, 2, NOW + 300).await;
    let bundles = |ps: &[cyphr::Principal]| -> Vec<_> {
        ps.iter()
            .map(|p| last(p).decode_commit().expect("a commit"))
            .collect()
    };

    let answer_at_r2 = |offered: Vec<_>| {
        let (rig, l) = (&rig, &l);
        async move {
            let e = rig.fed(2).await;
            for p in l {
                rig.submit(&e, &last(p)).await.expect("canonical line");
            }
            e.ingest_pulled(
                &rig.id,
                &PulledOffer {
                    genesis: Some(&rig.genesis),
                    commits: &[],
                    actions: &[],
                    branches: &offered,
                    resyncs: &[],
                },
            )
            .await
        }
    };

    let alone = answer_at_r2(bundles(&r)).await;
    assert!(
        matches!(
            alone.branches[2].result,
            Err(EngineError::Errored { .. } | EngineError::BranchLimit { .. })
        ),
        "premise: the cap refuses the third commit of a line: {:?}",
        alone.branches[2].result
    );

    let flat: Vec<_> = bundles(&r).into_iter().chain(bundles(&s)).collect();
    let crossed = answer_at_r2(flat).await;
    assert!(
        matches!(
            crossed.branches[2].result,
            Err(EngineError::Errored { .. } | EngineError::BranchLimit { .. })
        ),
        "r2's answer is the cap's, whatever branch follows it; got {:?} (paired={})",
        crossed.branches[2].result,
        crossed.branches[2].paired
    );
}

/// A branch root the caps refuse alone, offered with its own extension, is
/// answered by the pair, not by the cap: `paired`, and both commits are
/// kept as a retained line (the engine answers a kept pair
/// `Protocol(CommitMismatch)`, as it retains rather than adopts it).
///
/// The setup is a full per-key quota: the thief's line `j` and two junk
/// rivals `x`, `y` fill the key's slots, so the owner's root `o0` is
/// refused alone but changes the standing with `o1` (rule X).
#[tokio::test]
async fn a_cap_refused_root_is_adopted_with_its_own_extension() {
    let rig = Rig::new(3).await;
    let j = rig.line(2, 2, NOW + 100).await;
    let x = rig.line(1, 1, NOW + 110).await;
    let y = rig.line(1, 1, NOW + 111).await;
    let o = rig.line(2, 2, NOW + 120).await;

    let e = rig.fed(2).await;
    for p in [&j[0], &j[1], &x[0], &y[0]] {
        let _ = rig.submit(&e, &last(p)).await;
    }
    assert!(
        matches!(
            rig.submit(&e, &last(&o[0])).await,
            Err(EngineError::BranchLimit { .. })
        ),
        "premise: the quota is full, so the root alone is refused"
    );

    let offered: Vec<_> = o
        .iter()
        .map(|p| last(p).decode_commit().expect("a commit"))
        .collect();
    let answers = e
        .ingest_pulled(
            &rig.id,
            &PulledOffer {
                genesis: Some(&rig.genesis),
                commits: &[],
                actions: &[],
                branches: &offered,
                resyncs: &[],
            },
        )
        .await;
    let root = &answers.branches[0];
    assert!(
        root.paired && matches!(root.result, Err(EngineError::Protocol(_))),
        "the root is answered by its pair, not the cap: {root:?}"
    );
    assert!(rig.holds(&e, &o[0]).await, "the root is kept");
    assert!(rig.holds(&e, &o[1]).await, "the extension is kept");
}
