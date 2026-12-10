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
#[ignore = "RED: pulled pairing crosses a branch boundary"]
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
