//! A pull applied against a verifier's anchor is refused when the anchor's
//! genesis is not the pulled principal's: the engine does not hold a chain
//! under an id its offered genesis does not derive.

use cyphr::replay::BundleRef;
use cyphr::revoke::Cutoff;
use cyphr_storage::Genesis;
use cyphr_storage::engine::EngineError;
use cyphr_storage::verifier::{GenesisSource, PullPolicy, Pulled, UnreadableOpener, apply_pull};

use crate::common::*;

#[tokio::test]
async fn a_pull_anchored_on_another_principals_genesis_is_refused() {
    let rig = Rig::new(2).await;
    let other = Genesis::Implicit(Kp::generate().key());
    let e = rig.engine();
    let commits: Vec<_> = rig
        .states
        .iter()
        .map(|p| last(p).decode_commit().expect("a commit"))
        .collect();
    let since: Vec<_> = commits.iter().map(BundleRef::Commit).collect();

    let applied = apply_pull(
        &e,
        &rig.id,
        &Pulled {
            revokes: &[],
            located: &[],
            since: &since,
            branches: &[],
            resyncs: &[],
        },
        &PullPolicy {
            genesis: GenesisSource::Anchored(Some(&other)),
            receipt: Cutoff(NOW),
            unreadable_opener: UnreadableOpener::Refuse,
        },
    )
    .await
    .expect("the pull is applied");

    assert!(
        applied.answers.commits.iter().all(|a| a.result.is_err()),
        "a chain offered under a foreign anchor was accepted: {:?}",
        applied.answers.commits
    );
    assert!(
        matches!(
            applied.answers.commits[0].result,
            Err(EngineError::GenesisMismatch(_))
        ),
        "the genesis commit is refused as a foreign genesis: {:?}",
        applied.answers.commits[0]
    );
    for s in &rig.states {
        assert!(!rig.holds(&e, s).await, "a refused commit is held");
    }
}
