//! `Record::latest_now` is the principal's own latest word on time, and
//! one function answers it for every holder: chain transactions only,
//! never data actions, until the spec author rules on action `now`
//! (nrd, Q4; forge #220 question 8). With action storage optional, every
//! server then computes the same floor.
//!
//! Node K3, "Latest `now`".

mod common;

use common::{Chain, kp};
use cyphr_net::{Anchor, Record, verify_patch_body};
use proptest::prelude::*;

const T0: i64 = 1_700_000_000;

fn clock() -> i64 {
    T0 + 1_000_000
}

/// The record a holder builds from a patch of the genesis commit and a
/// second commit, with a data action dated `action_now` served in
/// the second entry (before its transaction); `None` serves no action.
async fn record_with(action_now: Option<i64>) -> Record {
    let (g, k1) = (kp(), kp());
    let pg = g.pg();
    let mut chain = Chain::new(&g).await;
    let action = match action_now {
        Some(now) => Some(chain.action("cyphr.me/comment/create", now).await),
        None => None,
    };
    let mut second = Vec::new();
    second.extend(action);
    second.extend(chain.commit(&k1, T0 + 100).await);
    let body = chain.patch(&[second]);
    let patch = verify_patch_body(&body, &pg, None).expect("the patch verifies");
    Record::from_entries(
        &pg,
        Anchor::GenesisKey(g.domain_key(T0)),
        clock,
        &patch.entries,
        &patch.actions,
    )
    .await
    .expect("the chain replays")
}

/// Claim: the record's latest `now` is the newest chain-transaction `now`,
/// whatever data actions it holds. Here the last commit is dated `T0 + 100`
/// and an action is dated after it.
///
/// Turns red if a data action's `now` raises the answer.
#[tokio::test]
async fn a_later_data_action_does_not_move_latest_now() {
    let record = record_with(Some(T0 + 500)).await;
    assert_eq!(
        record.principal().expect("held").actions().count(),
        1,
        "the action is held, so it is the reading that ignores it"
    );
    assert_eq!(record.latest_now(), Some(T0 + 100));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Metamorphic relation: adding a data action, dated anywhere, to the
    /// served history leaves `latest_now` equal to what it was without.
    ///
    /// Turns red for any action dated after the newest commit.
    #[test]
    fn data_actions_never_change_latest_now(offset in -60i64..5_000) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let without = record_with(None).await.latest_now();
            prop_assert_eq!(without, Some(T0 + 100));
            let with = record_with(Some(T0 + 100 + offset)).await.latest_now();
            prop_assert_eq!(with, without, "an action at +{}", offset);
            Ok(())
        })?;
    }
}
