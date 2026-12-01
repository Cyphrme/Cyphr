//! A rival's fork point is read from a bounded cache of principal states
//! before storage is asked: a second authenticated rival at a fork point
//! already verified replays nothing, and the cache never holds more than
//! its capacity (Q2: "fine for a read cache", with the store on a miss).

mod common;

use common::*;

/// For every fork point of a chain, the first authenticated rival there
/// replays the chain to it, and a second one, dated otherwise, replays
/// nothing and is served from the cache.
#[tokio::test]
async fn a_second_rival_at_a_verified_fork_point_replays_nothing() {
    let rig = Rig::new(6).await;
    for fork_point in 1..5 {
        let e = rig.fed(5).await;
        let first = rig.line(fork_point, 1, NOW + 100).await;
        let second = rig.line(fork_point, 1, NOW + 200).await;

        let _ = rig.submit(&e, &last(&first[0])).await;
        assert_eq!(
            e.list_branches(&rig.id).await.expect("branches").len(),
            2,
            "premise: the first rival is kept (fork point {fork_point})"
        );
        let (replays, hits) = (e.retention_replays(), e.state_cache_hits());

        let _ = rig.submit(&e, &last(&second[0])).await;
        assert_eq!(
            e.list_branches(&rig.id).await.expect("branches").len(),
            3,
            "premise: the second rival is kept (fork point {fork_point})"
        );
        assert_eq!(
            e.retention_replays(),
            replays,
            "the second rival at {fork_point} replayed"
        );
        assert!(
            e.state_cache_hits() > hits,
            "the second rival at {fork_point} was not served from the cache"
        );
    }
}

/// However deep the search goes, the cache holds at most its capacity, and
/// an engine told to keep nothing still answers.
#[tokio::test]
async fn the_state_cache_never_holds_more_than_its_capacity() {
    let rig = Rig::new(6).await;
    for capacity in [0, 1, 3] {
        let e = rig.fed(5).await.with_kept_states(capacity);
        for fork_point in 0..5 {
            let rival = rig.line(fork_point, 1, NOW + 300 + fork_point as i64).await;
            let _ = rig.submit(&e, &last(&rival[0])).await;
            assert!(
                e.state_cache_len() <= capacity,
                "{} states held over capacity {capacity}",
                e.state_cache_len()
            );
        }
    }
}
