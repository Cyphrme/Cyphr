//! The tip an admitted commit reports ([`Ingested::tip`]) is the tip the
//! index then serves, so a push answer built from it cannot disagree with
//! `GET /tip`.

use test_fixtures::PushWire as _;

use crate::common::*;

/// Catches: ingest and the indexer picking different digest variants for
/// the same commit, or a reported `sequence` that is off by one.
#[tokio::test]
async fn the_tip_a_commit_reports_is_the_tip_the_index_serves() {
    let rig = Rig::new(2).await;
    let e = rig.engine();
    for state in &rig.states {
        let admitted = e
            .push_wire(&rig.id, Some(rig.genesis.clone()), &last(state))
            .await
            .expect("canonical chain");
        let reported = admitted.tip().expect("a commit forms a tip");
        let indexed = e.get_tip(&rig.id).await.expect("get_tip").expect("indexed");
        assert_eq!(reported.sequence, indexed.commit_count - 1);
        assert_eq!(reported.commit_id, indexed.commit_id);
        assert_eq!(
            (&reported.pr, &reported.sr, &reported.ar, &reported.cr),
            (&indexed.pr, &indexed.sr, &indexed.ar, &indexed.cr)
        );
    }
}
