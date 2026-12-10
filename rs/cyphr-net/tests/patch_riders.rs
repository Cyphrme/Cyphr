//! A `/patch` commit entry is `txs`, `txs_meta` and `keys` (SPEC 4.6.2);
//! the server is stricter than the emitter, so an entry carrying a rider (a
//! data action in the commit's own `actions` member) is refused. Data
//! actions travel in the patch's `actions` member.

mod common;

use common::*;
use cyphr_net::PeerChain;
use serde_json::{Value, json};

const T: i64 = 1_700_000_000;

/// A patch body of genesis and one commit; the commit's entry carries a
/// data action of the genesis key when `riding`.
async fn follows(riding: bool) -> Result<(), cyphr_net::PeerFailure> {
    let g = Kp::generate();
    let mut peer = Chain::new(&g).await;
    let rider = peer.action("cyphr.me/app/post/create", T + 50).await;
    let commit = peer.commit(&Kp::generate(), T + 100).await;
    let mut body: Value =
        serde_json::from_slice(&patch_body(&[peer.genesis_commit.clone(), commit]))
            .expect("patch json");
    if riding {
        body["payload"]["entries"][1]["actions"] = json!([blob_object(&rider)]);
    }
    let pipe = Pipe::new(serde_json::to_vec(&body).expect("json"));
    let mut held = PeerChain::pin(&peer.pg(), g.key().with_first_seen(T)).await;
    held.follow(&pipe).await.map(|_| ())
}

/// Claim: a commit entry with a rider is refused; the same entry without
/// one follows. Turns red if the rider is replayed with the commit.
#[tokio::test]
async fn a_commit_entry_with_a_rider_is_refused() {
    follows(false)
        .await
        .expect("control: the plain entry follows");
    let riding = follows(true).await;
    assert!(
        matches!(
            riding,
            Err(cyphr_net::PeerFailure::Entry {
                index: 1,
                defect: cyphr_net::EntryDefect::Rider,
            })
        ),
        "the entry with a rider is refused as one: {riding:?}"
    );
}
