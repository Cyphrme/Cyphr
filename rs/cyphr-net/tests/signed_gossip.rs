//! Gossip is signed: a peer's answer is acted on only when it is a signed
//! statement verified against the pinned principal, and an answer that
//! does not verify refuses that peer for the round. There is no unsigned
//! path and no "answered, unsigned" verdict (nrd, Q3: "gossip should rely
//! on signed messages").
//!
//! Node K3, "Gossip is signed". The peers here serve a real chain and say
//! nothing the chain does not already prove, in an unsigned envelope, so
//! the only thing wrong with them is that they are unsigned. They pull
//! through `PullPeer`, as the rest of the suite does, and port with it to
//! the pinned peer type that replaces it.

mod common;

use common::{Chain, GenesisMirror, kp};
use cyphr_net::{Anchor, PeerStanding, PullPeer, Record, peer_heads, pull};

const T0: i64 = 1_700_000_000;

fn clock() -> i64 {
    T0 + 10_000
}

/// Claim: the same honest chain served in an unsigned envelope changes
/// nothing. The record stays empty and the peer's standing is a failure,
/// where the identical chain in a signed envelope would be pulled. (The
/// control is the existing pull suite: an unsigned honest chain extends
/// the record today.)
///
/// Turns red if an unsigned answer extends the record or earns any
/// standing other than `Failed`.
#[tokio::test]
async fn an_unsigned_peer_answer_is_refused_for_the_round() {
    let g = kp();
    let chain = Chain::new(&g).await;
    let mirror = GenesisMirror::of(&chain);
    let mut record = Record::new(&g.pg(), Anchor::GenesisKey(g.domain_key(T0))).with_clock(clock);
    let report = pull(
        &mut record,
        &[PullPeer {
            name: "unsigned",
            connector: &mirror,
        }],
    )
    .await;
    let standing = &report.peers[0].standing;
    assert!(
        matches!(standing, PeerStanding::Failed(_)),
        "an unsigned answer is refused, not classified: {standing:?}"
    );
    assert!(record.tip().is_none(), "nothing it served changed the record");
}

/// Claim: a peer's statement of its own heads is read only from a signed
/// answer. Asked for heads, an unsigned `/branches` is an error, never a
/// value the idle predicate could read.
///
/// Turns red if heads are returned from an unsigned envelope.
#[tokio::test]
async fn unsigned_branch_heads_are_not_a_value() {
    let g = kp();
    let chain = Chain::new(&g).await;
    let mirror = GenesisMirror::of(&chain);
    let heads = peer_heads(&mirror, &g.pg()).await;
    assert!(
        heads.is_err(),
        "an unsigned head list is refused: {:?}",
        heads.map(|h| h.map(|h| h.tips().map(str::to_owned).collect::<Vec<_>>()))
    );
}
