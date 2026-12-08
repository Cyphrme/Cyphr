//! Gossip is signed: a peer's answer is acted on only when it is a signed
//! statement verified against the pinned principal, and an answer that
//! does not verify refuses that peer for the round. There is no unsigned
//! path and no "answered, unsigned" verdict (nrd: "gossip should rely
//! on signed messages").
//!
//! The peers here serve a real chain and say
//! nothing the chain does not already prove, so the only thing wrong with
//! them is that their statement of their own heads is not signed. Each is
//! pinned over a signed front, which then withholds its signature.

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use common::{Chain, GenesisMirror, Kp};
use cyphr_net::{Anchor, PeerStanding, Record, peer_heads, pull};
use gossip::{Rig, rig_clock};

const T0: i64 = 1_700_000_000;

/// Claim: the same honest chain served with its statement unsigned changes
/// nothing. The control is the same peer signing: it is pulled. Withheld,
/// the record stays empty and the peer's standing is a failure.
///
/// Turns red if an unsigned answer extends the record or earns any
/// standing other than `Failed`, or the control is not pulled.
#[tokio::test]
async fn an_unsigned_peer_answer_is_refused_for_the_round() {
    let g = Kp::generate();
    let chain = Chain::new(&g).await;
    let mirror = GenesisMirror::of(&chain);
    let rig = Rig::new("unsigned", &mirror).await;

    let mut signed =
        Record::new(&g.pg(), Anchor::GenesisKey(g.key().with_first_seen(T0))).with_clock(rig_clock);
    pull(&mut signed, &[rig.as_peer()], &rig.pins).await;
    assert!(
        signed.tip().is_some(),
        "control: signed, the chain is pulled"
    );

    rig.front.withhold(true);
    let mut record =
        Record::new(&g.pg(), Anchor::GenesisKey(g.key().with_first_seen(T0))).with_clock(rig_clock);
    let report = pull(&mut record, &[rig.as_peer()], &rig.pins).await;
    let standing = &report.peers[0].standing;
    assert!(
        matches!(standing, PeerStanding::Failed(_)),
        "an unsigned answer is refused, not classified: {standing:?}"
    );
    assert!(report.peers[0].head.is_none(), "no head was taken");
    assert!(
        record.tip().is_none(),
        "nothing it served changed the record"
    );
}

/// Claim: a peer's statement of its own heads is read only from a signed
/// answer. Asked for heads, an unsigned `/tip` is an error, never a value
/// the idle predicate could read; signed, the same answer is attested by
/// the key that signed it.
///
/// Turns red if heads are returned from an unsigned answer, or the signed
/// control is not attested.
#[tokio::test]
async fn unsigned_branch_heads_are_not_a_value() {
    let g = Kp::generate();
    let chain = Chain::new(&g).await;
    let mirror = GenesisMirror::of(&chain);
    let rig = Rig::new("heads", &mirror).await;

    let signed = peer_heads(&rig.as_peer(), &g.pg(), &rig.pins, rig_clock)
        .await
        .expect("a signed answer reads")
        .expect("the peer holds the principal");
    assert_eq!(signed.by, rig.front.signer().tmb);
    assert_eq!(signed.value.tips().count(), 1);

    rig.front.withhold(true);
    let heads = peer_heads(&rig.as_peer(), &g.pg(), &rig.pins, rig_clock).await;
    assert!(
        heads.is_err(),
        "an unsigned head list is refused: {:?}",
        heads.map(|h| h.map(|h| h.value.tips().map(str::to_owned).collect::<Vec<_>>()))
    );
}
