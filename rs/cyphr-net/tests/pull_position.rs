//! The position and the date a pinned peer is held to apply on every pull,
//! not only at the pin: a peer that rolls its chain back, or serves an
//! older or skewed statement, mid-session, after a successful pin, is
//! refused on the next pull. There is one check and every use of a peer's
//! chain goes through it.
//!
//! The refusal reaches the pull as
//! `PeerStanding::Failed(PeerFailure::Pin(PinError::..))`; the store is the
//! one the peer was pinned into, passed to `pull`, and the clock is the
//! record's.

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use common::{Chain, GenesisMirror, Kp};
use cyphr_net::gossip::{PeerAddr, PinError, pin};
use cyphr_net::{Anchor, PeerFailure, PeerStanding, PullReport, Record, pull};
use gossip::{MemPins, Rig, Signed, rig_clock};

const T0: i64 = 1_700_000_000;
const URL: &str = "https://p.example";

/// The standing the peer ended a pull in, as the fault it was refused with.
fn refused(report: &PullReport) -> Option<&PinError> {
    match &report.peers[0].standing {
        PeerStanding::Failed(PeerFailure::Pin(fault)) => Some(fault),
        _ => None,
    }
}

/// A peer that is the principal `sk` roots, with `adds` commits, over an
/// inner mirror of a different principal `g` that the record is of.
struct Session {
    g: Kp,
    patches: Vec<Vec<u8>>,
}

async fn session(adds: usize) -> (Session, Kp) {
    let (g, sk) = (Kp::generate(), Kp::generate());
    let mut chain = Chain::new(&sk).await;
    let mut blobs = Vec::new();
    for i in 0..adds {
        blobs.push(
            chain
                .commit(&Kp::generate(), T0 + 100 * (i as i64 + 1))
                .await,
        );
    }
    // patches[n] is the chain with its first n added commits.
    let patches = (0..=adds).map(|n| chain.patch(&blobs[..n])).collect();
    (Session { g, patches }, sk)
}

macro_rules! rig {
    ($inner:ident, $s:ident, $sk:ident, $adds:expr) => {{
        let chain = Chain::new(&$s.g).await;
        $inner = GenesisMirror::of(&chain);
        let front = Signed::with_own(&$inner, $sk.clone(), $s.patches[$adds].clone());
        Rig::over(URL, front, MemPins::default()).await
    }};
}

fn record(s: &Session) -> Record {
    Record::new(&s.g.pg(), Anchor::GenesisKey(s.g.key().with_first_seen(T0))).with_clock(rig_clock)
}

/// Claim: a peer pinned at three commits that serves its chain with only
/// two when it is pinned again is refused with `RolledBack { url, held: 3,
/// offered: 2 }`; the pull before it, over the whole chain, was not. A pull
/// reads the chain its pin followed, so the next round's pin is where a
/// rollback is met.
///
/// Turns red if a rollback between rounds is accepted or reported as
/// another fault.
#[tokio::test]
async fn a_rollback_between_rounds_is_refused_at_the_next_pin() {
    let (s, sk) = session(2).await;
    let inner;
    let rig = rig!(inner, s, sk, 2);
    let mut rec = record(&s);
    let first = pull(&mut rec, &[rig.as_peer()], &rig.pins).await;
    assert!(
        refused(&first).is_none(),
        "control: {:?}",
        first.peers[0].standing
    );

    rig.front.serve_own(s.patches[1].clone());
    match pin(&PeerAddr(URL.to_owned()), &rig.front, &rig.pins, rig_clock).await {
        Err(PinError::RolledBack { url, held, offered }) => {
            assert_eq!((url.as_str(), held, offered), (URL, 3, 2));
        },
        other => panic!("expected RolledBack, got {:?}", other.map(drop)),
    }
}

/// Claim: a statement older than the last accepted, served mid-session, is
/// `Stale { url, latest, offered }`; one 360 s ahead of the record's clock
/// is taken and one 361 s ahead is `Skewed { url, now, clock }`.
///
/// Turns red if an old or future-dated statement is taken on a later pull.
#[tokio::test]
async fn a_stale_or_skewed_statement_mid_session_is_refused_on_the_next_pull() {
    let (s, sk) = session(1).await;
    let inner;
    let rig = rig!(inner, s, sk, 1);
    let at = rig_clock();
    let mut rec = record(&s);
    assert!(refused(&pull(&mut rec, &[rig.as_peer()], &rig.pins).await).is_none());

    rig.front.date(at - 30);
    let stale = pull(&mut rec, &[rig.as_peer()], &rig.pins).await;
    match refused(&stale) {
        Some(PinError::Stale {
            url,
            latest,
            offered,
        }) => {
            assert_eq!((url.as_str(), *latest, *offered), (URL, at, at - 30));
        },
        other => panic!("expected Stale, got {other:?}"),
    }

    rig.front.date(at + 361);
    let skewed = pull(&mut rec, &[rig.as_peer()], &rig.pins).await;
    match refused(&skewed) {
        Some(PinError::Skewed { url, now, clock }) => {
            assert_eq!((url.as_str(), *now, *clock), (URL, at + 361, at));
        },
        other => panic!("expected Skewed, got {other:?}"),
    }

    rig.front.date(at + 360);
    let edge = pull(&mut rec, &[rig.as_peer()], &rig.pins).await;
    assert!(refused(&edge).is_none(), "{:?}", edge.peers[0].standing);
    assert_eq!(rig.pins.position(URL).map(|p| p.1), Some(at + 360));
}

/// Claim: a pull whose store cannot record the peer's position refuses the
/// peer for the round, `PinError::Store`, and uses nothing signed under the
/// unrecorded position.
///
/// Turns red if the peer is used although the store failed.
#[tokio::test]
async fn a_store_fault_refuses_the_peer_for_the_round() {
    let (s, sk) = session(2).await;
    let inner;
    let rig = rig!(inner, s, sk, 1);
    let mut rec = record(&s);
    assert!(refused(&pull(&mut rec, &[rig.as_peer()], &rig.pins).await).is_none());

    rig.front.serve_own(s.patches[2].clone());
    rig.pins.fail_record(true);
    let report = pull(&mut rec, &[rig.as_peer()], &rig.pins).await;
    assert!(
        matches!(refused(&report), Some(PinError::Store(_))),
        "{:?}",
        report.peers[0].standing
    );
    assert!(report.peers[0].head.is_none());
    assert_eq!(
        rig.pins.position(URL).map(|p| p.0),
        Some(2),
        "the position is as it was"
    );
}
