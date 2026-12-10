//! A peer is a principal, not a URL: a pull holds at most one peer per
//! `pg`. A second URL pinned to a principal already in the pull is a
//! failed peer naming both URLs and the principal, and adds no head and no
//! standing, so a relay of one honest server is not a second witness.
//!
//! The relay is an attacker's: its own URL passes an honest
//! server's bytes on, pins as that server's principal and holds no key.

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use common::{Chain, GenesisMirror, Kp};
use cyphr_net::gossip::{PeerAddr, PinnedPeer, pin};
use cyphr_net::{Anchor, PeerStanding, Record, pull};
use gossip::{MemPins, Rig, Signed, rig_clock};

const T0: i64 = 1_700_000_000;

fn failed(report: &cyphr_net::PullReport, url: &str) -> Option<String> {
    let outcome = report.peers.iter().find(|p| p.peer == url)?;
    match &outcome.standing {
        PeerStanding::Failed(f) => Some(format!("{f} {f:?}")),
        _ => None,
    }
}

/// Claim: of two URLs that pin to one principal, the first in the pull is
/// the peer and the second is `Failed`, its failure naming both URLs and
/// the principal, with no head. The order of the pull decides which URL is
/// kept, never whether two are.
///
/// Turns red if both stand, the failure omits a URL or the principal, or
/// the relay contributes a head.
#[tokio::test]
async fn a_second_url_for_a_principal_in_the_pull_fails() {
    let g = Kp::generate();
    let chain = Chain::new(&g).await;
    let inner = GenesisMirror::of(&chain);
    let honest = Rig::new("https://honest.example", &inner).await;
    let relay = pin(
        &PeerAddr("https://relay.example".into()),
        &honest.front,
        &honest.pins,
        rig_clock,
    )
    .await
    .expect("a relay of the honest server pins as its principal");
    assert_eq!(&relay.pg, honest.front.pg());

    let via_relay = || PinnedPeer {
        peer: &relay,
        connector: &honest.front,
    };
    let honest_first = ["https://honest.example", "https://relay.example"];
    for [kept, dropped] in [honest_first, [honest_first[1], honest_first[0]]] {
        let mut record = Record::new(&g.pg(), Anchor::GenesisKey(g.key().with_first_seen(T0)))
            .with_clock(rig_clock);
        let mut peers = vec![honest.as_peer(), via_relay()];
        if kept != honest_first[0] {
            peers.reverse();
        }
        let report = pull(&mut record, &peers, &honest.pins).await;
        assert!(failed(&report, kept).is_none(), "{kept} is the peer kept");
        let why = failed(&report, dropped).unwrap_or_else(|| panic!("{dropped} must fail"));
        for part in [kept, dropped, &honest.front.pg().to_string()] {
            assert!(why.contains(part), "{part} missing from: {why}");
        }
        let outcome = report
            .peers
            .iter()
            .find(|p| p.peer == dropped)
            .expect("outcome");
        assert!(outcome.head.is_none(), "the second URL adds no head");
    }
}

/// Claim: over any peer list, the peers that did not fail for this reason
/// have distinct principals; two honest servers of two principals both
/// stand.
///
/// Turns red if two peers with one principal both stand.
#[tokio::test]
async fn the_peers_that_stand_have_distinct_principals() {
    let g = Kp::generate();
    let chain = Chain::new(&g).await;
    let inner = GenesisMirror::of(&chain);
    let pins = MemPins::default();
    let a = Rig::over("https://a.example", Signed::new(&inner).await, pins.clone()).await;
    let b = Rig::over("https://b.example", Signed::new(&inner).await, pins.clone()).await;
    let a_again = pin(
        &PeerAddr("https://a-again.example".into()),
        &a.front,
        &pins,
        rig_clock,
    )
    .await
    .expect("pins");

    let mut record =
        Record::new(&g.pg(), Anchor::GenesisKey(g.key().with_first_seen(T0))).with_clock(rig_clock);
    let report = pull(
        &mut record,
        &[
            a.as_peer(),
            PinnedPeer {
                peer: &a_again,
                connector: &a.front,
            },
            b.as_peer(),
        ],
        &pins,
    )
    .await;
    let principal = |url: &str| match url {
        "https://a.example" | "https://a-again.example" => a.front.pg().clone(),
        _ => b.front.pg().clone(),
    };
    let standing: Vec<_> = report
        .peers
        .iter()
        .filter(|p| !matches!(p.standing, PeerStanding::Failed(_)))
        .map(|p| principal(&p.peer))
        .collect();
    let mut distinct = standing.clone();
    distinct.sort_by_key(ToString::to_string);
    distinct.dedup();
    assert_eq!(standing.len(), distinct.len(), "{standing:?}");
    assert_eq!(standing.len(), 2, "both principals stand once");
}
