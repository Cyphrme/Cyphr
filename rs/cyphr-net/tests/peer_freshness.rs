//! A signed head is fresh: its `now` is within the clock-skew tolerance of
//! the verifier's injected clock either way (360 s accepted, 361 s
//! refused), and a head with no `now` is refused (SPEC 15.9: "rejecting
//! outside ±360 s default tolerance ... and rejecting future-dated
//! messages"). Without it a relay, or anyone at the peer's URL, replays an
//! old signed head as the peer's current word.
//!
//! Node K3, H3. The faults are `PinError::Skewed { url, now, clock }` and
//! `PinError::Undated { url }`, reaching the caller as
//! `PeerFailure::Pin(..)`.

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use common::{Chain, kp, subject};
use cyphr_net::gossip::{PeerAddr, PinError, PinnedPeer, pin};
use cyphr_net::{PeerFailure, peer_heads};
use gossip::{CLOCK_AT, Host, MemPins, fixed_clock};

const T0: i64 = 1_700_000_000;
const SKEW: i64 = 360;
const URL: &str = "https://p.example";

/// What `peer_heads` makes of a head dated `at` (`None`: undated). The
/// peer is pinned on a statement at the lower edge of the window, so a head
/// anywhere in the window is not earlier than the stored date.
async fn heads_dated(at: Option<i64>) -> Result<(), PeerFailure> {
    let (g, d) = (kp(), kp());
    let mut chain = Chain::new(&g).await;
    let add = chain.commit(&d, T0 + 100).await;
    let host = Host::new(&g, chain.patch(&[add]));
    *host.server_now.lock().expect("now") = Some(CLOCK_AT - SKEW);
    let pins = MemPins::default();
    let peer = pin(&PeerAddr(URL.into()), &host, &pins, fixed_clock)
        .await
        .expect("a fresh server statement pins");
    *host.tip_now.lock().expect("now") = at;
    let (about, _) = subject();
    peer_heads(
        &PinnedPeer {
            peer: &peer,
            connector: &host,
        },
        &about,
        &pins,
        fixed_clock,
    )
    .await
    .map(drop)
}

/// Claim: a head dated within 360 s of the verifier's clock is taken,
/// either side, edges included; one 361 s away is `Skewed` naming the head's
/// date and the clock, either side, down to the hacker's Unix second 1.
///
/// Turns red if any head is taken whatever its date, or an edge is off by
/// one.
#[tokio::test]
async fn a_head_is_taken_exactly_within_the_clock_skew_tolerance() {
    for offset in [-SKEW, -1, 0, 1, SKEW] {
        heads_dated(Some(CLOCK_AT + offset))
            .await
            .unwrap_or_else(|why| panic!("a head dated {offset:+}s is within tolerance: {why}"));
    }
    for dated in [
        CLOCK_AT - SKEW - 1,
        CLOCK_AT + SKEW + 1,
        CLOCK_AT - 3_600,
        1,
    ] {
        match heads_dated(Some(dated)).await {
            Err(PeerFailure::Pin(PinError::Skewed { url, now, clock })) => {
                assert_eq!((url.as_str(), now, clock), (URL, dated, CLOCK_AT));
            },
            other => panic!("a head dated {dated}: expected Skewed, got {other:?}"),
        }
    }
}

/// Claim: a head with no `now` is `Undated`.
///
/// Turns red if an undated head is taken or refused as anything else.
#[tokio::test]
async fn an_undated_head_is_refused_as_undated() {
    match heads_dated(None).await {
        Err(PeerFailure::Pin(PinError::Undated { url })) => assert_eq!(url, URL),
        other => panic!("expected Undated, got {other:?}"),
    }
}
