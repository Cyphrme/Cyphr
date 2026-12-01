//! A signed head is fresh: its `now` is within the clock-skew tolerance of
//! the verifier's clock either way, and a head with no `now` is refused
//! (SPEC 15.9: "rejecting outside ±360 s default tolerance ... and
//! rejecting future-dated messages"). Without it a relay, or anyone at the
//! peer's URL, replays an old signed head as the peer's current word.
//!
//! Node K3, H3. Statements are dated against the real clock, so the edges
//! are probed with a margin of five seconds either side of
//! `cyphr::DEFAULT_MAX_CLOCK_SKEW` (360): a second ticking over mid-test
//! must not decide a verdict.

mod common;

use common::{Chain, Host, MemPins, kp, now, subject};
use cyphr_net::gossip::{PeerAddr, PinnedPeer, pin};
use cyphr_net::peer_heads;

const T0: i64 = 1_700_000_000;
const SKEW: i64 = 360;

async fn host() -> Host {
    let (g, d) = (kp(), kp());
    let mut chain = Chain::new(&g).await;
    let add = chain.commit(&d, T0 + 100).await;
    Host::new(&g, chain.patch(&[add]))
}

/// What `peer_heads` makes of a head dated `at`.
async fn heads_dated(at: Option<i64>) -> Result<(), String> {
    let host = host().await;
    let peer = pin(&PeerAddr("https://p.example".into()), &host, &MemPins::default())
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
    )
    .await
    .map(drop)
    .map_err(|e| e.to_string())
}

/// Claim: a head dated within the tolerance of the verifier's clock is
/// taken, either side of it, and one outside is refused, either side, down
/// to the hacker's Unix second 1.
///
/// Turns red if any head is taken whatever its date.
#[tokio::test]
async fn a_head_is_taken_only_within_the_clock_skew_tolerance() {
    for offset in [-(SKEW - 5), -1, 0, 1, SKEW - 5] {
        heads_dated(Some(now() + offset))
            .await
            .unwrap_or_else(|why| panic!("a head dated {offset:+}s is within tolerance: {why}"));
    }
    for offset in [-3_600, -(SKEW + 5), SKEW + 5, 3_600] {
        assert!(
            heads_dated(Some(now() + offset)).await.is_err(),
            "a head dated {offset:+}s is outside tolerance and must be refused"
        );
    }
    assert!(
        heads_dated(Some(1)).await.is_err(),
        "a head dated Unix second 1 is refused"
    );
}

/// Claim: a head with no `now` states nothing about when, and is refused.
///
/// Guard: passes while the typed parser requires a `now`; red if an undated
/// head is ever taken.
#[tokio::test]
async fn an_undated_head_is_refused() {
    assert!(heads_dated(None).await.is_err());
}
