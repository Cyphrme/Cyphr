//! A URL takes a principal's slot in a pull only when it stands. The slot
//! is taken when the URL's standing is settled and is not `Failed`, so a
//! failing relay listed ahead of the honest URL of one principal cannot
//! silence it, and failover between two URLs of one server works.
//!
//! Node K3, B3 (the hacker's second round).

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use std::sync::atomic::{AtomicBool, Ordering};

use common::{Chain, GenesisMirror, kp};
use cyphr_net::gossip::{PeerAddr, PinnedPeer, pin};
use cyphr_net::{
    Anchor, ChannelBinding, ConnectError, Connector, PeerFailure, PeerStanding, Record, Request,
    pull,
};
use gossip::{Rig, rig_clock};

const T0: i64 = 1_700_000_000;

/// A carrier that can be taken down after the peer behind it was pinned.
struct Switch<'a, C> {
    inner: &'a C,
    down: AtomicBool,
}

impl<C: Connector + Sync> Connector for Switch<'_, C> {
    fn channel_binding(&self) -> Option<&ChannelBinding> {
        None
    }

    async fn exchange(&self, request: &Request) -> Result<Vec<u8>, ConnectError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(ConnectError::Unreachable("relay down".into()));
        }
        self.inner.exchange(request).await
    }
}

/// Claim: of two URLs pinned to one principal, one failing and one honest,
/// in either order of the pull, the principal has a witness: the honest
/// URL stands, is never `SamePrincipal`, and the pull's record takes the
/// chain it serves.
///
/// Turns red if the failing URL, listed first, takes the slot before it
/// answers and the honest URL is dropped as `SamePrincipal`.
#[tokio::test]
async fn a_failing_url_does_not_take_the_principals_slot() {
    let g = kp();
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
    .expect("the relay pins as the same principal");
    let (up, down) = (
        Switch {
            inner: &honest.front,
            down: AtomicBool::new(false),
        },
        Switch {
            inner: &honest.front,
            down: AtomicBool::new(true),
        },
    );

    for relay_first in [true, false] {
        let via_relay = PinnedPeer {
            peer: &relay,
            connector: &down,
        };
        let via_honest = PinnedPeer {
            peer: &honest.peer,
            connector: &up,
        };
        let peers = if relay_first {
            [via_relay, via_honest]
        } else {
            [via_honest, via_relay]
        };
        let mut record = Record::new(&g.pg(), Anchor::GenesisKey(g.domain_key(T0)))
            .with_clock(rig_clock);
        let report = pull(&mut record, &peers, &honest.pins).await;

        let standing = |url: &str| {
            &report
                .peers
                .iter()
                .find(|p| p.peer == url)
                .expect("an outcome per URL")
                .standing
        };
        assert!(
            !matches!(standing("https://honest.example"), PeerStanding::Failed(_)),
            "relay_first={relay_first}: the honest URL stands: {:?}",
            standing("https://honest.example")
        );
        assert!(
            !matches!(
                standing("https://relay.example"),
                PeerStanding::Failed(PeerFailure::SamePrincipal { .. })
            ),
            "the failing URL fails for its own reason"
        );
        assert!(record.tip().is_some(), "the honest URL's chain was pulled");
    }
}
