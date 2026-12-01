//! The store contract every `PinStore` meets, the server's and the CLI's
//! included: the position belongs to the principal. After `record(a, p)`,
//! `pinned(b)` for any URL `b` pinned to the same principal returns `p`'s
//! `height`, `tip` and `latest_now`; `forget(url)` removes the URL's pin and
//! leaves the principal's position.
//!
//! Node K3, "Shapes for H2 and H3". `contract` is generic over the store so
//! K4's stores are run through it; here it runs over the suite's fake,
//! with `Pinned` values the library itself produced by pinning.

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use common::{Chain, kp};
use cyphr_net::gossip::{PeerAddr, PinStore, pin};
use gossip::{Host, MemPins, fixed_clock};

const T0: i64 = 1_700_000_000;

/// Two URLs pinned to one principal, the first then advancing: the second
/// reads the advanced position, and forgetting the first leaves it.
async fn contract<S: PinStore>(store: &S) {
    let g = kp();
    let mut chain = Chain::new(&g).await;
    let first = chain.commit(&kp(), T0 + 100).await;
    let second = chain.commit(&kp(), T0 + 200).await;
    let host = Host::new(&g, chain.patch(std::slice::from_ref(&first)));
    let (a, b) = (
        PeerAddr("https://a.example".into()),
        PeerAddr("https://b.example".into()),
    );
    pin(&a, &host, store, fixed_clock)
        .await
        .map(drop)
        .expect("a pins");
    pin(&b, &host, store, fixed_clock)
        .await
        .map(drop)
        .expect("b pins");

    // `a` advances: its record is what `b` must read.
    host.serve(chain.patch(&[first, second]));
    pin(&a, &host, store, fixed_clock)
        .await
        .map(drop)
        .expect("a advances");
    let at_a = store
        .pinned(&a.0)
        .await
        .expect("read")
        .expect("a is pinned");
    let at_b = store
        .pinned(&b.0)
        .await
        .expect("read")
        .expect("b is pinned");
    assert_eq!(at_a.height, 3);
    assert_eq!(
        (at_b.height, &at_b.tip, at_b.latest_now),
        (at_a.height, &at_a.tip, at_a.latest_now),
        "b reads the position a recorded"
    );

    store.forget(&a.0).await.expect("forget");
    assert!(
        store.pinned(&a.0).await.expect("read").is_none(),
        "a is no longer pinned"
    );
    let kept = store
        .pinned(&b.0)
        .await
        .expect("read")
        .expect("b is pinned");
    assert_eq!(
        (kept.height, kept.latest_now),
        (at_a.height, at_a.latest_now)
    );
}

/// Claim: the suite's store meets the contract, so a test that fails with
/// it fails for the library and not for the fake.
///
/// Turns red if positions are kept per URL, or `forget` takes the
/// principal's position with it.
#[tokio::test]
async fn the_position_belongs_to_the_principal() {
    contract(&MemPins::default()).await;
}
