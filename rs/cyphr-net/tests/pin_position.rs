//! A pinned peer's chain never goes back, and its statements never go
//! back in time. The pin keeps the peer's verified position in the store,
//! not in memory: `Pinned { pg, height, tip, latest_now }`, shared by every
//! URL pinned to one principal. On every pin the served chain is replayed
//! from genesis and must have at least `height` commits with the stored PR
//! at `height - 1`, or the peer is refused (`RolledBack`, `Diverged`) before
//! any signer is looked up; the new position is recorded before an answer
//! under it is used, and a store failure refuses the peer. A statement must
//! also not be earlier than the stored `latest_now`.
//!
//! The shapes: `pin(addr, connector, pins, clock)`, `Pinned { pg, height, tip, latest_now }`, and
//! the faults `RolledBack { url, held, offered }`, `Diverged { url, at }`
//! (`at` the position whose PR differs: `height - 1`), `Skewed { url, now,
//! clock }` and `Stale { url, latest, offered }`. The clock is injected, so
//! the edges are exact.

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use common::{Chain, Kp};
use cyphr_net::gossip::{PeerAddr, PinError, pin};
use gossip::{CLOCK_AT, Host, MemPins, fixed_clock};
use proptest::prelude::*;

const T0: i64 = 1_700_000_000;
const URL: &str = "https://p.example";

fn addr() -> PeerAddr {
    PeerAddr(URL.to_owned())
}

/// A chain of `g` with one key added per entry of `adds`, and the blobs of
/// each commit, so a prefix of the history is `patch(&blobs[..n])`.
async fn history<'a>(g: &'a Kp, adds: &[Kp]) -> (Chain<'a>, Vec<Vec<String>>) {
    let mut chain = Chain::new(g).await;
    let mut blobs = Vec::new();
    for (i, k) in adds.iter().enumerate() {
        blobs.push(chain.commit(k, T0 + 100 * (i as i64 + 1)).await);
    }
    (chain, blobs)
}

/// Claim: after a peer's chain of three commits is accepted, the same
/// principal served with only its first two is `RolledBack` naming the URL
/// and both heights, and the stored position is as it was.
///
/// Turns red if a shorter chain is accepted, or the store moves.
#[tokio::test]
async fn a_shorter_chain_than_the_pinned_position_is_rolled_back() {
    let g = Kp::generate();
    let (chain, blobs) = history(&g, &[Kp::generate(), Kp::generate()]).await;
    let host = Host::new(&g, chain.patch(&blobs));
    let store = MemPins::default();
    pin(&addr(), &host, &store, fixed_clock)
        .await
        .map(drop)
        .expect("whole chain pins");
    let held = store.position(URL).expect("recorded");
    assert_eq!(held.0, 3, "genesis and two commits");

    host.serve(chain.patch(&blobs[..1]));
    let err = pin(&addr(), &host, &store, fixed_clock)
        .await
        .map(drop)
        .expect_err("rolled back");
    match &err {
        PinError::RolledBack { url, held, offered } => {
            assert_eq!((url.as_str(), *held, *offered), (URL, 3, 2));
        },
        other => panic!("expected RolledBack, got {other:?}"),
    }
    assert_eq!(store.position(URL), Some(held));
}

/// Claim: a chain at least as long whose PR at the pinned height differs is
/// `Diverged`, and the store is as it was.
///
/// Turns red if a different history of the same principal is accepted.
#[tokio::test]
async fn a_different_chain_at_the_pinned_height_is_diverged() {
    let g = Kp::generate();
    let (chain, blobs) = history(&g, &[Kp::generate(), Kp::generate()]).await;
    let host = Host::new(&g, chain.patch(&blobs));
    let store = MemPins::default();
    pin(&addr(), &host, &store, fixed_clock)
        .await
        .map(drop)
        .expect("pins");
    let held = store.position(URL);

    let (other, other_blobs) = history(&g, &[Kp::generate(), Kp::generate(), Kp::generate()]).await;
    host.serve(other.patch(&other_blobs));
    let err = pin(&addr(), &host, &store, fixed_clock)
        .await
        .map(drop)
        .expect_err("diverged");
    assert!(
        matches!(&err, PinError::Diverged { url, at } if url == URL && *at == 2),
        "the PR at height - 1 = 2 differs: {err:?}"
    );
    assert_eq!(store.position(URL), held);
}

/// Claim: dropping the commit that revoked a peer key does not revive it:
/// the truncated chain is `RolledBack` before any signer is looked up, so
/// the answer is the rollback and not an acceptance of the revived key.
///
/// Turns red if the revived key's `/server` statement pins.
#[tokio::test]
async fn a_revoked_peer_key_is_not_revived_by_dropping_its_revoke() {
    let (g, d) = (Kp::generate(), Kp::generate());
    let mut chain = Chain::new(&g).await;
    let add = chain.commit(&d, T0 + 100).await;
    let revoke = chain.revoke(&d, T0 + 200).await;
    let mut host = Host::new(&g, chain.patch(&[add.clone(), revoke]));
    let store = MemPins::default();
    pin(&addr(), &host, &store, fixed_clock)
        .await
        .map(drop)
        .expect("pinned by the genesis key");

    host.signer = d.clone();
    host.serve(chain.patch(&[add]));
    let err = pin(&addr(), &host, &store, fixed_clock)
        .await
        .map(drop)
        .expect_err("refused");
    assert!(matches!(err, PinError::RolledBack { .. }), "{err:?}");
}

/// Claim: nor is the genesis key revived once a commit removed it: the
/// chain served back to its genesis, or to any prefix before the removal,
/// is `RolledBack` although the genesis key signs.
///
/// Turns red if the bare genesis key signs for a chain that dropped the
/// commit removing it.
#[tokio::test]
async fn a_removed_genesis_key_is_not_revived_by_a_prefix() {
    let (g, d) = (Kp::generate(), Kp::generate());
    let mut chain = Chain::new(&g).await;
    let add = chain.commit(&d, T0 + 100).await;
    let removal = chain.revoke_by(&g, &d, T0 + 200).await;
    let mut host = Host::new(&g, chain.patch(&[add.clone(), removal]));
    host.signer = d.clone();
    let store = MemPins::default();
    pin(&addr(), &host, &store, fixed_clock)
        .await
        .map(drop)
        .expect("pinned by the replacement key");

    host.signer = g.clone();
    for kept in [0, 1] {
        let served = if kept == 0 {
            chain.patch(&[])
        } else {
            chain.patch(std::slice::from_ref(&add))
        };
        host.serve(served);
        let err = pin(&addr(), &host, &store, fixed_clock)
            .await
            .map(drop)
            .expect_err("refused");
        assert!(
            matches!(err, PinError::RolledBack { .. }),
            "{kept} commits: {err:?}"
        );
    }
}

/// Claim: a store that cannot record the new position refuses the peer:
/// a peer whose chain grew is not used on a position that was not kept.
///
/// Turns red if a pin succeeds although `record` failed, or the position
/// moved without being recorded.
#[tokio::test]
async fn a_store_that_cannot_record_the_position_refuses_the_peer() {
    let g = Kp::generate();
    let (chain, blobs) = history(&g, &[Kp::generate(), Kp::generate()]).await;
    let host = Host::new(&g, chain.patch(&blobs[..1]));
    let store = MemPins::default();
    pin(&addr(), &host, &store, fixed_clock)
        .await
        .map(drop)
        .expect("pins");
    let held = store.position(URL);

    host.serve(chain.patch(&blobs));
    store.fail_record(true);
    let err = pin(&addr(), &host, &store, fixed_clock)
        .await
        .map(drop)
        .expect_err("refused");
    assert!(
        matches!(&err, PinError::Store(why) if why == "disk gone"),
        "{err:?}"
    );
    assert_eq!(store.position(URL), held);
    store.fail_record(false);
    pin(&addr(), &host, &store, fixed_clock)
        .await
        .map(drop)
        .expect("pins once it can record");
    assert_eq!(store.position(URL).map(|p| p.0), Some(3));
}

/// Claim: a second URL reads and writes the principal's one position: what
/// one URL accepted, a URL the store has never seen cannot be rolled below
/// on its first contact. The relay is NOT pinned first; it serves a shorter
/// chain at once, and is `RolledBack` naming itself, the held height and the
/// offered one, and is not recorded.
///
/// Turns red if positions are kept per URL, or a new URL is checked against
/// nothing.
#[tokio::test]
async fn the_position_belongs_to_the_principal_not_the_url() {
    let g = Kp::generate();
    let (chain, blobs) = history(&g, &[Kp::generate(), Kp::generate()]).await;
    let host = Host::new(&g, chain.patch(&blobs));
    let store = MemPins::default();
    pin(&addr(), &host, &store, fixed_clock)
        .await
        .map(drop)
        .expect("pins");

    host.serve(chain.patch(&blobs[..1]));
    let relay = PeerAddr("https://relay.example".into());
    let err = pin(&relay, &host, &store, fixed_clock)
        .await
        .map(drop)
        .expect_err("the relay is below the principal's position");
    match &err {
        PinError::RolledBack { url, held, offered } => {
            assert_eq!((url.as_str(), *held, *offered), (relay.0.as_str(), 3, 2));
        },
        other => panic!("expected RolledBack, got {other:?}"),
    }
    assert!(
        store.pg_of(&relay.0).is_none(),
        "a refused first contact is not recorded"
    );
}

/// Claim: nor can a never-seen URL put a different history at the held
/// height: first contact serving another chain of the same principal is
/// `Diverged` at the held position, and is not recorded.
///
/// Turns red if a new URL's first contact is checked against nothing.
#[tokio::test]
async fn a_new_url_serving_a_different_chain_is_diverged_on_first_contact() {
    let g = Kp::generate();
    let (chain, blobs) = history(&g, &[Kp::generate(), Kp::generate()]).await;
    let host = Host::new(&g, chain.patch(&blobs));
    let store = MemPins::default();
    pin(&addr(), &host, &store, fixed_clock)
        .await
        .map(drop)
        .expect("pins");

    let (other, other_blobs) = history(&g, &[Kp::generate(), Kp::generate()]).await;
    host.serve(other.patch(&other_blobs));
    let relay = PeerAddr("https://relay.example".into());
    let err = pin(&relay, &host, &store, fixed_clock)
        .await
        .map(drop)
        .expect_err("another history at the held height");
    assert!(
        matches!(&err, PinError::Diverged { url, at } if url == &relay.0 && *at == 2),
        "{err:?}"
    );
    assert!(store.pg_of(&relay.0).is_none());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(12))]

    /// Property over any sequence of served prefixes of one history, with
    /// restarts between: a prefix is accepted iff it is at least as long as
    /// the longest accepted so far; the stored height equals that longest
    /// and never decreases; every shorter prefix is refused, whichever key
    /// the commits it drops removed.
    ///
    /// Turns red if any strict prefix is served after a longer one was
    /// accepted, or the stored height ever goes down.
    #[test]
    fn the_stored_height_never_decreases(
        served in proptest::collection::vec((1usize..=4, any::<bool>()), 1..8),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread().build().expect("runtime");
        rt.block_on(async {
            let g = Kp::generate();
            let others = [Kp::generate(), Kp::generate(), Kp::generate()];
            let (chain, blobs) = history(&g, &others).await;
            let host = Host::new(&g, chain.patch(&blobs));
            let mut store = MemPins::default();
            let mut held = 0usize;
            for (len, restart) in served {
                if restart {
                    store = store.restarted();
                }
                host.serve(chain.patch(&blobs[..len - 1]));
                let result = pin(&addr(), &host, &store, fixed_clock).await.map(drop);
                prop_assert_eq!(result.is_ok(), len >= held, "served {} after {}", len, held);
                held = held.max(len);
                prop_assert_eq!(store.position(URL).map(|p| p.0), Some(held as u64));
            }
            let log = store.log();
            prop_assert!(log.windows(2).all(|w| w[0].0 <= w[1].0), "{:?}", log);
            Ok(())
        })?;
    }
}

/// Claim: a `/server` statement never older than the last accepted for the
/// principal: the same date again is accepted (two heads in one second), a
/// later date advances the stored `latest_now`, an earlier one inside the
/// window is `Stale` naming the stored and offered dates, and the store
/// keeps the later one.
///
/// Turns red if an older statement is accepted after a newer one.
#[tokio::test]
async fn a_statement_older_than_the_last_accepted_is_stale() {
    let g = Kp::generate();
    let (chain, blobs) = history(&g, &[Kp::generate()]).await;
    let host = Host::new(&g, chain.patch(&blobs));
    let store = MemPins::default();
    pin(&addr(), &host, &store, fixed_clock)
        .await
        .map(drop)
        .expect("pins");
    assert_eq!(store.position(URL).map(|p| p.1), Some(CLOCK_AT));

    pin(&addr(), &host, &store, fixed_clock)
        .await
        .map(drop)
        .expect("the same date again");
    *host.server_now.lock().expect("now") = Some(CLOCK_AT + 1);
    pin(&addr(), &host, &store, fixed_clock)
        .await
        .map(drop)
        .expect("a later date");
    assert_eq!(store.position(URL).map(|p| p.1), Some(CLOCK_AT + 1));

    *host.server_now.lock().expect("now") = Some(CLOCK_AT - 30);
    let err = pin(&addr(), &host, &store, fixed_clock)
        .await
        .map(drop)
        .expect_err("stale");
    match &err {
        PinError::Stale {
            url,
            latest,
            offered,
        } => {
            assert_eq!(
                (url.as_str(), *latest, *offered),
                (URL, CLOCK_AT + 1, CLOCK_AT - 30)
            );
        },
        other => panic!("expected Stale, got {other:?}"),
    }
    assert_eq!(store.position(URL).map(|p| p.1), Some(CLOCK_AT + 1));
}

/// Claim: a `/server` statement 360 s either side of the verifier's clock
/// pins, and one 361 s away is `Skewed` naming its date and the clock and
/// pins nothing; an undated one is `Undated`.
///
/// Turns red if any statement is taken whatever its date, or an edge is off
/// by one.
#[tokio::test]
async fn a_server_statement_is_taken_exactly_within_the_skew_tolerance() {
    let g = Kp::generate();
    let (chain, blobs) = history(&g, &[Kp::generate()]).await;
    for offset in [-360, 360, 0] {
        let host = Host::new(&g, chain.patch(&blobs));
        *host.server_now.lock().expect("now") = Some(CLOCK_AT + offset);
        let store = MemPins::default();
        pin(&addr(), &host, &store, fixed_clock)
            .await
            .map(drop)
            .unwrap_or_else(|why| panic!("{offset:+}s: {why}"));
    }
    for offset in [-361, 361, -3_000] {
        let host = Host::new(&g, chain.patch(&blobs));
        let dated = CLOCK_AT + offset;
        *host.server_now.lock().expect("now") = Some(dated);
        let store = MemPins::default();
        let err = pin(&addr(), &host, &store, fixed_clock)
            .await
            .map(drop)
            .expect_err("skewed");
        match &err {
            PinError::Skewed { url, now, clock } => {
                assert_eq!((url.as_str(), *now, *clock), (URL, dated, CLOCK_AT));
            },
            other => panic!("{offset:+}s: expected Skewed, got {other:?}"),
        }
        assert!(store.pg_of(URL).is_none(), "nothing is pinned");
    }
    let host = Host::new(&g, chain.patch(&blobs));
    *host.server_now.lock().expect("now") = None;
    let err = pin(&addr(), &host, &MemPins::default(), fixed_clock)
        .await
        .map(drop)
        .expect_err("undated");
    assert!(
        matches!(&err, PinError::Undated { url } if url == URL),
        "{err:?}"
    );
}
