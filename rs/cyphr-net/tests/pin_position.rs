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
//! Node K3, H2 and H3. Assumed shapes, as the frame names them:
//! `PinStore::{pinned -> Option<Pinned>, record(&Pinned), forget}`;
//! `Pinned` is `Clone` with readable `pg`, `height: u64`, `latest_now: i64`;
//! `PinError::{RolledBack { url, held, offered }, Diverged { url, .. }}`.
//! Where the frame names no variant (a stale or too-skewed statement) the
//! test asserts an error and an unchanged store, and says so.

mod common;

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{Chain, Host, Kp, kp, now};
use cyphr::PrincipalGenesis;
use cyphr_net::gossip::{PeerAddr, PinError, PinStore, Pinned, pin};
use proptest::prelude::*;

const T0: i64 = 1_700_000_000;
const URL: &str = "https://p.example";

/// An in-memory store with the contract of the frame: a position per
/// principal, shared by the URLs pinned to it, and a log of every position
/// recorded.
#[derive(Default, Clone)]
struct Positions {
    urls: std::sync::Arc<Mutex<BTreeMap<String, PrincipalGenesis>>>,
    at: std::sync::Arc<Mutex<BTreeMap<PrincipalGenesis, Pinned>>>,
    log: std::sync::Arc<Mutex<Vec<(u64, i64)>>>,
    fail_record: std::sync::Arc<AtomicBool>,
}

impl Positions {
    fn position(&self, url: &str) -> Option<(u64, i64)> {
        let pg = self.urls.lock().expect("urls").get(url).cloned()?;
        let at = self.at.lock().expect("at");
        at.get(&pg).map(|p| (p.height, p.latest_now))
    }

    /// The store as a restarted process finds it: the same records, no
    /// process state.
    fn restarted(&self) -> Self {
        Self {
            urls: std::sync::Arc::new(Mutex::new(self.urls.lock().expect("urls").clone())),
            at: std::sync::Arc::new(Mutex::new(self.at.lock().expect("at").clone())),
            log: self.log.clone(),
            fail_record: self.fail_record.clone(),
        }
    }
}

impl PinStore for Positions {
    async fn pinned(&self, url: &str) -> Result<Option<Pinned>, PinError> {
        Ok(self
            .urls
            .lock()
            .expect("urls")
            .get(url)
            .and_then(|pg| self.at.lock().expect("at").get(pg).cloned()))
    }

    async fn record(&self, url: &str, pinned: &Pinned) -> Result<(), PinError> {
        if self.fail_record.load(Ordering::SeqCst) {
            return Err(PinError::Store("disk gone".to_owned()));
        }
        self.urls
            .lock()
            .expect("urls")
            .insert(url.to_owned(), pinned.pg.clone());
        self.at
            .lock()
            .expect("at")
            .insert(pinned.pg.clone(), pinned.clone());
        self.log
            .lock()
            .expect("log")
            .push((pinned.height, pinned.latest_now));
        Ok(())
    }

    async fn forget(&self, url: &str) -> Result<(), PinError> {
        self.urls.lock().expect("urls").remove(url);
        Ok(())
    }
}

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
    let g = kp();
    let (chain, blobs) = history(&g, &[kp(), kp()]).await;
    let host = Host::new(&g, chain.patch(&blobs));
    let store = Positions::default();
    pin(&addr(), &host, &store).await.map(drop).expect("whole chain pins");
    let held = store.position(URL).expect("recorded");
    assert_eq!(held.0, 3, "genesis and two commits");

    host.serve(chain.patch(&blobs[..1]));
    let err = pin(&addr(), &host, &store).await.map(drop).expect_err("rolled back");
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
    let g = kp();
    let (chain, blobs) = history(&g, &[kp(), kp()]).await;
    let host = Host::new(&g, chain.patch(&blobs));
    let store = Positions::default();
    pin(&addr(), &host, &store).await.map(drop).expect("pins");
    let held = store.position(URL);

    let (other, other_blobs) = history(&g, &[kp(), kp(), kp()]).await;
    host.serve(other.patch(&other_blobs));
    let err = pin(&addr(), &host, &store).await.map(drop).expect_err("diverged");
    assert!(
        matches!(&err, PinError::Diverged { url, .. } if url == URL),
        "{err:?}"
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
    let (g, d) = (kp(), kp());
    let mut chain = Chain::new(&g).await;
    let add = chain.commit(&d, T0 + 100).await;
    let revoke = chain.revoke(&d, T0 + 200).await;
    let mut host = Host::new(&g, chain.patch(&[add.clone(), revoke]));
    let store = Positions::default();
    pin(&addr(), &host, &store).await.map(drop).expect("pinned by the genesis key");

    host.signer = d.duplicate();
    host.serve(chain.patch(&[add]));
    let err = pin(&addr(), &host, &store).await.map(drop).expect_err("refused");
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
    let (g, d) = (kp(), kp());
    let mut chain = Chain::new(&g).await;
    let add = chain.commit(&d, T0 + 100).await;
    let removal = chain.revoke_by(&g, &d, T0 + 200).await;
    let mut host = Host::new(&g, chain.patch(&[add.clone(), removal]));
    host.signer = d.duplicate();
    let store = Positions::default();
    pin(&addr(), &host, &store).await.map(drop).expect("pinned by the replacement key");

    host.signer = g.duplicate();
    for kept in [0, 1] {
        let served = if kept == 0 { chain.patch(&[]) } else { chain.patch(&[add.clone()]) };
        host.serve(served);
        let err = pin(&addr(), &host, &store).await.map(drop).expect_err("refused");
        assert!(matches!(err, PinError::RolledBack { .. }), "{kept} commits: {err:?}");
    }
}

/// Claim: a store that cannot record the new position refuses the peer:
/// a peer whose chain grew is not used on a position that was not kept.
///
/// Turns red if a pin succeeds although `record` failed, or the position
/// moved without being recorded.
#[tokio::test]
async fn a_store_that_cannot_record_the_position_refuses_the_peer() {
    let g = kp();
    let (chain, blobs) = history(&g, &[kp(), kp()]).await;
    let host = Host::new(&g, chain.patch(&blobs[..1]));
    let store = Positions::default();
    pin(&addr(), &host, &store).await.map(drop).expect("pins");
    let held = store.position(URL);

    host.serve(chain.patch(&blobs));
    store.fail_record.store(true, Ordering::SeqCst);
    let err = pin(&addr(), &host, &store).await.map(drop).expect_err("refused");
    assert!(matches!(&err, PinError::Store(why) if why == "disk gone"), "{err:?}");
    assert_eq!(store.position(URL), held);
    store.fail_record.store(false, Ordering::SeqCst);
    pin(&addr(), &host, &store).await.map(drop).expect("pins once it can record");
    assert_eq!(store.position(URL).map(|p| p.0), Some(3));
}

/// Claim: a second URL pinned to the principal reads and writes the one
/// position: what one URL accepted, the other cannot be rolled below.
///
/// Turns red if positions are kept per URL.
#[tokio::test]
async fn the_position_belongs_to_the_principal_not_the_url() {
    let g = kp();
    let (chain, blobs) = history(&g, &[kp(), kp()]).await;
    let host = Host::new(&g, chain.patch(&blobs));
    let store = Positions::default();
    pin(&addr(), &host, &store).await.map(drop).expect("pins");

    host.serve(chain.patch(&blobs[..1]));
    let err = pin(&PeerAddr("https://relay.example".into()), &host, &store)
        .await
        .map(drop)
        .expect_err("the relay is below the principal's position");
    assert!(matches!(err, PinError::RolledBack { .. }), "{err:?}");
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
            let g = kp();
            let (chain, blobs) = history(&g, &[kp(), kp(), kp()]).await;
            let host = Host::new(&g, chain.patch(&blobs));
            let mut store = Positions::default();
            let mut held = 0usize;
            for (len, restart) in served {
                if restart {
                    store = store.restarted();
                }
                host.serve(chain.patch(&blobs[..len - 1]));
                let result = pin(&addr(), &host, &store).await.map(drop);
                prop_assert_eq!(result.is_ok(), len >= held, "served {} after {}", len, held);
                held = held.max(len);
                prop_assert_eq!(store.position(URL).map(|p| p.0), Some(held as u64));
            }
            let log = store.log.lock().expect("log").clone();
            prop_assert!(log.windows(2).all(|w| w[0].0 <= w[1].0), "{:?}", log);
            Ok(())
        })?;
    }
}

/// Claim: a `/server` statement is fresh and never older than the last
/// accepted for the principal: the same date again is accepted (two heads
/// in one second), a later date advances the stored `latest_now`, an
/// earlier one within the skew tolerance is refused and the store keeps the
/// later one. No variant is named for this refusal in the frame.
///
/// Turns red if an older statement is accepted after a newer one.
#[tokio::test]
async fn a_statement_older_than_the_last_accepted_is_refused() {
    let g = kp();
    let (chain, blobs) = history(&g, &[kp()]).await;
    let host = Host::new(&g, chain.patch(&blobs));
    let store = Positions::default();
    let at = now();
    *host.server_now.lock().expect("now") = at;
    pin(&addr(), &host, &store).await.map(drop).expect("pins");
    assert_eq!(store.position(URL).map(|p| p.1), Some(at));

    pin(&addr(), &host, &store).await.map(drop).expect("the same date again");
    *host.server_now.lock().expect("now") = at + 1;
    pin(&addr(), &host, &store).await.map(drop).expect("a later date");
    assert_eq!(store.position(URL).map(|p| p.1), Some(at + 1));

    *host.server_now.lock().expect("now") = at - 30;
    assert!(
        pin(&addr(), &host, &store).await.is_err(),
        "an earlier statement than one already accepted"
    );
    assert_eq!(store.position(URL).map(|p| p.1), Some(at + 1));
}

/// Claim: a `/server` statement outside the skew tolerance of the
/// verifier's clock is refused either way and pins nothing, a margin of
/// five seconds either side of 360; one inside pins.
///
/// Turns red if any statement is taken whatever its date.
#[tokio::test]
async fn a_server_statement_outside_the_skew_tolerance_pins_nothing() {
    let g = kp();
    let (chain, blobs) = history(&g, &[kp()]).await;
    for (offset, accepted) in [(-355, true), (355, true), (-365, false), (365, false), (-3_000, false)] {
        let host = Host::new(&g, chain.patch(&blobs));
        *host.server_now.lock().expect("now") = now() + offset;
        let store = Positions::default();
        let outcome = pin(&addr(), &host, &store).await.map(drop);
        assert_eq!(outcome.is_ok(), accepted, "{offset:+}s: {outcome:?}");
        assert_eq!(store.position(URL).is_some(), accepted, "{offset:+}s");
    }
}
