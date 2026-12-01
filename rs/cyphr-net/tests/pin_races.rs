//! Every write of a pinned position is a compare-and-set on the position
//! the call checked: two calls that read one position and then write cannot
//! both succeed. `advance(url, from, to)` succeeds only if the store still
//! holds `from`; otherwise it is `Moved { url }` and changes nothing. The
//! library proves a position extends the one it read, and the store only
//! guarantees the position has not moved since.
//!
//! Node K3, B1 and B2 (the hacker's second round): a rollback at the held
//! height, and a fork above it, taken concurrently with an honest advance.
//! A gate store makes the interleaving exact: both calls read the position
//! before either writes, and the loser's first write waits until the
//! winner's has finished. The loser must end `Moved`, `RolledBack` or
//! `Diverged`, never `Ok`, in both orders, over `pin` and over `pull`; and
//! the honest line is still accepted afterwards.

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Chain, Kp, kp, subject};
use cyphr::PrincipalGenesis;
use cyphr::resync::Resync;
use cyphr::revoke::Cutoff;
use cyphr_net::gossip::{PeerAddr, PinError, Pinned, PinnedPeer, VerifierStore, pin};
use cyphr_net::{Anchor, PeerFailure, PeerStanding, Record, pull};
use gossip::{Host, MemPins, fixed_clock};
use tokio::sync::{Barrier, Notify};

const T0: i64 = 1_700_000_000;
const A: &str = "https://a.example";
const B: &str = "https://b.example";

/// A conforming store whose reads meet at a barrier and whose loser's first
/// write waits for the winner's.
#[derive(Clone)]
struct Gate {
    inner: MemPins,
    barrier: Arc<Barrier>,
    armed: Arc<AtomicBool>,
    reads: Arc<AtomicUsize>,
    winner: Arc<Mutex<Option<String>>>,
    loser_waited: Arc<AtomicBool>,
    winner_done: Arc<AtomicBool>,
    done: Arc<Notify>,
}

impl Gate {
    fn new(inner: MemPins) -> Self {
        Self {
            inner,
            barrier: Arc::new(Barrier::new(2)),
            armed: Arc::new(AtomicBool::new(false)),
            reads: Arc::default(),
            winner: Arc::default(),
            loser_waited: Arc::default(),
            winner_done: Arc::default(),
            done: Arc::default(),
        }
    }

    /// Arm the gate: the two calls' first position reads meet, and `winner`
    /// writes first.
    fn arm(&self, winner: &str) {
        *self.winner.lock().expect("winner") = Some(winner.to_owned());
        self.reads.store(0, Ordering::SeqCst);
        self.loser_waited.store(false, Ordering::SeqCst);
        self.winner_done.store(false, Ordering::SeqCst);
        self.armed.store(true, Ordering::SeqCst);
    }

    fn disarm(&self) {
        self.armed.store(false, Ordering::SeqCst);
    }
}

impl VerifierStore for Gate {
    async fn pinned(&self, url: &str) -> Result<Option<Pinned>, PinError> {
        self.inner.pinned(url).await
    }

    async fn position(&self, pg: &PrincipalGenesis) -> Result<Option<Pinned>, PinError> {
        let read = VerifierStore::position(&self.inner, pg).await;
        if self.armed.load(Ordering::SeqCst) {
            // The first two reads meet, one from each call: both have read
            // the position before either writes.
            if self.reads.fetch_add(1, Ordering::SeqCst) < 2 {
                let _ = tokio::time::timeout(Duration::from_secs(5), self.barrier.wait()).await;
            }
        }
        read
    }

    async fn advance(
        &self,
        url: &str,
        from: Option<&Pinned>,
        to: &Pinned,
        evidence: &[u8],
    ) -> Result<(), PinError> {
        let armed = self.armed.load(Ordering::SeqCst);
        let winner = self.winner.lock().expect("winner").clone();
        let is_winner = winner.as_deref() == Some(url);
        if armed && !is_winner && !self.loser_waited.swap(true, Ordering::SeqCst) {
            let _ = tokio::time::timeout(Duration::from_secs(5), self.done.notified()).await;
        }
        let out = self.inner.advance(url, from, to, evidence).await;
        if armed && is_winner && !self.winner_done.swap(true, Ordering::SeqCst) {
            self.done.notify_one();
        }
        out
    }

    async fn forget(&self, url: &str) -> Result<(), PinError> {
        self.inner.forget(url).await
    }

    async fn cutoff(&self, tmb: &coz::Thumbprint) -> Result<Option<Cutoff>, PinError> {
        self.inner.cutoff(tmb).await
    }

    async fn note_death(
        &self,
        tmb: &coz::Thumbprint,
        cutoff: Cutoff,
        envelope: &[u8],
    ) -> Result<(), PinError> {
        self.inner.note_death(tmb, cutoff, envelope).await
    }

    async fn accepted(&self, pg: &PrincipalGenesis) -> Result<Vec<Resync>, PinError> {
        self.inner.accepted(pg).await
    }

    async fn accept(
        &self,
        pg: &PrincipalGenesis,
        proof: &Resync,
        envelope: &[u8],
        key: &cyphr::Key,
    ) -> Result<(), PinError> {
        self.inner.accept(pg, proof, envelope, key).await
    }
}

fn addr(url: &str) -> PeerAddr {
    PeerAddr(url.to_owned())
}

/// What the loser of a race may end as.
fn refused(fault: &PinError) -> bool {
    matches!(
        fault,
        PinError::Moved { .. } | PinError::RolledBack { .. } | PinError::Diverged { .. }
    )
}

fn refusal_of(failure: &PeerFailure) -> bool {
    matches!(failure, PeerFailure::Pin(fault) if refused(fault))
}

/// The two lines of a principal that agree at height 2: the revoke of `d`
/// (height 3) and, for B2, two forks above it.
struct Lines {
    g: Kp,
    d: Kp,
    held: Vec<u8>,
    prefix: Vec<u8>,
    full: Vec<u8>,
    x: Vec<u8>,
    y: Vec<u8>,
}

async fn lines() -> Lines {
    let (g, d, e, f, h) = (kp(), kp(), kp(), kp(), kp());
    let mut base = Chain::new(&g).await;
    let add = base.commit(&d, T0 + 100).await;
    let held = base.patch(std::slice::from_ref(&add));
    let mut fork = Chain {
        genesis: &g,
        principal: base.principal.fork().await.expect("fork"),
        genesis_commit: base.genesis_commit.clone(),
    };
    let revoke = base.revoke(&d, T0 + 200).await;
    let full = base.patch(&[add.clone(), revoke]);
    let x_e = fork.commit(&e, T0 + 300).await;
    let x = fork.patch(&[add.clone(), x_e]);
    // Line Y: two other commits above the same held position.
    let mut y_chain = Chain::new(&g).await;
    let y_add = y_chain.commit(&d, T0 + 100).await;
    assert_eq!(y_add, add, "the held position is shared");
    let y_f = y_chain.commit(&f, T0 + 310).await;
    let y_h = y_chain.commit(&h, T0 + 320).await;
    let y = y_chain.patch(&[add, y_f, y_h]);
    Lines {
        prefix: held.clone(),
        held,
        full,
        x,
        y,
        g,
        d,
    }
}

/// Run `a` and `b` as two concurrent pins sharing `gate`, `winner` writing
/// first, and give each outcome.
async fn pin_race(
    gate: &Gate,
    winner: &str,
    a: (&Host, &str),
    b: (&Host, &str),
) -> (Result<(), PinError>, Result<(), PinError>) {
    gate.arm(winner);
    let (addr_a, addr_b) = (addr(a.1), addr(b.1));
    let (ra, rb) = tokio::join!(
        pin(&addr_a, a.0, gate, fixed_clock),
        pin(&addr_b, b.0, gate, fixed_clock),
    );
    gate.disarm();
    (ra.map(drop), rb.map(drop))
}

/// Claim (B1): the honest call advances to height 3 while a call serving
/// the prefix, signed by `d` whom height 3 revokes, reads the same
/// position. The property, in both orders: no statement by `d` is accepted
/// once the store holds height 3, and the stored height never goes back.
/// With the honest call writing first the prefix call is `Moved`,
/// `RolledBack` or `Diverged`. With the prefix call writing first it is a
/// confirm at the held height, where `d` is still valid, and the honest
/// extension may follow; that is a legitimate linearization.
///
/// Turns red if `d`'s prefix is accepted after height 3 was written, the
/// height ever decreases, or the store disagrees with the honest call's
/// outcome.
#[tokio::test]
async fn a_rollback_racing_an_advance_is_refused_over_pin() {
    let l = lines().await;
    for honest_first in [true, false] {
        let gate = Gate::new(MemPins::default());
        let held = Host::new(&l.g, l.held.clone());
        pin(&addr(A), &held, &gate, fixed_clock)
            .await
            .map(drop)
            .expect("held at 2");
        pin(&addr(B), &held, &gate, fixed_clock)
            .await
            .map(drop)
            .expect("held at 2");

        let honest = Host::new(&l.g, l.full.clone());
        let mut evil = Host::new(&l.g, l.prefix.clone());
        evil.signer = l.d.duplicate();
        let winner = if honest_first { A } else { B };
        let (a, b) = pin_race(&gate, winner, (&honest, A), (&evil, B)).await;
        let (honest_out, evil_out) = if honest_first { (&a, &b) } else { (&b, &a) };
        if let Err(fault) = honest_out {
            assert!(refused(fault), "honest_first={honest_first}: {fault:?}");
        }
        if honest_first {
            // The extension to 3 was written first: a statement by `d` over
            // the prefix is then accepted after the position that revokes
            // `d`, which must not happen.
            let fault = evil_out.as_ref().expect_err("a rollback after height 3");
            assert!(refused(fault), "{fault:?}");
        } else if let Err(fault) = evil_out {
            // Writing first it was a confirm at the held height, where `d`
            // is still valid; if it was refused, it was for a named reason.
            assert!(refused(fault), "{fault:?}");
        }
        let heights: Vec<u64> = gate.inner.log().iter().map(|e| e.0).collect();
        assert!(
            heights.windows(2).all(|w| w[0] <= w[1]),
            "never back: {heights:?}"
        );
        let height = gate.inner.position(A).map(|p| p.0);
        assert_eq!(height == Some(3), honest_out.is_ok(), "{heights:?}");
        if honest_out.is_ok() {
            // The store holds the position at which `d` is revoked: in no
            // interleaving is `d`'s statement accepted any more.
            let again = pin(&addr(B), &evil, &gate, fixed_clock).await;
            let fault = again.map(drop).expect_err("d signs nothing at height 3");
            assert!(refused(&fault), "{fault:?}");
        }
    }
}

/// Claim (B2): two lines that agree at the held height and fork above it
/// are read concurrently; the loser is `Moved`, `RolledBack` or `Diverged`
/// in either order, and the winner's line is still accepted afterwards.
///
/// Turns red if both lines are recorded, or the honest line is refused
/// after the race it won.
#[tokio::test]
async fn a_fork_racing_an_advance_is_refused_over_pin() {
    let l = lines().await;
    for x_first in [true, false] {
        let gate = Gate::new(MemPins::default());
        let held = Host::new(&l.g, l.held.clone());
        pin(&addr(A), &held, &gate, fixed_clock)
            .await
            .map(drop)
            .expect("held at 2");
        pin(&addr(B), &held, &gate, fixed_clock)
            .await
            .map(drop)
            .expect("held at 2");

        let (hx, hy) = (Host::new(&l.g, l.x.clone()), Host::new(&l.g, l.y.clone()));
        let winner = if x_first { A } else { B };
        let (a, b) = pin_race(&gate, winner, (&hx, A), (&hy, B)).await;
        let (won, lost) = if x_first { (&a, &b) } else { (&b, &a) };
        assert!(won.is_ok(), "the first writer is accepted: {won:?}");
        match lost {
            Err(fault) => assert!(refused(fault), "{fault:?}"),
            Ok(()) => panic!("x_first={x_first}: both lines accepted: {a:?} {b:?}"),
        }
        let (line, url) = if x_first { (&hx, A) } else { (&hy, B) };
        pin(&addr(url), line, &gate, fixed_clock)
            .await
            .map(drop)
            .expect("the line that won is still accepted afterwards");
    }
}

/// The record a pull of the principal `l.g` roots is run for: the pull's
/// verdict is about the peer, and nothing here depends on the record.
fn record(l: &Lines) -> Record {
    Record::new(&subject().0, Anchor::GenesisKey(l.g.domain_key(T0))).with_clock(fixed_clock)
}

/// The same two races over `pull`: two concurrent pulls, each of one pinned
/// peer, share the store. The loser's standing is a refusal by the pin
/// layer, the winner's is not.
///
/// Turns red if a pull accepts a call whose position moved under it.
#[tokio::test]
async fn the_races_are_refused_over_pull_too() {
    let l = lines().await;
    let cases: [(&str, bool, &[u8], &[u8]); 2] = [
        ("rollback", true, &l.full, &l.prefix),
        ("fork", false, &l.x, &l.y),
    ];
    for (name, evil_signs_as_d, honest_patch, other_patch) in cases {
        for honest_first in [true, false] {
            let gate = Gate::new(MemPins::default());
            let held = Host::new(&l.g, l.held.clone());
            let pa = pin(&addr(A), &held, &gate, fixed_clock)
                .await
                .expect("held");
            let pb = pin(&addr(B), &held, &gate, fixed_clock)
                .await
                .expect("held");
            let honest = Host::new(&l.g, honest_patch.to_vec());
            let mut other = Host::new(&l.g, other_patch.to_vec());
            if evil_signs_as_d {
                other.signer = l.d.duplicate();
                other.tip_signer = l.d.duplicate();
            }
            gate.arm(if honest_first { A } else { B });
            let (mut ra, mut rb) = (record(&l), record(&l));
            let (peers_a, peers_b) = (
                [PinnedPeer {
                    peer: &pa,
                    connector: &honest,
                }],
                [PinnedPeer {
                    peer: &pb,
                    connector: &other,
                }],
            );
            let (reports_a, reports_b) = tokio::join!(
                pull(&mut ra, &peers_a, &gate),
                pull(&mut rb, &peers_b, &gate),
            );
            gate.disarm();
            let (won, lost) = if honest_first {
                (&reports_a, &reports_b)
            } else {
                (&reports_b, &reports_a)
            };
            let standing = |r: &cyphr_net::PullReport| match &r.peers[0].standing {
                PeerStanding::Failed(failure) => Some(refusal_of(failure)),
                _ => None,
            };
            assert_ne!(
                standing(won),
                Some(true),
                "{name}: the first writer is not refused"
            );
            if name == "rollback" && !honest_first {
                // The prefix call wrote first, a confirm at the held height
                // where `d` is still valid: not refused is legitimate, and
                // the honest extension may follow. The property is that
                // the height never goes back and, once 3 is held, `d`'s
                // prefix is refused.
                let heights: Vec<u64> = gate.inner.log().iter().map(|e| e.0).collect();
                assert!(heights.windows(2).all(|w| w[0] <= w[1]), "{heights:?}");
                if gate.inner.position(A).map(|p| p.0) == Some(3) {
                    let mut again = record(&l);
                    let peers = [PinnedPeer {
                        peer: &pb,
                        connector: &other,
                    }];
                    let report = pull(&mut again, &peers, &gate).await;
                    assert_eq!(
                        standing(&report),
                        Some(true),
                        "d's prefix is refused once height 3 is held"
                    );
                }
                continue;
            }
            assert_eq!(
                standing(lost),
                Some(true),
                "{name}, honest_first={honest_first}"
            );
        }
    }
}
