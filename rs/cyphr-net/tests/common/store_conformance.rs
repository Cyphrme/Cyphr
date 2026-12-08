//! The conformance suite every `VerifierStore` meets, the tests' fake and the
//! server and CLI stores alike (the compare-and-set `advance` and the
//! verifier's state in the store). One test per contract item:
//!
//! 1. `position(pg)` returns the last position advanced to for `pg` through any URL;
//! 2. `pinned(url)` returns the `pg` bound to that URL with that same position;
//! 3. `advance(url, from, to)` is a compare-and-set per principal: it succeeds exactly when the
//!    position held for `to.pg` equals `from` in every field (`None`: no position), `from == to` is
//!    allowed, and of any set of calls with one `from` at most one succeeds (a property over
//!    sequences, and a set of concurrent calls);
//! 4. a refused `advance` is `Moved { url }` and changes nothing, the URL's binding included;
//! 5. `forget(url)` removes the URL and leaves the position;
//! 6. all of it holds across a restart;
//! 7. a fault is an error, never "no pin", "no position", "no cutoff" or "no acceptance", and a
//!    failed write leaves nothing behind;
//! 8. `note_death(tmb, cutoff, envelope)` keeps the earliest cutoff, per key, and `cutoff(tmb)`
//!    reads it, durably; the envelope is the verified naked revoke as received;
//! 9. `accept(pg, proof, envelope)` keeps a resync proof once, per principal, and `accepted(pg)`
//!    reads them, durably; the envelope is the verified `{pay, sig}` proof as received.
//! 10. `note_fork(pg, item)` keeps the item exactly as handed and `forks(pg)` reads it back whole,
//!     durably: the store holds evidence and never a verdict;
//! 11. fork evidence is per principal: one principal's is never read for another;
//! 12. a fault is an error for every fork method, never "no evidence", and a failed write leaves
//!     nothing behind;
//! 13. noting the same bytes twice keeps one item and two different items keeps both, in byte
//!     order;
//! 14. `note_fork_overflow(pg)` is kept once, read by `fork_overflowed(pg)`, durably, and is the
//!     principal's alone.
//! 15. `spend_challenge(nonce, until)` is `true` once per nonce and `false` after, durably, and a
//!     fault is an error, never "unspent".
//!
//! The store is not asked to compare heights or tips: it holds no chain.
//!
//! A store joins the suite by implementing [`Harness`] and invoking
//! `crate::store_conformance!(YourHarness)` in a test crate that declares
//! this file as `mod store_conformance;` at its root and has `proptest` and
//! `tokio` (macros, rt) as dev-dependencies. The method shapes the suite
//! assumes for the verifier's state:
//! `cutoff(&Thumbprint) -> Result<Option<Cutoff>, PinError>`,
//! `note_death(&Thumbprint, Cutoff, &[u8]) -> Result<(), PinError>`,
//! `accepted(&PrincipalGenesis) -> Result<Vec<cyphr::resync::Resync>, PinError>`,
//! `accept(&PrincipalGenesis, &cyphr::resync::Resync, &[u8]) -> Result<(), PinError>`.
#![allow(dead_code)]

use cyphr::resync::Resync;
use cyphr::revoke::Cutoff;
use cyphr::{PrincipalGenesis, PrincipalRoot};
use cyphr_net::gossip::{PinError, Pinned, VerifierStore};
use proptest::prelude::*;

use crate::common::{Chain, Kp, naked_revoke, sign_as};

/// How a store under test is made, restarted and broken.
pub trait Harness {
    type Store: VerifierStore;

    /// An empty store.
    fn fresh(&self) -> Self::Store;

    /// The store as a restarted process finds it: the records kept, none of
    /// the process's state.
    fn restart(&self, store: Self::Store) -> Self::Store;

    /// Make every read and write fail (`true`) or work again (`false`).
    fn fault(&self, store: &Self::Store, on: bool);
}

const T0: i64 = 1_700_000_000;
/// The base of every `latest_now` below.
const BASE: i64 = 1_700_010_000;
const A: &str = "https://a.example";
const B: &str = "https://b.example";
/// The statement a move rests on, as the store is handed it: opaque to it.
const EVIDENCE: &[u8] = b"{}";
const C: &str = "https://c.example";

/// Real positions of one principal on two histories that agree at genesis
/// and differ after it: a position is built from a height and a branch, so
/// two positions at one height on different branches have different tips.
pub struct Positions {
    pub pg: PrincipalGenesis,
    /// The principal's genesis key: it signs the resync proofs.
    pub g: Kp,
    /// The principal ids of the main line, by height.
    ids: Vec<String>,
    main: Vec<PrincipalRoot>,
    rival: Vec<PrincipalRoot>,
}

impl Positions {
    pub async fn build() -> Self {
        let g = Kp::generate();
        let mut tips = Vec::new();
        let mut ids = Vec::new();
        for _ in 0..2 {
            let mut chain = Chain::new(&g).await;
            let mut line = vec![chain.principal.pr().clone()];
            ids = vec![chain.principal.pr_tagged().expect("pr")];
            for i in 0..4 {
                chain.commit(&Kp::generate(), T0 + 100 * (i + 1)).await;
                line.push(chain.principal.pr().clone());
                ids.push(chain.principal.pr_tagged().expect("pr"));
            }
            tips.push(line);
        }
        let rival = tips.pop().expect("rival");
        let main = tips.pop().expect("main");
        let pg = Chain::new(&g).await.pg();
        Self {
            pg,
            g,
            ids,
            main,
            rival,
        }
    }

    /// The genesis key as the principal's state holds it: the key that
    /// signed the proofs.
    pub fn key(&self) -> cyphr::Key {
        self.g.key().with_first_seen(BASE)
    }

    /// A resync proof the genesis key signed for the tip at `height` on a
    /// line, and the signed `{pay, sig}` envelope the store is handed with it.
    pub fn proof(&self, height: usize, now: i64) -> (Resync, Vec<u8>) {
        let id = self.ids[height - 1].clone();
        let envelope = sign_as(
            &self.g,
            serde_json::json!({
                "alg": self.g.alg.as_str(), "id": id, "now": now,
                "tmb": self.g.tmb.to_b64(), "typ": "cyphr.me/cyphr/resync/create",
            }),
        );
        let proof = Resync {
            tmb: self.g.tmb.clone(),
            id,
            now,
        };
        (proof, serde_json::to_vec(&envelope).expect("json"))
    }

    /// The position at `height` commits on a branch, last dated `now`.
    pub fn at(&self, on_rival: bool, height: usize, now: i64) -> Pinned {
        let line = if on_rival { &self.rival } else { &self.main };
        Pinned::new(
            self.pg.clone(),
            height as u64,
            line[height - 1].clone(),
            now,
        )
    }
}

/// The naked revoke of `k` as the store is handed it.
fn revoke_envelope(k: &Kp) -> Vec<u8> {
    serde_json::to_vec(&naked_revoke(k, BASE - 100)).expect("json")
}

async fn read<S: VerifierStore>(store: &S, url: &str) -> Option<Pinned> {
    store.pinned(url).await.expect("a healthy store reads")
}

async fn held<S: VerifierStore>(store: &S, pg: &PrincipalGenesis) -> Option<Pinned> {
    store.position(pg).await.expect("a healthy store reads")
}

/// Advance `url` from the position the store holds to `to`, as the library
/// does after reading it.
async fn step<S: VerifierStore>(store: &S, url: &str, to: &Pinned) -> Result<(), PinError> {
    let from = held(store, &to.pg).await;
    store.advance(url, from.as_ref(), to, EVIDENCE).await
}

/// (1) `position(pg)` is the last advanced to through any URL.
pub async fn position_is_the_last_advanced_to_through_any_url<H: Harness>(h: &H) {
    let (pos, store) = (Positions::build().await, h.fresh());
    assert_eq!(held(&store, &pos.pg).await, None, "nothing recorded yet");
    for (url, p) in [
        (A, pos.at(false, 1, BASE)),
        (B, pos.at(false, 3, BASE + 1)),
        (A, pos.at(false, 4, BASE + 2)),
    ] {
        step(&store, url, &p)
            .await
            .expect("a call from the held position advances");
        assert_eq!(held(&store, &pos.pg).await, Some(p), "after {url}");
    }
}

/// (2) `pinned(url)` is the URL's principal with its position.
pub async fn pinned_is_the_urls_principal_with_its_position<H: Harness>(h: &H) {
    let (one, two, store) = (
        Positions::build().await,
        Positions::build().await,
        h.fresh(),
    );
    assert_ne!(one.pg, two.pg);
    let p = one.at(false, 2, BASE);
    step(&store, A, &p).await.expect("advances");
    assert_eq!(read(&store, A).await, Some(p));
    assert_eq!(read(&store, "https://never.example").await, None);

    let moved = one.at(false, 4, BASE + 5);
    step(&store, B, &moved).await.expect("advances");
    assert_eq!(
        read(&store, A).await,
        Some(moved.clone()),
        "A reads B's move"
    );

    let q = two.at(false, 3, BASE);
    step(&store, C, &q).await.expect("advances");
    assert_eq!(read(&store, C).await, Some(q.clone()));
    assert_eq!(
        read(&store, A).await,
        Some(moved),
        "another principal moves nothing"
    );
    assert_eq!(held(&store, &two.pg).await, Some(q));
}

/// (3) the compare-and-set, by cases: `None` on an empty store, `None` on a
/// held one, a stale `from`, a `from` that differs only in `latest_now`,
/// `from == to`, and a set of calls with one `from` of which one succeeds.
pub async fn advance_is_a_compare_and_set<H: Harness>(h: &H) {
    let (pos, store) = (Positions::build().await, h.fresh());
    let first = pos.at(false, 2, BASE);
    store
        .advance(A, None, &first, EVIDENCE)
        .await
        .expect("None from nothing");
    assert!(
        matches!(
            store
                .advance(B, None, &pos.at(false, 3, BASE), EVIDENCE)
                .await,
            Err(PinError::Moved { .. })
        ),
        "None from a held position"
    );

    let stale = pos.at(false, 1, BASE);
    assert!(
        matches!(
            store
                .advance(B, Some(&stale), &pos.at(false, 3, BASE), EVIDENCE)
                .await,
            Err(PinError::Moved { .. })
        ),
        "a from that is not the held position"
    );
    let off_by_a_second = Pinned::new(pos.pg.clone(), 2, first.tip.clone(), BASE + 1);
    assert!(
        matches!(
            store
                .advance(B, Some(&off_by_a_second), &pos.at(false, 3, BASE), EVIDENCE)
                .await,
            Err(PinError::Moved { .. })
        ),
        "equal in every field, or Moved"
    );

    store
        .advance(B, Some(&first), &first, EVIDENCE)
        .await
        .expect("from == to confirms");
    assert_eq!(
        read(&store, B).await,
        Some(first.clone()),
        "and binds the URL"
    );

    // Four calls from one `from`: at most one succeeds; here exactly one,
    // the store being healthy and every call valid.
    let tos: Vec<Pinned> = (3..=4)
        .flat_map(|h| [pos.at(false, h, BASE + 1), pos.at(true, h, BASE + 1)])
        .collect();
    let (a, b, c, d) = tokio::join!(
        store.advance("https://w1.example", Some(&first), &tos[0], EVIDENCE),
        store.advance("https://w2.example", Some(&first), &tos[1], EVIDENCE),
        store.advance("https://w3.example", Some(&first), &tos[2], EVIDENCE),
        store.advance("https://w4.example", Some(&first), &tos[3], EVIDENCE),
    );
    let outcomes = [a, b, c, d];
    let won: Vec<usize> = (0..4).filter(|i| outcomes[*i].is_ok()).collect();
    assert_eq!(won.len(), 1, "one winner of four: {outcomes:?}");
    assert_eq!(held(&store, &pos.pg).await, Some(tos[won[0]].clone()));
    for (i, out) in outcomes.iter().enumerate().filter(|(i, _)| *i != won[0]) {
        assert!(matches!(out, Err(PinError::Moved { .. })), "{i}: {out:?}");
    }
}

/// A step of the sequence property: URL, which `from` to offer (0 the held
/// position, 1 a stale one, 2 none), height, branch, date offset, restart
/// first.
pub type Step = (usize, u8, usize, bool, i64, bool);

pub fn steps() -> impl Strategy<Value = Vec<Step>> {
    proptest::collection::vec(
        (
            0usize..3,
            0u8..3,
            1usize..=5,
            any::<bool>(),
            0i64..4,
            any::<bool>(),
        ),
        1..14,
    )
}

/// (3, property) over any sequence of `advance` calls through any URLs, a
/// call succeeds exactly when its `from` is the held position, and the
/// position is then `to`; a refused call is `Moved` and the position is
/// as it was.
pub fn advance_is_linearizable<H: Harness>(h: &H, steps: Vec<Step>) -> Result<(), TestCaseError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let pos = Positions::build().await;
        let mut store = h.fresh();
        let urls = [A, B, C];
        let mut cur: Option<Pinned> = None;
        for (url, which, height, rival, offset, restart) in steps {
            if restart {
                store = h.restart(store);
            }
            let to = pos.at(rival, height, BASE + offset);
            let stale = pos.at(false, 1, BASE - 100);
            let from = match which {
                0 => cur.clone(),
                1 => Some(stale),
                _ => None,
            };
            let matches_held = from == cur;
            match (
                matches_held,
                store.advance(urls[url], from.as_ref(), &to, EVIDENCE).await,
            ) {
                (true, Ok(())) => cur = Some(to),
                (false, Err(PinError::Moved { url: u })) => prop_assert_eq!(u, urls[url]),
                (m, outcome) => {
                    prop_assert!(false, "from matches held={m} but advance gave {outcome:?}")
                },
            }
            let now = store.position(&pos.pg).await.expect("reads");
            prop_assert_eq!(now.as_ref(), cur.as_ref());
        }
        Ok::<(), TestCaseError>(())
    })
}

/// (4) a refused advance is `Moved { url }` and changes nothing, including
/// that it does not bind the refused URL.
pub async fn a_refused_advance_changes_nothing<H: Harness>(h: &H) {
    let (pos, store) = (Positions::build().await, h.fresh());
    let base = pos.at(false, 3, BASE);
    step(&store, A, &base).await.expect("advances");

    let wrong_froms = [
        None,
        Some(pos.at(false, 2, BASE)),
        Some(pos.at(true, 3, BASE)),
        Some(pos.at(false, 3, BASE + 1)),
    ];
    for from in wrong_froms {
        let err = store
            .advance(B, from.as_ref(), &pos.at(false, 4, BASE + 2), EVIDENCE)
            .await
            .expect_err("a from that is not the held position");
        assert!(
            matches!(&err, PinError::Moved { url } if url == B),
            "{err:?}"
        );
        assert_eq!(held(&store, &pos.pg).await, Some(base.clone()));
        assert_eq!(read(&store, A).await, Some(base.clone()));
        assert_eq!(read(&store, B).await, None, "B is not bound");
    }
}

/// (5) `forget(url)` removes the URL and leaves the position.
pub async fn forget_leaves_the_position<H: Harness>(h: &H) {
    let (pos, store) = (Positions::build().await, h.fresh());
    step(&store, A, &pos.at(false, 2, BASE))
        .await
        .expect("advances");
    let moved = pos.at(false, 4, BASE + 1);
    step(&store, B, &moved).await.expect("advances");
    store.forget(A).await.expect("forgets");
    assert_eq!(read(&store, A).await, None, "A is no longer pinned");
    assert_eq!(held(&store, &pos.pg).await, Some(moved.clone()));
    assert_eq!(read(&store, B).await, Some(moved));
}

/// (6) all of it holds across a restart: positions, pins, a forgotten URL,
/// a refused advance, and the cutoffs and acceptances of (8) and (9).
pub async fn everything_holds_across_a_restart<H: Harness>(h: &H) {
    let (pos, store) = (Positions::build().await, h.fresh());
    let moved = pos.at(false, 4, BASE + 1);
    step(&store, A, &pos.at(false, 2, BASE))
        .await
        .expect("advances");
    step(&store, B, &moved).await.expect("advances");
    store.forget(A).await.expect("forgets");
    let victim = Kp::generate();
    store
        .note_death(&victim.tmb, Cutoff(BASE), &revoke_envelope(&victim))
        .await
        .expect("notes");
    let (proof, envelope) = pos.proof(3, BASE);
    store
        .accept(&pos.pg, &proof, &envelope, &pos.key())
        .await
        .expect("accepts");

    let store = h.restart(store);
    assert_eq!(held(&store, &pos.pg).await, Some(moved.clone()), "position");
    assert_eq!(read(&store, B).await, Some(moved.clone()), "pin");
    assert_eq!(read(&store, A).await, None, "forgotten stays forgotten");
    assert_eq!(
        store.cutoff(&victim.tmb).await.expect("reads"),
        Some(Cutoff(BASE)),
        "cutoff"
    );
    assert_eq!(
        store.accepted(&pos.pg).await.expect("reads"),
        vec![proof],
        "acceptance"
    );
    let err = store
        .advance(C, None, &pos.at(false, 3, BASE + 1), EVIDENCE)
        .await
        .expect_err("still a compare-and-set");
    assert!(matches!(err, PinError::Moved { .. }), "{err:?}");
    assert_eq!(held(&store, &pos.pg).await, Some(moved));
}

/// (7) a fault is an error, never absence, and a write that failed left
/// nothing behind.
pub async fn a_fault_is_an_error_never_absence<H: Harness>(h: &H) {
    let (pos, store) = (Positions::build().await, h.fresh());
    let base = pos.at(false, 2, BASE);
    step(&store, A, &base).await.expect("advances");
    let victim = Kp::generate();
    let (proof, envelope) = pos.proof(3, BASE);

    h.fault(&store, true);
    assert!(
        store.pinned(A).await.is_err(),
        "pinned must not read as None"
    );
    assert!(
        store.position(&pos.pg).await.is_err(),
        "position must not read as None"
    );
    assert!(
        store.cutoff(&victim.tmb).await.is_err(),
        "cutoff must not read as None"
    );
    assert!(
        store.accepted(&pos.pg).await.is_err(),
        "accepted must not read as empty"
    );
    assert!(
        store
            .advance(B, Some(&base), &pos.at(false, 4, BASE + 1), EVIDENCE)
            .await
            .is_err()
    );
    assert!(store.forget(A).await.is_err());
    assert!(
        store
            .note_death(&victim.tmb, Cutoff(BASE), &revoke_envelope(&victim))
            .await
            .is_err()
    );
    assert!(
        store
            .accept(&pos.pg, &proof, &envelope, &pos.key())
            .await
            .is_err()
    );
    h.fault(&store, false);

    assert_eq!(
        held(&store, &pos.pg).await,
        Some(base.clone()),
        "the failed write left nothing"
    );
    assert_eq!(read(&store, A).await, Some(base));
    assert_eq!(read(&store, B).await, None);
    assert_eq!(store.cutoff(&victim.tmb).await.expect("reads"), None);
    assert!(store.accepted(&pos.pg).await.expect("reads").is_empty());
}

/// (8) the earliest cutoff is kept, per key.
pub async fn the_earliest_cutoff_is_kept<H: Harness>(h: &H) {
    let (store, one, two) = (h.fresh(), Kp::generate(), Kp::generate());
    assert_eq!(store.cutoff(&one.tmb).await.expect("reads"), None);
    for (at, kept) in [(300, 300), (500, 300), (100, 100), (100, 100), (200, 100)] {
        store
            .note_death(&one.tmb, Cutoff(BASE + at), &revoke_envelope(&one))
            .await
            .expect("notes");
        assert_eq!(
            store.cutoff(&one.tmb).await.expect("reads"),
            Some(Cutoff(BASE + kept)),
            "after noting {at}"
        );
    }
    assert_eq!(
        store.cutoff(&two.tmb).await.expect("reads"),
        None,
        "per key"
    );
}

/// (9) an acceptance is kept once, per principal.
pub async fn an_acceptance_is_kept_once_per_principal<H: Harness>(h: &H) {
    let (store, one, two) = (
        h.fresh(),
        Positions::build().await,
        Positions::build().await,
    );
    let ((p, pe), (q, qe)) = (one.proof(2, BASE), one.proof(4, BASE));
    assert!(store.accepted(&one.pg).await.expect("reads").is_empty());
    store
        .accept(&one.pg, &p, &pe, &one.key())
        .await
        .expect("accepts");
    store
        .accept(&one.pg, &p, &pe, &one.key())
        .await
        .expect("again");
    store
        .accept(&one.pg, &q, &qe, &one.key())
        .await
        .expect("accepts");
    let kept = store.accepted(&one.pg).await.expect("reads");
    assert_eq!(kept.len(), 2, "once each: {kept:?}");
    assert!(kept.contains(&p) && kept.contains(&q));
    assert!(
        store.accepted(&two.pg).await.expect("reads").is_empty(),
        "per principal"
    );
}

/// Items as the store is handed them: opaque to it, and not all valid JSON,
/// since a store keeps bytes.
const ITEM_A: &[u8] = b"{\"kind\":\"principal-fork\",\"n\":1}";
const ITEM_B: &[u8] = &[0xff, 0x00, b'b'];

/// (10) an item is read back whole, and the same after a restart.
pub async fn fork_evidence_is_kept_whole_across_a_restart<H: Harness>(h: &H) {
    let (store, pos) = (h.fresh(), Positions::build().await);
    assert!(store.forks(&pos.pg).await.expect("reads").is_empty());
    store.note_fork(&pos.pg, ITEM_A).await.expect("notes");
    assert_eq!(
        store.forks(&pos.pg).await.expect("reads"),
        vec![ITEM_A.to_vec()]
    );
    let store = h.restart(store);
    assert_eq!(
        store.forks(&pos.pg).await.expect("reads"),
        vec![ITEM_A.to_vec()],
        "the same after a restart"
    );
}

/// (11) one principal's evidence is not another's.
pub async fn fork_evidence_is_per_principal<H: Harness>(h: &H) {
    let (store, one, two) = (
        h.fresh(),
        Positions::build().await,
        Positions::build().await,
    );
    store.note_fork(&one.pg, ITEM_A).await.expect("notes");
    store.note_fork_overflow(&one.pg).await.expect("notes");
    assert!(store.forks(&two.pg).await.expect("reads").is_empty());
    assert!(!store.fork_overflowed(&two.pg).await.expect("reads"));
    let store = h.restart(store);
    assert!(store.forks(&two.pg).await.expect("reads").is_empty());
    assert!(!store.fork_overflowed(&two.pg).await.expect("reads"));
    assert_eq!(
        store.forks(&one.pg).await.expect("reads"),
        vec![ITEM_A.to_vec()]
    );
}

/// (12) a fault is an error for every fork method, and a failed write
/// left nothing behind.
pub async fn a_fault_is_an_error_for_fork_evidence<H: Harness>(h: &H) {
    let (store, pos) = (h.fresh(), Positions::build().await);
    store.note_fork(&pos.pg, ITEM_A).await.expect("notes");

    h.fault(&store, true);
    assert!(
        matches!(store.forks(&pos.pg).await, Err(PinError::Store(_))),
        "forks must not read as empty"
    );
    assert!(
        matches!(
            store.fork_overflowed(&pos.pg).await,
            Err(PinError::Store(_))
        ),
        "fork_overflowed must not read as false"
    );
    assert!(matches!(
        store.note_fork(&pos.pg, ITEM_B).await,
        Err(PinError::Store(_))
    ));
    assert!(matches!(
        store.note_fork_overflow(&pos.pg).await,
        Err(PinError::Store(_))
    ));
    h.fault(&store, false);

    assert_eq!(
        store.forks(&pos.pg).await.expect("reads"),
        vec![ITEM_A.to_vec()],
        "the failed write left nothing"
    );
    assert!(!store.fork_overflowed(&pos.pg).await.expect("reads"));
}

/// (13) the same bytes twice are one item; two different items are both
/// kept, in byte order.
pub async fn fork_evidence_is_idempotent_by_bytes<H: Harness>(h: &H) {
    let (store, pos) = (h.fresh(), Positions::build().await);
    for item in [ITEM_B, ITEM_A, ITEM_B, ITEM_A] {
        store.note_fork(&pos.pg, item).await.expect("notes");
    }
    let mut want = vec![ITEM_A.to_vec(), ITEM_B.to_vec()];
    want.sort();
    assert_eq!(store.forks(&pos.pg).await.expect("reads"), want);
}

/// (14) the overflow fact is kept once, durably, and is the principal's
/// alone.
pub async fn the_overflow_fact_is_kept_once_per_principal<H: Harness>(h: &H) {
    let (store, one, two) = (
        h.fresh(),
        Positions::build().await,
        Positions::build().await,
    );
    assert!(!store.fork_overflowed(&one.pg).await.expect("reads"));
    store.note_fork_overflow(&one.pg).await.expect("notes");
    store.note_fork_overflow(&one.pg).await.expect("again");
    let store = h.restart(store);
    assert!(store.fork_overflowed(&one.pg).await.expect("reads"));
    assert!(!store.fork_overflowed(&two.pg).await.expect("reads"));
    assert!(
        store.forks(&one.pg).await.expect("reads").is_empty(),
        "the marker is not an item"
    );
}

/// (15) a challenge is spent once, across a restart; a fault is an error and
/// spends nothing.
pub async fn a_challenge_is_spent_once<H: Harness>(h: &H) {
    let store = h.fresh();
    assert!(
        store
            .spend_challenge("nonce-a", BASE)
            .await
            .expect("spends")
    );
    assert!(!store.spend_challenge("nonce-a", BASE).await.expect("again"));
    assert!(
        store
            .spend_challenge("nonce-b", BASE)
            .await
            .expect("spends")
    );

    h.fault(&store, true);
    assert!(matches!(
        store.spend_challenge("nonce-c", BASE).await,
        Err(PinError::Store(_))
    ));
    h.fault(&store, false);
    assert!(
        store
            .spend_challenge("nonce-c", BASE)
            .await
            .expect("spends"),
        "the failed spend left nothing"
    );

    let store = h.restart(store);
    for nonce in ["nonce-a", "nonce-b", "nonce-c"] {
        assert!(
            !store.spend_challenge(nonce, BASE).await.expect("reads"),
            "{nonce} is spent after a restart"
        );
    }
}

/// One test per item, over `$harness`.
#[macro_export]
macro_rules! store_conformance {
    ($harness:expr) => {
        #[tokio::test]
        async fn conformance_1_position_is_the_last_advanced_to_through_any_url() {
            $crate::store_conformance::position_is_the_last_advanced_to_through_any_url(&$harness)
                .await;
        }
        #[tokio::test]
        async fn conformance_2_pinned_is_the_urls_principal_with_its_position() {
            $crate::store_conformance::pinned_is_the_urls_principal_with_its_position(&$harness)
                .await;
        }
        #[tokio::test]
        async fn conformance_3_advance_is_a_compare_and_set() {
            $crate::store_conformance::advance_is_a_compare_and_set(&$harness).await;
        }
        ::proptest::proptest! {
            #![proptest_config(::proptest::prelude::ProptestConfig::with_cases(16))]
            #[test]
            fn conformance_3_advance_is_linearizable(steps in $crate::store_conformance::steps()) {
                $crate::store_conformance::advance_is_linearizable(&$harness, steps)?;
            }
        }
        #[tokio::test]
        async fn conformance_4_a_refused_advance_changes_nothing() {
            $crate::store_conformance::a_refused_advance_changes_nothing(&$harness).await;
        }
        #[tokio::test]
        async fn conformance_5_forget_leaves_the_position() {
            $crate::store_conformance::forget_leaves_the_position(&$harness).await;
        }
        #[tokio::test]
        async fn conformance_6_everything_holds_across_a_restart() {
            $crate::store_conformance::everything_holds_across_a_restart(&$harness).await;
        }
        #[tokio::test]
        async fn conformance_7_a_fault_is_an_error_never_absence() {
            $crate::store_conformance::a_fault_is_an_error_never_absence(&$harness).await;
        }
        #[tokio::test]
        async fn conformance_8_the_earliest_cutoff_is_kept() {
            $crate::store_conformance::the_earliest_cutoff_is_kept(&$harness).await;
        }
        #[tokio::test]
        async fn conformance_9_an_acceptance_is_kept_once_per_principal() {
            $crate::store_conformance::an_acceptance_is_kept_once_per_principal(&$harness).await;
        }
        #[tokio::test]
        async fn conformance_10_fork_evidence_is_kept_whole_across_a_restart() {
            $crate::store_conformance::fork_evidence_is_kept_whole_across_a_restart(&$harness)
                .await;
        }
        #[tokio::test]
        async fn conformance_11_fork_evidence_is_per_principal() {
            $crate::store_conformance::fork_evidence_is_per_principal(&$harness).await;
        }
        #[tokio::test]
        async fn conformance_12_a_fault_is_an_error_for_fork_evidence() {
            $crate::store_conformance::a_fault_is_an_error_for_fork_evidence(&$harness).await;
        }
        #[tokio::test]
        async fn conformance_13_fork_evidence_is_idempotent_by_bytes() {
            $crate::store_conformance::fork_evidence_is_idempotent_by_bytes(&$harness).await;
        }
        #[tokio::test]
        async fn conformance_14_the_overflow_fact_is_kept_once_per_principal() {
            $crate::store_conformance::the_overflow_fact_is_kept_once_per_principal(&$harness)
                .await;
        }
        #[tokio::test]
        async fn conformance_15_a_challenge_is_spent_once() {
            $crate::store_conformance::a_challenge_is_spent_once(&$harness).await;
        }
    };
}
