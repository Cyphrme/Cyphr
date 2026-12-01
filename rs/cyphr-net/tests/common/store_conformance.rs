//! The conformance suite every `PinStore` meets, the tests' fake and K4's
//! server and CLI stores alike (FIX-FRAME 2.4, "A URL the store has never
//! seen"). One test per contract item:
//!
//! 1. `position(pg)` returns the last position recorded for `pg` through any URL;
//! 2. `pinned(url)` returns the `pg` recorded for that URL with that same position;
//! 3. over any sequence of `record` calls through any URLs, a principal's `height` and `latest_now`
//!    never decrease and its `tip` at a given `height` never changes;
//! 4. a refused `record` is `RolledBack`, `Diverged` or `Stale` and changes nothing;
//! 5. `forget(url)` removes the URL and leaves the position;
//! 6. all of it holds across a restart;
//! 7. a fault is an error, never "no pin" and never "no position".
//!
//! A store joins the suite by implementing [`Harness`] and invoking
//! `store_conformance!(YourHarness)` in a test crate that declares this file
//! as `mod store_conformance;` at its root and has `proptest` and `tokio`
//! (macros, rt) as dev-dependencies.
#![allow(dead_code)]

use std::collections::BTreeMap;

use cyphr::{PrincipalGenesis, PrincipalRoot};
use cyphr_net::gossip::{PinError, PinStore, Pinned};
use proptest::prelude::*;

use crate::common::{Chain, kp};

/// How a store under test is made, restarted and broken.
pub trait Harness {
    type Store: PinStore;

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
const C: &str = "https://c.example";

/// Real positions of one principal on two histories that agree at genesis
/// and differ after it: a position is built from a height and a branch, so
/// two positions at one height on different branches have different tips.
pub struct Positions {
    pub pg: PrincipalGenesis,
    main: Vec<PrincipalRoot>,
    rival: Vec<PrincipalRoot>,
}

impl Positions {
    pub async fn build() -> Self {
        let g = kp();
        let mut tips = Vec::new();
        for _ in 0..2 {
            let mut chain = Chain::new(&g).await;
            let mut line = vec![chain.principal.pr().clone()];
            for i in 0..4 {
                chain.commit(&kp(), T0 + 100 * (i + 1)).await;
                line.push(chain.principal.pr().clone());
            }
            tips.push(line);
        }
        let rival = tips.pop().expect("rival");
        let main = tips.pop().expect("main");
        Self {
            pg: Chain::new(&g).await.pg(),
            main,
            rival,
        }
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

async fn read<S: PinStore>(store: &S, url: &str) -> Option<Pinned> {
    store.pinned(url).await.expect("a healthy store reads")
}

async fn held<S: PinStore>(store: &S, pg: &PrincipalGenesis) -> Option<Pinned> {
    store.position(pg).await.expect("a healthy store reads")
}

/// (1) `position(pg)` is the last recorded through any URL.
pub async fn position_is_the_last_recorded_through_any_url<H: Harness>(h: &H) {
    let (pos, store) = (Positions::build().await, h.fresh());
    assert_eq!(held(&store, &pos.pg).await, None, "nothing recorded yet");
    for (url, p) in [
        (A, pos.at(false, 1, BASE)),
        (B, pos.at(false, 3, BASE + 1)),
        (A, pos.at(false, 4, BASE + 2)),
    ] {
        store.record(url, &p).await.expect("a forward move records");
        assert_eq!(held(&store, &pos.pg).await, Some(p), "after {url}");
    }
}

/// (2) `pinned(url)` is the URL's principal with that same position.
pub async fn pinned_is_the_urls_principal_with_its_position<H: Harness>(h: &H) {
    let (one, two, store) = (
        Positions::build().await,
        Positions::build().await,
        h.fresh(),
    );
    assert_ne!(one.pg, two.pg);
    let p = one.at(false, 2, BASE);
    store.record(A, &p).await.expect("records");
    assert_eq!(read(&store, A).await, Some(p));
    assert_eq!(read(&store, "https://never.example").await, None);

    let moved = one.at(false, 4, BASE + 5);
    store.record(B, &moved).await.expect("records");
    assert_eq!(
        read(&store, A).await,
        Some(moved.clone()),
        "A reads B's move"
    );

    let q = two.at(false, 3, BASE);
    store.record(C, &q).await.expect("records");
    assert_eq!(read(&store, C).await, Some(q.clone()));
    assert_eq!(
        read(&store, A).await,
        Some(moved),
        "another principal moves nothing"
    );
    assert_eq!(held(&store, &two.pg).await, Some(q));
}

/// A step of the sequence property: URL, height, branch, date offset,
/// restart first.
pub type Step = (usize, usize, bool, i64, bool);

pub fn steps() -> impl Strategy<Value = Vec<Step>> {
    proptest::collection::vec(
        (0usize..3, 1usize..=5, any::<bool>(), 0i64..4, any::<bool>()),
        1..14,
    )
}

/// (3) over any sequence of records, the position never goes back and a
/// record is refused exactly when it would.
pub fn position_never_goes_back<H: Harness>(h: &H, steps: Vec<Step>) -> Result<(), TestCaseError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let pos = Positions::build().await;
        let mut store = h.fresh();
        let urls = [A, B, C];
        let mut cur: Option<Pinned> = None;
        let mut tip_at: BTreeMap<u64, PrincipalRoot> = BTreeMap::new();
        for (url, height, rival, offset, restart) in steps {
            if restart {
                store = h.restart(store);
            }
            let p = pos.at(rival, height, BASE + offset);
            let forward = cur.as_ref().is_none_or(|c| {
                p.height >= c.height
                    && (p.height > c.height || p.tip == c.tip)
                    && p.latest_now >= c.latest_now
            });
            match (forward, store.record(urls[url], &p).await) {
                (true, Ok(())) => {
                    if let Some(tip) = tip_at.get(&p.height) {
                        prop_assert_eq!(tip, &p.tip, "the tip at height {}", p.height);
                    }
                    tip_at.insert(p.height, p.tip.clone());
                    cur = Some(p);
                },
                (
                    false,
                    Err(
                        PinError::RolledBack { .. }
                        | PinError::Diverged { .. }
                        | PinError::Stale { .. },
                    ),
                ) => {},
                (forward, outcome) => {
                    prop_assert!(false, "forward={forward} but record gave {outcome:?}");
                },
            }
            let now = store.position(&pos.pg).await.expect("reads");
            prop_assert_eq!(now.as_ref(), cur.as_ref());
        }
        Ok::<(), TestCaseError>(())
    })
}

/// (4) a refused record is the named fault and changes nothing, including
/// that it does not bind the refused URL.
pub async fn a_refused_record_changes_nothing<H: Harness>(h: &H) {
    let (pos, store) = (Positions::build().await, h.fresh());
    let base = pos.at(false, 3, BASE);
    store.record(A, &base).await.expect("records");

    let cases = [
        (pos.at(false, 2, BASE), "lower height"),
        (pos.at(true, 3, BASE), "another tip at the held height"),
        (pos.at(false, 3, BASE - 1), "an earlier date"),
        (
            pos.at(false, 4, BASE - 1),
            "a higher height with an earlier date",
        ),
    ];
    for (p, what) in cases {
        let err = store.record(B, &p).await.expect_err(what);
        let named = match what {
            "lower height" => matches!(&err, PinError::RolledBack { url, held, offered }
                if url == B && (*held, *offered) == (3, 2)),
            "another tip at the held height" => {
                matches!(&err, PinError::Diverged { url, .. } if url == B)
            },
            "an earlier date" => matches!(&err, PinError::Stale { url, latest, offered }
                if url == B && (*latest, *offered) == (BASE, BASE - 1)),
            _ => matches!(&err, PinError::Stale { url, .. } if url == B),
        };
        assert!(named, "{what}: {err:?}");
        assert_eq!(held(&store, &pos.pg).await, Some(base.clone()), "{what}");
        assert_eq!(read(&store, A).await, Some(base.clone()), "{what}");
        assert_eq!(read(&store, B).await, None, "{what}: B is not bound");
    }
}

/// (5) `forget(url)` removes the URL and leaves the position.
pub async fn forget_leaves_the_position<H: Harness>(h: &H) {
    let (pos, store) = (Positions::build().await, h.fresh());
    store
        .record(A, &pos.at(false, 2, BASE))
        .await
        .expect("records");
    let moved = pos.at(false, 4, BASE + 1);
    store.record(B, &moved).await.expect("records");
    store.forget(A).await.expect("forgets");
    assert_eq!(read(&store, A).await, None, "A is no longer pinned");
    assert_eq!(held(&store, &pos.pg).await, Some(moved.clone()));
    assert_eq!(read(&store, B).await, Some(moved));
}

/// (6) all of it holds across a restart.
pub async fn everything_holds_across_a_restart<H: Harness>(h: &H) {
    let (pos, store) = (Positions::build().await, h.fresh());
    let moved = pos.at(false, 4, BASE + 1);
    store
        .record(A, &pos.at(false, 2, BASE))
        .await
        .expect("records");
    store.record(B, &moved).await.expect("records");
    store.forget(A).await.expect("forgets");

    let store = h.restart(store);
    assert_eq!(held(&store, &pos.pg).await, Some(moved.clone()), "position");
    assert_eq!(read(&store, B).await, Some(moved.clone()), "pin");
    assert_eq!(read(&store, A).await, None, "forgotten stays forgotten");
    let err = store
        .record(C, &pos.at(false, 3, BASE + 1))
        .await
        .expect_err("still never lowered");
    assert!(matches!(err, PinError::RolledBack { .. }), "{err:?}");
    assert_eq!(held(&store, &pos.pg).await, Some(moved));
}

/// (7) a fault is an error, never "no pin" and never "no position", and a
/// write that failed left nothing behind.
pub async fn a_fault_is_an_error_never_absence<H: Harness>(h: &H) {
    let (pos, store) = (Positions::build().await, h.fresh());
    let base = pos.at(false, 2, BASE);
    store.record(A, &base).await.expect("records");

    h.fault(&store, true);
    assert!(
        store.pinned(A).await.is_err(),
        "pinned must not read as None"
    );
    assert!(
        store.position(&pos.pg).await.is_err(),
        "position must not read as None"
    );
    assert!(store.record(B, &pos.at(false, 4, BASE + 1)).await.is_err());
    assert!(store.forget(A).await.is_err());
    h.fault(&store, false);

    assert_eq!(
        held(&store, &pos.pg).await,
        Some(base.clone()),
        "the failed write left nothing"
    );
    assert_eq!(read(&store, A).await, Some(base));
    assert_eq!(read(&store, B).await, None);
}

/// One test per item, over `$harness`.
#[macro_export]
macro_rules! store_conformance {
    ($harness:expr) => {
        #[tokio::test]
        async fn conformance_1_position_is_the_last_recorded_through_any_url() {
            $crate::store_conformance::position_is_the_last_recorded_through_any_url(&$harness)
                .await;
        }
        #[tokio::test]
        async fn conformance_2_pinned_is_the_urls_principal_with_its_position() {
            $crate::store_conformance::pinned_is_the_urls_principal_with_its_position(&$harness)
                .await;
        }
        ::proptest::proptest! {
            #![proptest_config(::proptest::prelude::ProptestConfig::with_cases(16))]
            #[test]
            fn conformance_3_position_never_goes_back(steps in $crate::store_conformance::steps()) {
                $crate::store_conformance::position_never_goes_back(&$harness, steps)?;
            }
        }
        #[tokio::test]
        async fn conformance_4_a_refused_record_changes_nothing() {
            $crate::store_conformance::a_refused_record_changes_nothing(&$harness).await;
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
    };
}
