//! The server's `VerifierStore`, over a real engine on disk.
//!
//! Two things are tested. The adapter passes every function of the shared
//! conformance suite (`cyphr-net/tests/common/store_conformance.rs`), restart
//! and fault included. And the records under it follow the one pattern the
//! engine's death and resync rows already follow: a blob is the truth, an
//! index row names it, a rebuild refills the rows from the blobs (I1).
//!
//! The adapter is `cyphr_server::gossip::EngineStore<B, I, S = MemoryStorage>`,
//! built by `EngineStore::new(Arc<StorageEngine<B, I, S>>)`, generic over the
//! engine's backends so a fault seam can sit under it. A rename is one line
//! in `impl Adapter` below.

#[path = "../../cyphr-net/tests/common/mod.rs"]
mod common;
#[path = "common/disk_store.rs"]
mod disk_store;
#[path = "common/faulty.rs"]
mod faulty;
#[path = "../../cyphr-net/tests/common/store_conformance.rs"]
mod store_conformance;

use std::marker::PhantomData;
use std::sync::Arc;

use cyphr_net::gossip::{PinError, Pinned, VerifierStore};
use disk_store::{Adapter, Disk, Eng, Held};
use proptest::prelude::*;
use store_conformance::Positions;

type ServerStore = cyphr_server::gossip::EngineStore<
    faulty::FaultBlobs<cyphr_blob_fjall::FjallBlobStore>,
    faulty::Faulty<cyphr_index_fjall::FjallIndexer>,
>;

impl Adapter for ServerStore {
    fn over(engine: Arc<Eng>) -> Self {
        cyphr_server::gossip::EngineStore::new(engine)
    }
}

// Item 2 of the test list: every function of the suite, over the disk.
crate::store_conformance!(Disk::<ServerStore>(PhantomData));

/// Claim (I1): the fork evidence a store kept is in the blob store, so an
/// index lost and rebuilt from the blobs reads back the same items and the
/// same overflow fact.
///
/// Turns red if a fork record is not refilled by a rebuild, or the rebuilt
/// store reads another set.
#[tokio::test]
async fn a_rebuild_from_the_blobs_reproduces_the_fork_evidence() {
    let pos = Positions::build().await;
    let store = Held::<ServerStore>::fresh();
    for item in [&b"item-b"[..], b"item-a"] {
        store.note_fork(&pos.pg, item).await.expect("notes");
    }
    store.note_fork_overflow(&pos.pg).await.expect("notes");
    let before = store.forks(&pos.pg).await.expect("reads");
    assert_eq!(before.len(), 2);

    let store = store.rebuilt();
    assert_eq!(store.forks(&pos.pg).await.expect("reads"), before);
    assert!(store.fork_overflowed(&pos.pg).await.expect("reads"));
}

/// The statement a move rests on, as the store is handed it: opaque to it.
const EVIDENCE: &[u8] = b"{}";
const BASE: i64 = 1_700_010_000;
const URLS: [&str; 3] = [
    "https://a.example",
    "https://b.example",
    "https://c.example",
];

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .build()
        .expect("runtime")
}

/// Advance `url` to `to` from the position held, as the library does.
async fn step(store: &impl VerifierStore, url: &str, to: &Pinned) -> Result<(), PinError> {
    let from = store.position(&to.pg).await.expect("reads");
    store.advance(url, from.as_ref(), to, EVIDENCE).await
}

/// One operation of the rebuild property: on principal `pg`, through `url`.
#[derive(Debug, Clone)]
enum Op {
    /// Move to `rise` heights above the held one (0: the same height, so only
    /// the date moves), dated `dt` seconds later.
    Advance {
        url: usize,
        pg: usize,
        rise: usize,
        dt: i64,
    },
    Forget {
        url: usize,
    },
}

fn ops() -> impl Strategy<Value = Vec<Op>> {
    let op = prop_oneof![
        3 => (0usize..3, 0usize..2, 0usize..3, 0i64..5)
            .prop_map(|(url, pg, rise, dt)| Op::Advance { url, pg, rise, dt }),
        1 => (0usize..3).prop_map(|url| Op::Forget { url }),
    ];
    proptest::collection::vec(op, 1..16)
}

// Test 12. After a rebuild from the blobs alone, `pinned` answers as before
// and `position` has the same height and tip, for any sequence of pins,
// forgets and advances along a growing history. The date is a cache value in
// the row (I1: nothing a rebuild must not lose): it is at most what it was,
// and is the date of the last advance that changed the height or the tip.
proptest! {
    #![proptest_config(ProptestConfig::with_cases(12))]
    #[test]
    fn a_rebuild_from_blobs_gives_the_same_pins_and_positions(ops in ops()) {
        rt().block_on(async {
            let both = [Positions::build().await, Positions::build().await];
            let store = Held::<ServerStore>::fresh();
            // The model: the principal each URL is bound to, and for each
            // principal the date of the last advance that moved height or tip.
            let mut bound: [Option<usize>; 3] = [None; 3];
            let mut moved_at: [Option<i64>; 2] = [None; 2];
            let mut clock = BASE;
            for op in ops {
                match op {
                    Op::Forget { url } => {
                        store.forget(URLS[url]).await.expect("forgets");
                        bound[url] = None;
                    }
                    Op::Advance { url, pg, rise, dt } => {
                        clock += dt;
                        let held = store.position(&both[pg].pg).await.expect("reads");
                        let height = held.as_ref().map_or(1, |h| h.height as usize) + rise;
                        if height > 5 { continue; }
                        let to = both[pg].at(false, height, clock);
                        if held.as_ref().is_none_or(|h| h.height != to.height || h.tip != to.tip) {
                            moved_at[pg] = Some(to.latest_now);
                        }
                        store.advance(URLS[url], held.as_ref(), &to, EVIDENCE).await.expect("advances");
                        bound[url] = Some(pg);
                    }
                }
            }
            let mut before = Vec::new();
            for p in &both { before.push(store.position(&p.pg).await.expect("reads")); }
            let store = store.rebuilt();
            for (i, p) in both.iter().enumerate() {
                let (was, now) = (before[i].clone(), store.position(&p.pg).await.expect("reads"));
                prop_assert_eq!(was.as_ref().map(|w| (w.height, w.tip.clone())),
                    now.as_ref().map(|n| (n.height, n.tip.clone())), "position of {}", i);
                if let (Some(was), Some(now)) = (was, now) {
                    prop_assert!(now.latest_now <= was.latest_now, "a lower bound");
                    prop_assert_eq!(Some(now.latest_now), moved_at[i], "the last move's date");
                }
            }
            for (i, url) in URLS.iter().enumerate() {
                let got = store.pinned(url).await.expect("reads");
                prop_assert_eq!(got.map(|g| g.pg), bound[i].map(|p| both[p].pg.clone()), "pin {}", i);
            }
            Ok::<(), TestCaseError>(())
        })?;
    }
}

/// Test 13. A won `advance` that moves the height or the tip adds exactly one
/// blob; one that moves only the date adds none; of two calls from one
/// position exactly one wins, and the loser leaves no record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_won_advance_that_moves_the_position_adds_one_record() {
    let pos = Positions::build().await;
    let store = Held::<ServerStore>::fresh();
    let a = URLS[0];
    step(&store, a, &pos.at(false, 2, BASE))
        .await
        .expect("first");
    let settled = store.blob_count().await;

    step(&store, a, &pos.at(false, 2, BASE + 30))
        .await
        .expect("date only");
    assert_eq!(
        store.blob_count().await,
        settled,
        "a date alone is a row value, no blob"
    );
    assert_eq!(
        store
            .position(&pos.pg)
            .await
            .expect("reads")
            .map(|p| p.latest_now),
        Some(BASE + 30),
        "the row holds the date"
    );

    step(&store, a, &pos.at(false, 3, BASE + 31))
        .await
        .expect("moves");
    assert_eq!(
        store.blob_count().await,
        settled + 1,
        "a new height is one record"
    );

    let held = store.position(&pos.pg).await.expect("reads").expect("held");
    let stale = pos.at(false, 2, BASE);
    assert!(matches!(
        store
            .advance(a, Some(&stale), &pos.at(false, 4, BASE + 32), EVIDENCE)
            .await,
        Err(PinError::Moved { .. })
    ));
    assert_eq!(
        store.blob_count().await,
        settled + 1,
        "a refused call writes nothing"
    );

    let (x, y) = (pos.at(false, 4, BASE + 40), pos.at(true, 4, BASE + 40));
    let (rx, ry) = tokio::join!(
        store.advance(URLS[1], Some(&held), &x, EVIDENCE),
        store.advance(URLS[2], Some(&held), &y, EVIDENCE)
    );
    assert_eq!(
        [rx.is_ok(), ry.is_ok()].iter().filter(|w| **w).count(),
        1,
        "one winner"
    );
    // The winner's URL is newly bound, which is a pin record besides the
    // position record: count those, not more.
    let added = store.blob_count().await - (settled + 1);
    assert!(
        added <= 2,
        "the winner's records only (position, pin); the loser none: {added}"
    );
    assert!(
        store.pinned(URLS[1]).await.expect("reads").is_some()
            != store.pinned(URLS[2]).await.expect("reads").is_some(),
        "only the winner's URL is bound"
    );
}

/// Test 14. A crash between the record blob and the row: the blobs hold an
/// advance the index does not, and a restart gives the advanced height and
/// tip, never the earlier one. The disk state is made by restoring an older
/// copy of the index under the newer blobs, which is what the crash leaves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_crash_between_the_blob_and_the_row_keeps_the_advance() {
    let pos = Positions::build().await;
    let snap = tempfile::tempdir().expect("tempdir");
    let store = Held::<ServerStore>::fresh();
    step(&store, URLS[0], &pos.at(false, 2, BASE))
        .await
        .expect("first");
    let store = store.restarted();
    store.index_snapshot(&snap.path().join("index"));
    let advanced = pos.at(false, 4, BASE + 10);
    step(&store, URLS[0], &advanced).await.expect("advances");

    let store = store.restarted_over(&snap.path().join("index"));
    let got = store.position(&pos.pg).await.expect("reads").expect("held");
    assert_eq!(
        (got.height, got.tip.clone()),
        (advanced.height, advanced.tip.clone()),
        "the advance"
    );
    assert_eq!(
        store
            .pinned(URLS[0])
            .await
            .expect("reads")
            .map(|p| p.height),
        Some(4)
    );
    let next = pos.at(false, 5, BASE + 20);
    store
        .advance(URLS[0], Some(&got), &next, EVIDENCE)
        .await
        .expect("and it moves on from there");
}
