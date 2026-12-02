//! The default storage ceiling is a free-space floor (D2): a write is
//! refused once the store would leave less than 10% of the data
//! directory's filesystem free; free space is re-read every N stored
//! writes (default 64); a fixed `max_stored_bytes` overrides it.
//!
//! Red because the API does not exist. Free space is faked through an
//! injected source, so no test fills a real disk. The missing API, in
//! `cyphr_storage::engine`:
//! - `struct FreeSpace { total: u64, free: u64 }`;
//! - `trait FreeSpaceSource: Send + Sync { fn read(&self) -> Result<FreeSpace, EngineError>; }` (an
//!   unreadable filesystem is an `Err`, never a panic);
//! - `StorageEngine::with_free_space_floor(Arc<dyn FreeSpaceSource>, min_free_fraction: f64,
//!   every_writes: u32) -> Self`: refuse (`StorageFull`) a write when the free bytes last read,
//!   less the bytes this engine stored since that read, less the incoming bytes, would be under
//!   `min_free_fraction` of `total`; read once on setting and again at every `every_writes`-th
//!   write;
//! - `StorageEngine::with_default_free_space_floor(Arc<dyn FreeSpaceSource>) -> Self`, which is the
//!   above with `DEFAULT_MIN_FREE_FRACTION` (0.10) and `DEFAULT_RECHECK_EVERY_WRITES` (64), both
//!   `pub const` in `engine`;
//! - a fixed ceiling (`with_storage_ceiling`) overrides the floor in either call order.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use cyphr_storage::engine::{
    DEFAULT_MIN_FREE_FRACTION, DEFAULT_RECHECK_EVERY_WRITES, EngineError, FreeSpace,
    FreeSpaceSource,
};

mod common;
use common::*;

const TOTAL: u64 = 1_000_000_000;
/// The 10% line, in free bytes.
const FLOOR: u64 = TOTAL / 10;
/// Room above the line: a commit or two, not the whole chain.
const ROOM: u64 = 3_000;

/// A filesystem whose free bytes the test sets and whose reads it counts.
struct Fake {
    free: AtomicU64,
    reads: AtomicU64,
    broken: bool,
}

impl Fake {
    fn with_free(free: u64) -> Arc<Self> {
        Arc::new(Self {
            free: AtomicU64::new(free),
            reads: AtomicU64::new(0),
            broken: false,
        })
    }

    fn reads(&self) -> u64 {
        self.reads.load(Ordering::SeqCst)
    }
}

impl FreeSpaceSource for Fake {
    fn read(&self) -> Result<FreeSpace, EngineError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.broken {
            return Err(EngineError::Storage("fake filesystem unreadable".into()));
        }
        Ok(FreeSpace {
            total: TOTAL,
            free: self.free.load(Ordering::SeqCst),
        })
    }
}

#[test]
fn the_defaults_are_ten_percent_and_every_64_writes() {
    assert_eq!(DEFAULT_MIN_FREE_FRACTION, 0.10);
    assert_eq!(DEFAULT_RECHECK_EVERY_WRITES, 64);
}

/// Claim: with plenty free the chain is accepted; with less than 10% free
/// the first write is refused `StorageFull` and nothing is stored. Turns
/// red if the floor is not enforced or a refusal leaves bytes behind.
#[tokio::test]
async fn a_write_into_less_than_ten_percent_free_is_refused() {
    let rig = Rig::new(6).await;

    let roomy = rig
        .engine()
        .with_default_free_space_floor(Fake::with_free(TOTAL / 2));
    for s in &rig.states {
        rig.submit(&roomy, &last(s))
            .await
            .expect("50% free accepts");
    }

    let full = rig
        .engine()
        .with_default_free_space_floor(Fake::with_free(FLOOR - 1));
    let err = rig
        .submit(&full, &last(&rig.states[0]))
        .await
        .expect_err("under 10% free must refuse");
    assert!(matches!(err, EngineError::StorageFull { .. }), "{err:?}");
    assert_eq!(full.stored_bytes(), 0);
}

/// Claim: the floor is on what the write would LEAVE free: starting just
/// above the line, writes are accepted until the bytes stored eat the
/// room, then refused, and the store never takes more than the room.
/// Turns red if only the free figure as read is compared (overshoot up to
/// a whole re-read interval) or the incoming bytes are not counted.
#[tokio::test]
async fn the_floor_counts_what_the_engine_has_stored_since_the_read() {
    let rig = Rig::new(40).await;
    let e = rig
        .engine()
        .with_default_free_space_floor(Fake::with_free(FLOOR + ROOM));
    let mut refused = None;
    for (i, s) in rig.states.iter().enumerate() {
        if let Err(err) = rig.submit(&e, &last(s)).await {
            refused = Some((i, err));
            break;
        }
    }
    let (at, err) = refused.expect("the chain never reached the floor");
    assert!(at > 0, "the first commit fits above the floor");
    assert!(matches!(err, EngineError::StorageFull { .. }), "{err:?}");
    assert!(
        e.stored_bytes() <= ROOM,
        "stored {} past {ROOM}",
        e.stored_bytes()
    );
}

/// Claim: free space is re-read every 64 stored writes, not every write:
/// 129 writes cost a handful of reads, and a disk that fills after the
/// first read is noticed by the 64th write. Turns red if it reads per
/// write, never re-reads, or re-reads at another interval.
#[tokio::test]
async fn free_space_is_reread_every_64_writes() {
    let rig = Rig::new(129).await;
    let fake = Fake::with_free(TOTAL / 2);
    let e = rig.engine().with_default_free_space_floor(fake.clone());
    let mut refused_at = None;
    for (i, s) in rig.states.iter().enumerate() {
        if i == 1 {
            // The disk fills behind the engine's back.
            fake.free.store(0, Ordering::SeqCst);
        }
        if rig.submit(&e, &last(s)).await.is_err() {
            refused_at = Some(i + 1);
            break;
        }
    }
    assert_eq!(
        refused_at,
        Some(64),
        "noticed at the 64th write, not before"
    );
    assert_eq!(fake.reads(), 2, "one read when set, one at write 64");
}

/// Claim: an unreadable filesystem with no figure held refuses the write
/// with an error, never panics and never allows it. Turns red if an
/// unreadable disk lets writes through or panics.
#[tokio::test]
async fn an_unreadable_filesystem_refuses_the_write() {
    let rig = Rig::new(1).await;
    let broken = Arc::new(Fake {
        free: AtomicU64::new(0),
        reads: AtomicU64::new(0),
        broken: true,
    });
    let e = rig.engine().with_default_free_space_floor(broken);
    let err = rig
        .submit(&e, &last(&rig.states[0]))
        .await
        .expect_err("unknown free space must not allow a write");
    assert!(matches!(err, EngineError::Storage(_)), "{err:?}");
}

/// Claim: a fixed ceiling wins over the floor in either call order, in
/// both directions: a generous fixed figure accepts on a full disk, and a
/// tiny one refuses on an empty disk. Turns red if the floor outranks the
/// operator's figure.
#[tokio::test]
async fn a_fixed_ceiling_overrides_the_free_space_floor() {
    let rig = Rig::new(6).await;
    for fixed_first in [false, true] {
        let full = Fake::with_free(0);
        let build = |fixed: u64, src: Arc<Fake>| {
            let e = rig.engine();
            if fixed_first {
                e.with_storage_ceiling(Some(fixed))
                    .with_default_free_space_floor(src)
            } else {
                e.with_default_free_space_floor(src)
                    .with_storage_ceiling(Some(fixed))
            }
        };
        let generous = build(50_000_000, full.clone());
        for s in &rig.states {
            rig.submit(&generous, &last(s))
                .await
                .unwrap_or_else(|e| panic!("fixed first {fixed_first}: {e}"));
        }
        let tiny = build(1, Fake::with_free(TOTAL));
        let err = rig
            .submit(&tiny, &last(&rig.states[0]))
            .await
            .expect_err("a 1-byte fixed ceiling refuses");
        assert!(matches!(err, EngineError::StorageFull { .. }), "{err:?}");
    }
}
