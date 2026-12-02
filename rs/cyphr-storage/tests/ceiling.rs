//! The default storage ceiling is a fraction of the data directory's
//! filesystem, read every N stored writes (default 64); a fixed ceiling
//! overrides it (D2).
//!
//! Red at eefca3e8: does not compile. The ceiling there is only the fixed
//! `with_storage_ceiling`; the missing API, all on `StorageEngine`:
//! - `with_fraction_ceiling(dir: &Path, fraction: f64, every_writes: u32) -> Self`: the ceiling is
//!   `fraction` of the filesystem holding `dir`, read again every `every_writes` stored writes;
//! - `ceiling_bytes(&self) -> Option<u64>` (the ceiling in force as last read; no read of its own);
//! - `filesystem_reads(&self) -> u64` (test-utils; how often the filesystem was read).
//!
//! Frame divergence, flagged: red test 7 says the test fills the
//! filesystem to the bound with a temp file. A test cannot fill a shared
//! filesystem portably, so the bound is instead set (through
//! `ceiling_bytes` at fraction 1.0) to just above what the engine holds,
//! and the writes that follow run into it. The property is the same
//! (`StorageFull` once the written bytes pass the fraction's figure);
//! what is not exercised is a figure that changes under the engine.

use cyphr_storage::engine::EngineError;

mod common;
use common::*;

/// Slack between what a genesis commit stores and the ceiling set above
/// it, in bytes: room for a commit or two, not for the whole chain.
const ROOM: u64 = 3_000;

/// The filesystem figure `fraction` 1.0 stands for, as the engine reads it.
async fn whole(dir: &std::path::Path, rig: &Rig) -> u64 {
    let e = rig.engine().with_fraction_ceiling(dir, 1.0, 1);
    rig.submit(&e, &last(&rig.states[0]))
        .await
        .expect("genesis");
    e.ceiling_bytes().expect("a fraction sets a ceiling")
}

#[tokio::test]
async fn a_write_that_passes_the_fraction_is_storage_full() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rig = Rig::new(40).await;
    let whole = whole(dir.path(), &rig).await;

    let probe = rig.engine();
    rig.submit(&probe, &last(&rig.states[0]))
        .await
        .expect("genesis");
    let fraction = (probe.stored_bytes() + ROOM) as f64 / whole as f64;

    let e = rig.engine().with_fraction_ceiling(dir.path(), fraction, 1);
    let mut refused = None;
    for (i, s) in rig.states.iter().enumerate() {
        match rig.submit(&e, &last(s)).await {
            Ok(()) => {},
            Err(err) => {
                refused = Some((i, err));
                break;
            },
        }
    }
    let (at, err) = refused.expect("the chain never reached the ceiling");
    assert!(at > 0, "the first commit fits under the ceiling");
    assert!(matches!(err, EngineError::StorageFull { .. }), "{err:?}");
    let ceiling = e.ceiling_bytes().expect("ceiling");
    assert!(
        e.stored_bytes() <= ceiling,
        "stored {} past the ceiling {ceiling}",
        e.stored_bytes()
    );
}

/// A fixed ceiling wins over the fraction, whichever is set first.
#[tokio::test]
async fn a_fixed_ceiling_overrides_the_fraction() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rig = Rig::new(6).await;
    let fixed = 50_000_000;
    for fixed_first in [false, true] {
        let e = rig.engine();
        let e = if fixed_first {
            e.with_storage_ceiling(Some(fixed))
                .with_fraction_ceiling(dir.path(), 1e-15, 1)
        } else {
            e.with_fraction_ceiling(dir.path(), 1e-15, 1)
                .with_storage_ceiling(Some(fixed))
        };
        for s in &rig.states {
            rig.submit(&e, &last(s))
                .await
                .unwrap_or_else(|err| panic!("fixed first {fixed_first}: {err}"));
        }
        assert_eq!(e.ceiling_bytes(), Some(fixed), "fixed first {fixed_first}");
    }
}

/// The filesystem is read once per N writes, not per write.
#[tokio::test]
async fn the_filesystem_is_read_once_per_n_writes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rig = Rig::new(13).await;
    let writes = rig.states.len() as u64;
    for every in [1u32, 4] {
        let e = rig.engine().with_fraction_ceiling(dir.path(), 0.5, every);
        for s in &rig.states {
            rig.submit(&e, &last(s)).await.expect("under the ceiling");
        }
        let reads = e.filesystem_reads();
        assert!(reads >= 1, "every {every}: never read");
        if every == 1 {
            assert!(
                reads >= writes,
                "every 1: {reads} reads for {writes} writes"
            );
        } else {
            assert!(
                reads <= writes.div_ceil(u64::from(every)) + 1,
                "every {every}: {reads} reads for {writes} writes"
            );
        }
    }
}
