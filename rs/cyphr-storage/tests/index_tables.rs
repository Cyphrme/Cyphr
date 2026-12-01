//! The index tables that replace the engine's in-memory fork state, and
//! the paged principal listing, held to one contract on both indexers
//! (`MemoryIndexer`, `FjallIndexer`).
//!
//! The properties live in `cyphr_storage::index::conformance`, which every
//! backend runs on fixed inputs (`run_all`); here proptest drives the two
//! that quantify over inputs (the death table's order-independence and the
//! paging of principals) on both indexers.

use cyphr_index_fjall::FjallIndexer;
use cyphr_storage::index::{MemoryIndexer, conformance};
use proptest::prelude::*;

/// A fresh durable indexer; the directory lives as long as the guard.
fn fjall() -> (FjallIndexer, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    (FjallIndexer::open(dir.path()).expect("fjall"), dir)
}

fn run<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
        .block_on(f)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn deaths_keep_the_earliest_cutoff_on_both_indexers(
        notes in proptest::collection::vec((0u8..3, 1i64..1_000), 1..12),
    ) {
        run(async {
            conformance::the_earliest_death_stands(&MemoryIndexer::new(), &notes).await;
            let (fjall, _dir) = fjall();
            conformance::the_earliest_death_stands(&fjall, &notes).await;
        });
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn principals_page_the_same_whatever_the_page_size(n in 0usize..9, limit in 1usize..5) {
        run(async {
            use conformance::paging_is_independent_of_the_page_size as paging;
            paging(&MemoryIndexer::new(), n, limit).await;
            let (fjall, _dir) = fjall();
            paging(&fjall, n, limit).await;
        });
    }
}
