//! The index tables that replace the engine's in-memory fork state, and
//! the paged principal listing, held to one contract on both indexers
//! (`MemoryIndexer`, `FjallIndexer`).
//!
//! Red until `Indexer`/`IndexerWrite` gain the death table (`cutoff`,
//! `death_count`, `note_death`) and `principals_after`. Written against the
//! signatures the frame fixes; two details it leaves open are assumed here
//! and named where they matter: a write takes the `DeriveToken` last, like
//! every `IndexerWrite` method, and every method returns
//! `Result<_, IndexerError>`, like every `Indexer` method.
//!
//! The branch and resync tables are exercised through the engine in
//! `fork_tables_engine.rs`: their row types are K2's to design, so no test
//! here builds one.

use cyphr::PrincipalGenesis;
use cyphr::revoke::Cutoff;
use cyphr_index_fjall::FjallIndexer;
use cyphr_storage::blob::Blake3Hash;
use cyphr_storage::index::{DeriveToken, Indexer, IndexerWrite, MemoryIndexer, conformance};
use proptest::prelude::*;

/// The three thumbprints the death properties draw from.
fn tmb(n: u8) -> coz::Thumbprint {
    coz::Thumbprint::from_bytes(vec![n; 32])
}

/// The revoke record a cutoff stands for: equal cutoffs share a record, so
/// "the earliest stands" has one answer.
fn record(cutoff: i64) -> Blake3Hash {
    Blake3Hash::from_bytes(*blake3::hash(&cutoff.to_be_bytes()).as_bytes())
}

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

/// Whatever order revokes of a key are noted in, the earliest cutoff
/// stands with its record, and the count is the number of keys noted
/// (SPEC 6.4; the engine's `Revoked::note` rule, now the table's).
async fn the_earliest_death_stands<I: Indexer + IndexerWrite>(fresh: &I, notes: &[(u8, i64)]) {
    let token = DeriveToken::for_conformance_tests();
    for &(k, at) in notes {
        fresh
            .note_death(&tmb(k), Cutoff(at), record(at), &token)
            .await
            .expect("note");
    }
    let mut keys: Vec<u8> = notes.iter().map(|n| n.0).collect();
    keys.sort_unstable();
    keys.dedup();
    for k in 0..4u8 {
        let want = notes.iter().filter(|n| n.0 == k).map(|n| n.1).min();
        let got = fresh.cutoff(&tmb(k)).await.expect("cutoff");
        assert_eq!(got, want.map(|at| (Cutoff(at), record(at))), "key {k}");
    }
    assert_eq!(fresh.death_count().await.expect("count"), keys.len() as u64);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn deaths_keep_the_earliest_cutoff_on_both_indexers(
        notes in proptest::collection::vec((0u8..3, 1i64..1_000), 1..12),
    ) {
        run(async {
            the_earliest_death_stands(&MemoryIndexer::new(), &notes).await;
            let (fjall, _dir) = fjall();
            the_earliest_death_stands(&fjall, &notes).await;
        });
    }
}

/// `clear` is a rebuild's first step and empties the death table with the
/// rest: the table is a cache of the revoke records (I1).
async fn clear_empties_the_deaths<I: Indexer + IndexerWrite>(fresh: &I) {
    let token = DeriveToken::for_conformance_tests();
    fresh
        .note_death(&tmb(1), Cutoff(10), record(10), &token)
        .await
        .expect("note");
    fresh.clear(&token).await.expect("clear");
    assert_eq!(fresh.cutoff(&tmb(1)).await.expect("cutoff"), None);
    assert_eq!(fresh.death_count().await.expect("count"), 0);
}

#[tokio::test]
async fn clear_empties_the_death_table_on_both_indexers() {
    clear_empties_the_deaths(&MemoryIndexer::new()).await;
    let (fjall, _dir) = fjall();
    clear_empties_the_deaths(&fjall).await;
}

/// Paging in pages of `limit` lists the same principals in the same order
/// whatever `limit` is, none twice, none longer than `limit`, and the
/// concatenation is every principal `list_principals` returns.
async fn paging_is_independent_of_the_page_size<I: Indexer + IndexerWrite>(
    fresh: &I,
    n: usize,
    limit: usize,
) {
    let token = DeriveToken::for_conformance_tests();
    for i in 0..n {
        fresh
            .index_commit(
                &conformance::make_commit(&format!("p{i}"), 0, 1000 + i as i64),
                &token,
            )
            .await
            .expect("index");
    }
    let page = |cursor: Option<PrincipalGenesis>, limit| {
        let cursor = cursor.clone();
        async move {
            fresh
                .principals_after(cursor.as_ref(), limit)
                .await
                .expect("page")
                .into_iter()
                .map(|p| p.principal_id)
                .collect::<Vec<_>>()
        }
    };
    let walk = |limit| async move {
        let mut all = Vec::new();
        loop {
            let got = page(all.last().cloned(), limit).await;
            assert!(
                got.len() <= limit,
                "a page of {} for limit {limit}",
                got.len()
            );
            if got.is_empty() {
                break all;
            }
            all.extend(got);
        }
    };
    let by_limit = walk(limit).await;
    let whole = walk(n + 1).await;
    assert_eq!(by_limit, whole, "the order depends on the page size");

    let mut listed: Vec<_> = fresh
        .list_principals()
        .await
        .expect("list")
        .into_iter()
        .map(|p| p.principal_id)
        .collect();
    let mut paged = by_limit;
    listed.sort();
    paged.sort();
    assert_eq!(paged, listed, "paging drops or repeats a principal");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn principals_page_the_same_whatever_the_page_size(n in 0usize..9, limit in 1usize..5) {
        run(async {
            paging_is_independent_of_the_page_size(&MemoryIndexer::new(), n, limit).await;
            let (fjall, _dir) = fjall();
            paging_is_independent_of_the_page_size(&fjall, n, limit).await;
        });
    }
}
