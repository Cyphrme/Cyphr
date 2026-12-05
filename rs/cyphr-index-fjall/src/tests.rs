//! `FjallIndexer` conformance + injectivity tests.
//!
//! The conformance functions are the same ones `MemoryIndexer`'s own
//! test suite calls (`cyphr_storage::index::conformance`, gated behind
//! that crate's `conformance-tests` dev-dependency feature) — per the
//! shared-conformance-suite requirement the KV-index migration established,
//! this backend must be held to the identical behavioral bar, not a
//! hand-picked subset.

use cyphr_storage::index::{DeriveToken, IndexerWrite, conformance};

use super::*;

/// Backs the `Indexer` contract (tips, chains, digest and PG-alias
/// resolution, conflicts, holder sets, position-keyed idempotency) for
/// the durable backend: every shared function in
/// `cyphr_storage::index::conformance` against a fresh `FjallIndexer`.
/// Unit: the `Indexer` trait seam is internal; no end-to-end route names
/// a backend-independent contract.
#[tokio::test]
async fn fjall_indexer_passes_the_shared_conformance_suite() {
    conformance::run_all(|| FjallIndexer::temp().expect("open temp indexer")).await;
}

/// Backs R-P1 (a proof is identified by root and signer) at the `Indexer`
/// seam: two signers' proofs on one root are both kept. Turns red if a row
/// is keyed by the root alone, so the second replaces the first. Unit: the
/// seam is internal. The implementer lists the function in `run_all` and
/// drops this wrapper.
#[tokio::test]
#[ignore = "RED(proof-retain)"]
async fn fjall_indexer_keeps_each_signers_proof_on_a_root() {
    let (indexer, _dir) = FjallIndexer::temp().expect("open temp indexer");
    conformance::resyncs_of_one_root_are_kept_per_signer(&indexer).await;
}

/// Backs R3 (AGENTS.md): the alias table is ONE KV table registered in the
/// index meta-table, not a side channel. After a PG-establishing commit is
/// indexed the registry lists every other partition plus exactly one
/// more. Turns red if no partition is registered for the alias, or
/// more than one is. A unit test: the registry is not reachable from any
/// end-to-end scenario.
#[tokio::test]
async fn alias_table_is_one_registered_kv_table() {
    let (indexer, _dir) = FjallIndexer::temp().expect("open temp indexer");
    let mut commit = conformance::make_commit("genesis-digest", 0, 1000);
    commit.pg = vec![conformance::pid("pg-digest")];
    commit.cozies[0].typ = "cyphr.me/cyphr/principal/create".to_string();
    indexer
        .index_commit(&commit, &DeriveToken::for_conformance_tests())
        .await
        .expect("index");

    let registry = indexer.registry().expect("registry");
    let before = [
        "index_tips",
        "index_principals",
        "index_commits",
        "index_digests",
        "index_public_keys",
        // The fork tables (R3) are registered with the rest.
        "index_branches",
        "index_deaths",
        "index_resyncs",
        "index_actions",
        "index_forks",
        // The verifier's tables, registered likewise.
        "index_pins",
        "index_positions",
    ];
    for name in before {
        assert!(
            registry.contains(name),
            "registry lost {name}: {registry:?}"
        );
    }
    assert_eq!(
        registry.len(),
        before.len() + 1,
        "the alias table must be exactly one newly registered partition: {registry:?}"
    );
}

/// A durably-reopened `FjallIndexer` (fresh `Database`, not a clone of the
/// live one) must see everything written before the reopen — otherwise
/// this backend would silently lose durability across a reopen, a
/// regression the conformance suite (in-memory only) can't itself catch.
#[tokio::test]
async fn survives_disk_reload() {
    let dir = tempfile::tempdir().expect("tempdir");

    {
        let indexer = FjallIndexer::open(dir.path()).expect("open");
        indexer
            .index_commit(
                &conformance::make_commit("alice", 0, 1000),
                &DeriveToken::for_conformance_tests(),
            )
            .await
            .expect("index");
    }

    let reopened = FjallIndexer::open(dir.path()).expect("reopen");
    let tip = reopened
        .get_tip(&conformance::pid("alice"))
        .await
        .expect("get_tip")
        .expect("tip survives reload");
    assert_eq!(tip.commit_count, 1);
}

/// An index commit of principal `p<i>` whose coz carries the shared `czd`.
fn commit_sharing(i: usize, czd: &str) -> cyphr_storage::index::IndexableCommit {
    let mut c = conformance::make_commit(&format!("p{i:04}"), 0, 1000);
    c.cozies[0].czd = czd.to_string();
    c
}

/// Claim: a digest held by many principals costs one small write per
/// holder, not a rewrite of the whole set: no stored value grows with the
/// holder count (F-D: 3001 holders made a ~1 MB value rewritten under the
/// global write lock on every push), and reads still see every holder, the
/// first in canonical order. Turns red if holders share one value.
#[tokio::test]
async fn digest_holder_writes_do_not_grow_with_the_holder_count() {
    let (indexer, _dir) = FjallIndexer::temp().expect("open temp indexer");
    let czd = format!("SHA-256:{}", "A".repeat(43));
    let token = DeriveToken::for_conformance_tests();
    const HOLDERS: usize = 300;
    for i in 0..HOLDERS {
        indexer
            .index_commit(&commit_sharing(i, &czd), &token)
            .await
            .unwrap();
    }
    let digest: cyphr::state::TaggedDigest = czd.parse().unwrap();
    let holders = indexer.resolve_digest_holders(&digest).await.unwrap();
    assert_eq!(holders.len(), HOLDERS);
    let first = indexer.resolve_digest(&digest).await.unwrap().unwrap();
    // Canonical order is the order of the stored keys, i.e. of the printed ids.
    let canonical_first = (0..HOLDERS)
        .map(|i| conformance::pid(&format!("p{i:04}")))
        .min_by_key(|id| id.to_string());
    assert_eq!(first.principal_id, canonical_first);

    let ks = indexer.keyspaces();
    let largest = ks
        .digests
        .iter()
        .map(|g| g.value().unwrap().len())
        .max()
        .unwrap();
    assert!(
        largest < 1024,
        "a stored digest value is {largest} bytes after {HOLDERS} holders"
    );
}

// ---------------------------------------------------------------------
// The index schema version is read and checked at open.
// ---------------------------------------------------------------------

/// Index a commit into a fresh store at `dir` (stamping the current schema),
/// close it, then rewrite its `index_meta` record's version to `version`, as
/// an older or newer build would have left it.
fn store_stamped_with(dir: &std::path::Path, version: u64) {
    {
        let indexer = FjallIndexer::open(dir).expect("open");
        block_on(indexer.index_commit(
            &conformance::make_commit("alice", 0, 1000),
            &DeriveToken::for_conformance_tests(),
        ))
        .expect("index");
    }
    let db = Database::builder(dir).open().expect("raw open");
    let meta = db
        .keyspace("index_meta", KeyspaceCreateOptions::default)
        .expect("meta keyspace");
    let raw = meta.get(META_KEY).expect("read").expect("a stamped record");
    let mut record: serde_json::Value = serde_json::from_slice(&raw).expect("json record");
    record["version"] = version.into();
    meta.insert(META_KEY, serde_json::to_vec(&record).unwrap())
        .expect("rewrite");
    db.persist(fjall::PersistMode::SyncAll).expect("persist");
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
        .block_on(f)
}

/// Backs a-versions for the index: a store stamped with a FUTURE schema
/// version (a downgrade) is refused at open as a typed `UnsupportedVersion`,
/// never read as if it were current. Older or missing versions are not
/// refused: the index is a cache and is rebuilt (see `legacy_store_*`). Turns red on an `open` that
/// ignores the recorded version. A unit test: the stamp is reachable only here.
#[test]
fn version_index_unknown_is_refused() {
    let unknown = 99u64;
    let dir = tempfile::tempdir().expect("tempdir");
    store_stamped_with(dir.path(), unknown);
    let refused = FjallIndexer::open(dir.path()).err();
    assert!(
        matches!(
            refused,
            Some(IndexerError::UnsupportedVersion { found, .. }) if found == unknown
        ),
        "v{unknown} must be refused as UnsupportedVersion: {refused:?}"
    );
}
