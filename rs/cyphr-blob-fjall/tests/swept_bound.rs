//! `EmlLogs`' record of swept principals is a bounded cache: opening more
//! principals than its capacity never grows it past it, and losing an
//! entry costs one repeated sweep, never a wrong read.
//!
//! Red at eefca3e8: does not compile. `EmlLogs::swept_len` and
//! `EmlLogs::swept_capacity` (public; the entries held and the bound) are
//! missing. At that tip the set keeps every principal this process has
//! opened.

use cyphr::{HashAlg, PrincipalGenesis};
use cyphr_blob_fjall::EmlLogs;
use cyphr_blob_fjall::storage_fjall::FjallStorage;
use cyphr_storage::engine::LogFactory;
use eml::Storage as _;
use fjall::Database;

type Log = FjallStorage;

fn id(n: u32) -> PrincipalGenesis {
    let mut digest = vec![0x5A; 32];
    digest[..4].copy_from_slice(&n.to_be_bytes());
    PrincipalGenesis::from_digest(HashAlg::Sha256, digest).expect("valid id")
}

const ALG: u64 = 1;

async fn append(log: &mut Log, data: &[u8]) {
    if log.load_algorithm_metas().await.expect("metas").is_empty() {
        log.apply(&[eml::WriteOp::AddAlgorithm {
            alg_id: ALG,
            epochs: &[(0, 0)],
        }])
        .await
        .expect("register");
    }
    let at = log.len().await.expect("len");
    let node = eml::NodeWrite {
        alg_id: ALG,
        left: at,
        height: 0,
        hash: data,
    };
    log.apply(&[eml::WriteOp::AppendLeaf {
        at,
        data,
        nodes: &[node],
    }])
    .await
    .expect("append");
}

/// Make `p`'s current generation 1 (so opening it sweeps generation 0),
/// holding one leaf.
async fn at_generation_one(logs: &EmlLogs, p: &PrincipalGenesis) {
    let mut log = logs.open(p, 1).expect("open next");
    append(&mut log, b"leaf").await;
    logs.retire_below(p, 1).expect("retire");
}

/// After more principals than the capacity are opened, the set is no
/// larger than its capacity.
#[tokio::test]
async fn swept_never_exceeds_its_capacity() {
    let dir = tempfile::tempdir().expect("tempdir");
    let logs = EmlLogs::new(Database::builder(dir.path()).open().expect("db")).expect("logs");
    let cap = logs.swept_capacity();
    assert!(cap > 0, "a bounded cache has a capacity");
    let n = u32::try_from(cap).expect("capacity fits") + 25;
    for i in 0..n {
        let p = id(i);
        at_generation_one(&logs, &p).await;
        logs.open(&p, 1).expect("open current");
        assert!(
            logs.swept_len() <= cap,
            "after {} principals the set holds {} of capacity {cap}",
            i + 1,
            logs.swept_len()
        );
    }
}

/// A principal evicted and reopened is swept again: a stale older
/// generation planted behind it is retired by that reopen, and the current
/// log reads the same.
#[tokio::test]
async fn an_evicted_principal_is_swept_again_and_reads_the_same() {
    let dir = tempfile::tempdir().expect("tempdir");
    let logs = EmlLogs::new(Database::builder(dir.path()).open().expect("db")).expect("logs");
    let first = id(0);
    at_generation_one(&logs, &first).await;
    logs.open(&first, 1).expect("first sweep");

    let cap = u32::try_from(logs.swept_capacity()).expect("capacity fits");
    for i in 1..=(cap + 5) {
        let p = id(i);
        at_generation_one(&logs, &p).await;
        logs.open(&p, 1).expect("sweep");
    }

    // What a crash leaves behind: an older generation with keys.
    let mut stale = logs.open(&first, 0).expect("open older");
    append(&mut stale, b"stale").await;
    drop(stale);

    let current = logs.open(&first, 1).expect("reopen after eviction");
    assert_eq!(current.len().await.expect("len"), 1);
    assert_eq!(current.get_leaf(0).await.expect("leaf"), b"leaf".to_vec());
    let older = logs.open(&first, 0).expect("open older");
    assert_eq!(
        older.len().await.expect("len"),
        0,
        "the reopen did not sweep the principal again"
    );
}
