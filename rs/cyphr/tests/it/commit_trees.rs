//! `CommitTrees::is_empty` reports the log's leaves, not its algorithm
//! registry.

use cyphr::commit_root::{CommitTrees, MaltHasher, hash_alg_to_u64};
use cyphr::state::HashAlg;

/// An algorithm-registered zero-leaf log is empty, not only a log with no
/// algorithms registered at all. Every principal registers and appends in
/// one staged write, so no signed scenario observes a log with an
/// algorithm and no leaf. Turns red if `is_empty` is answered from the
/// registry.
#[tokio::test]
async fn is_empty_true_for_registered_algorithm_zero_leaves() {
    let mut log = CommitTrees::open(cyphr::eml::MemoryStorage::new())
        .await
        .unwrap();
    assert!(
        log.is_empty(),
        "a freshly constructed log with no algorithms must be empty"
    );

    log.add_algorithm(
        hash_alg_to_u64(HashAlg::Sha256),
        Box::new(MaltHasher::new(HashAlg::Sha256)),
    )
    .await
    .expect("add_algorithm failed");

    assert!(
        log.is_empty(),
        "a log with a registered algorithm but zero leaves must still report empty"
    );
}
