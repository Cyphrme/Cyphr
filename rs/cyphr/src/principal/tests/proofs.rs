//! Consistency proof tests.

use std::collections::BTreeMap;

use super::*;

/// Backs SPEC 12.1 (EML log): a consistency proof from every earlier commit count verifies against
/// the current commit-log root. Unit: no server route or scenario serves consistency proofs, so
/// only the library API can reach it.
#[tokio::test]
async fn consistency_proof_verifies() {
    let (principal, _keys) = build_principal_with_commits(5).await;

    let alg = principal.hash_alg();
    let alg_id = crate::commit_root::hash_alg_to_u64(alg);
    let new_root = principal.commit_trees().root(alg_id).unwrap();
    let hasher = MaltHasher::new(alg);

    // Build a reference EML log to capture intermediate roots.
    let mut ref_log = eml::from_storage(eml::MemoryStorage::new(), Vec::new())
        .await
        .unwrap();
    ref_log
        .add_algorithm(alg_id, Box::new(MaltHasher::new(alg)))
        .await
        .unwrap();
    let mut roots = Vec::new();
    for commit in principal.commits() {
        let mut mapped_variants = BTreeMap::new();
        for (&a, val) in commit.tr().0.variants() {
            let a_id = crate::commit_root::hash_alg_to_u64(a);
            mapped_variants.insert(a_id, val.clone());
        }
        let tr_bytes = serde_json::to_vec(&mapped_variants).unwrap();
        ref_log.append_leaf(&tr_bytes).await.unwrap();
        roots.push(ref_log.root_for(alg_id).unwrap());
    }

    // Verify consistency from each prior size to current.
    let size = principal.commit_trees().tree_size(alg_id).unwrap();
    for old_size in 1..size {
        let proof = principal.consistency_proof(alg, old_size).await.unwrap();
        let old_root = &roots[(old_size - 1) as usize];
        assert!(
            crate::verify_consistency(&hasher, old_size, size, &proof, old_root, &new_root),
            "consistency proof failed for old_size {old_size}"
        );
    }
}

/// Backs the proof API contract (SPEC 12.1): an out-of-range index, a
/// zero or too-large `old_size`, and an algorithm the principal never used
/// are typed refusals, not panics.
/// Unit: the server only forwards well-formed requests, so no scenario
/// reaches these arguments.
#[tokio::test]
async fn proof_requests_out_of_range_are_refused() {
    let (principal, _keys) = build_principal_with_commits(3).await;
    let alg = principal.hash_alg();

    assert!(principal.inclusion_proof(alg, 4).await.is_err());
    assert!(principal.inclusion_proof(alg, 999).await.is_err());
    assert!(principal.consistency_proof(alg, 0).await.is_err());
    assert!(principal.consistency_proof(alg, 4).await.is_err());
    // SHA-384 was never introduced (all test keys use ES256/SHA-256).
    assert!(principal.inclusion_proof(HashAlg::Sha384, 0).await.is_err());
    assert!(
        principal
            .consistency_proof(HashAlg::Sha384, 1)
            .await
            .is_err()
    );
}
