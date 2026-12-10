//! Log proofs served through `Principal` (SPEC 12.1): a consistency proof
//! from every earlier commit count verifies against the current commit-log
//! root, and a request that names nothing the log holds is a typed refusal,
//! not a panic. No server route serves consistency proofs, so only this
//! library API reaches them.

use std::collections::BTreeMap;

use cyphr::commit_root::{MaltHasher, hash_alg_to_u64};
use cyphr::{HashAlg, verify_consistency};

use crate::inclusion_support::{Spec, world};

/// A principal with a genesis commit and one commit per nonce level.
async fn principal() -> cyphr::Principal {
    world(Spec {
        keys: 1,
        kt_nonces: 2,
        at_nonces: 2,
        pr_nonces: 2,
        data: false,
    })
    .await
    .p
}

/// A consistency proof from every earlier size verifies against the root
/// the log had at that size, which a reference log rebuilt from the
/// commits' own transaction roots supplies independently of the log under
/// test. Fails if the proof is built from the wrong tree or size.
#[tokio::test]
async fn consistency_proof_verifies() {
    let principal = principal().await;
    let alg = principal.hash_alg();
    let alg_id = hash_alg_to_u64(alg);
    let new_root = principal
        .commit_trees()
        .member_root_at(alg_id, principal.commit_trees().global_size())
        .await
        .unwrap();
    let hasher = MaltHasher::new(alg);

    let mut reference = cyphr::eml::from_storage(cyphr::eml::MemoryStorage::new(), Vec::new())
        .await
        .unwrap();
    reference
        .add_algorithm(alg_id, Box::new(MaltHasher::new(alg)))
        .await
        .unwrap();
    let mut roots = Vec::new();
    for commit in principal.commits() {
        let leaf: BTreeMap<u64, _> = commit
            .tr()
            .0
            .variants()
            .iter()
            .map(|(&a, digest)| (hash_alg_to_u64(a), digest.clone()))
            .collect();
        reference
            .append_leaf(&serde_json::to_vec(&leaf).unwrap())
            .await
            .unwrap();
        roots.push(reference.root_for(alg_id).unwrap());
    }

    let size = principal.commit_trees().tree_size(alg_id).unwrap();
    assert!(size >= 3, "the fixture must have commits to compare");
    for old_size in 1..size {
        let proof = principal.consistency_proof(alg, old_size).await.unwrap();
        let old_root = &roots[(old_size - 1) as usize];
        assert!(
            verify_consistency(&hasher, old_size, size, &proof, old_root, &new_root),
            "consistency proof failed for old_size {old_size}"
        );
    }
}

/// An out-of-range index, a zero or too-large `old_size`, and an algorithm
/// the principal never used are typed refusals. The server only forwards
/// well-formed requests, so no scenario reaches these arguments.
#[tokio::test]
async fn proof_requests_out_of_range_are_refused() {
    let principal = principal().await;
    let alg = principal.hash_alg();
    let size = principal.commits().count() as u64;

    assert!(principal.inclusion_proof(alg, size).await.is_err());
    assert!(principal.inclusion_proof(alg, 999).await.is_err());
    assert!(principal.consistency_proof(alg, 0).await.is_err());
    assert!(principal.consistency_proof(alg, size + 1).await.is_err());
    // SHA-384 is never introduced: the fixture's keys are ES256 and Ed25519.
    assert!(principal.inclusion_proof(HashAlg::Sha384, 0).await.is_err());
    assert!(
        principal
            .consistency_proof(HashAlg::Sha384, 1)
            .await
            .is_err()
    );
}
