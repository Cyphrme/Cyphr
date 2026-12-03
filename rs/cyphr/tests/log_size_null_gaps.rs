//! A hash family that is dropped and added again has a tree with a run of
//! null leaves in the middle. A mountain whose first and last leaf are both
//! null (all null, or null at the ends and real inside) is shown by two null
//! boundary openings, and a null leaf may climb from a null beside a null,
//! so such a mountain can be given another height with the same peak: the
//! log is read as longer or shorter and every later commit as moved.

mod log_size_support;

use cyphr::proof::{Anchor, Claim, Root, verify};
use log_size_support::{bundle, gapped, restretched};
use serde_json::Value;

/// 16 SHA-256 leaves, a mountain of 4 null leaves (`run`), and a re-added
/// commit: peaks 16, 4, 1 of a log of 21; the null mountain is restretched
/// to 2 leaves and to 8.
const BEFORE: usize = 16;

async fn accepted(mixed: bool) -> Vec<(u32, u64)> {
    let p = gapped(BEFORE, 4, mixed).await;
    let n = p.commit_count() as u64;
    let member = n - 1;
    let real = p.root_at(n).expect("root");
    let claim = Claim::Member {
        index: member,
        commit: bundle(&p, member as usize),
    };
    let cert = p.prove(n, &claim).await.expect("prove");
    let honest: Value = serde_json::to_value(&cert).expect("wire");
    assert_eq!(honest["terminal"]["alg"], "SHA-256", "setup");
    assert_eq!(
        honest["stitches"].as_array().map(Vec::len),
        Some(0),
        "setup"
    );
    let mut accepted = Vec::new();
    for h2 in [1u32, 2, 3] {
        let (forged, size, index) = restretched(&honest, BEFORE as u64, 2, h2, member);
        let anchor = Anchor::pin(Root {
            size,
            pr: real.pr.clone(),
        });
        let asked = Claim::Member {
            index,
            commit: bundle(&p, member as usize),
        };
        if verify(&anchor, &forged, size, &asked).is_ok() {
            accepted.push((h2, size));
        }
    }
    accepted
}

/// A run of nulls in the middle of a family's tree, a whole mountain of the
/// log, cannot be given another height: only the honest height (2) verifies.
#[tokio::test]
#[ignore = "RED(null-run-height): a middle all-null mountain can be given another height, so a \
            wrong size and index verify"]
async fn a_middle_null_mountain_cannot_be_given_another_height() {
    assert_eq!(accepted(false).await, vec![(2, 21)]);
}

/// A mountain null at both ends and real inside is not pinned by its
/// boundary either, and cannot be given another height.
#[tokio::test]
#[ignore = "RED(null-run-height): a mountain null at both ends can be given another height, so a \
            wrong size and index verify"]
async fn a_mountain_null_at_both_ends_cannot_be_given_another_height() {
    assert_eq!(accepted(true).await, vec![(2, 21)]);
}
