//! A hash family opened by a `key/replace` has a tree that begins with a
//! run of null leaves, one per commit before it. Every all-null subtree
//! equals the single null digest (a node of equal children is its child),
//! so a leading run of 2^k nulls (k >= 2) is one mountain that can be given
//! any height with the same siblings: genuine commit 5 of 6 must not verify
//! as commit 9 of 10, 17 of 18 or 1025 of 1026, nor 9 of 10 as 5 of 6.

mod log_size_support;

use cyphr::Principal;
use cyphr::proof::{Anchor, Claim, Root, verify};
use log_size_support::{bundle, null_reshaped, replaced, replaced_twice, reshaped_bounds};
use serde_json::{Value, json};

/// Null runs of 4, 8 and 16 leaves: `replaced(pre, post)` has `pre + 1`
/// commits before the new family's first leaf.
const RUNS: [(usize, u64); 3] = [(3, 4), (7, 8), (15, 16)];
/// Null mountains the verifier may be told of, in leaves.
const CLAIMED: [u64; 7] = [4, 8, 16, 32, 64, 256, 1024];

/// Every `(null run, claimed null run, post, member)` the verifier accepts
/// when the certificate's terminal null mountain is reshaped to each claimed
/// run. `post` commits follow the replace, fewer than the run, so the null
/// run is a whole mountain of the log; `member` is the replace commit or the
/// last commit.
async fn accepted_reshapes() -> Vec<(u64, u64, usize, u64)> {
    let mut accepted = Vec::new();
    for (pre, nulls) in RUNS {
        for post in [1usize, 2] {
            let p = replaced(pre, post).await;
            let n = p.commit_count() as u64;
            let real = p.root_at(n).expect("root");
            for member in [nulls, n - 1] {
                let claim = Claim::Member {
                    index: member,
                    commit: bundle(&p, member as usize),
                };
                let cert = p.prove(n, &claim).await.expect("prove");
                let honest: Value = serde_json::to_value(&cert).expect("wire");
                for claimed in CLAIMED {
                    let (forged, size, index) = null_reshaped(&honest, nulls, claimed, member);
                    let anchor = Anchor::pin(Root {
                        size,
                        pr: real.pr.clone(),
                    });
                    let asked = Claim::Member {
                        index,
                        commit: bundle(&p, member as usize),
                    };
                    if verify(&anchor, &forged, size, &asked).is_ok() {
                        accepted.push((nulls, claimed, post, member));
                    }
                }
            }
        }
    }
    accepted
}

/// A commit after a family's leading null mountain is a member of the log
/// at its true size and index and at no other: the mountain cannot be
/// regrown (4 nulls as 8, 16, ..., 1024) or shrunk (16 as 8 or 4). The
/// accepted set is the honest reshapes (the claimed run equal to the true
/// one) alone.
#[tokio::test]
#[ignore = "RED(null-run-height): a leading all-null mountain can be reshaped to any height, so a \
            wrong size and index verify"]
async fn a_leading_null_mountain_cannot_be_given_another_height() {
    let mut expected = Vec::new();
    for (pre, nulls) in RUNS {
        for post in [1usize, 2] {
            let last = (pre + post + 1) as u64;
            for member in [nulls, last] {
                expected.push((nulls, nulls, post, member));
            }
        }
    }
    assert_eq!(accepted_reshapes().await, expected);
}

/// An extension to a head whose family begins with a whole null mountain:
/// the head level's boundary reshaped to a larger or smaller mountain, the
/// head size moved with it, a pinned base and the genuine consistency proof.
/// Only an extension whose head level is the null-prefixed family itself (no
/// stitch: `from` is past the replace) has such a mountain to reshape.
/// Returns the accepted `(null run, claimed run, from)` triples and the
/// `(null run, from)` pairs that were attacked.
async fn accepted_extension_reshapes(
    chain_holder: bool,
) -> (Vec<(u64, u64, u64)>, Vec<(u64, u64)>) {
    let (mut accepted, mut attacked) = (Vec::new(), Vec::new());
    for (pre, nulls) in RUNS {
        let p: Principal = replaced(pre, 1).await;
        let n = p.commit_count() as u64;
        for from in 1..n {
            let claim = Claim::Extends {
                from,
                head: p.root_at(n).expect("root").pr,
            };
            let cert = p.prove(n, &claim).await.expect("prove");
            let honest: Value = serde_json::to_value(&cert).expect("wire");
            if !honest["stitches"].as_array().is_some_and(Vec::is_empty) {
                continue;
            }
            attacked.push((nulls, from));
            for claimed in CLAIMED {
                let mut w = honest.clone();
                w["bounds"] = reshaped_bounds(&honest["bounds"], nulls, claimed);
                let forged = serde_json::from_value(w).expect("certificate");
                let size = n.wrapping_add(claimed.wrapping_sub(nulls));
                let anchor = if chain_holder {
                    Anchor::of_chain(p.state())
                } else {
                    Anchor::pin(p.root_at(from).expect("root"))
                };
                if verify(&anchor, &forged, size, &claim).is_ok() {
                    accepted.push((nulls, claimed, from));
                }
            }
        }
    }
    (accepted, attacked)
}

/// The honest reshapes: the claimed run equal to the true one.
fn honest_extensions(attacked: &[(u64, u64)]) -> Vec<(u64, u64, u64)> {
    attacked
        .iter()
        .map(|&(nulls, from)| (nulls, nulls, from))
        .collect()
}

async fn assert_only_honest_extensions(chain_holder: bool) {
    let (accepted, attacked) = accepted_extension_reshapes(chain_holder).await;
    assert!(
        RUNS.iter()
            .all(|&(_, n)| attacked.iter().any(|&(m, _)| m == n)),
        "setup: every null run has an extension to attack: {attacked:?}"
    );
    assert_eq!(accepted, honest_extensions(&attacked));
}

/// An extension is accepted at the true head size alone, whatever height a
/// leading null mountain of the head is given.
#[tokio::test]
async fn a_leading_null_mountain_cannot_be_regrown_in_an_extension() {
    assert_only_honest_extensions(false).await;
}

/// The same for a verifier that holds the chain it extends.
#[tokio::test]
async fn a_leading_null_mountain_cannot_be_regrown_in_an_extension_of_a_held_chain() {
    assert_only_honest_extensions(true).await;
}

/// A middle-era commit proven through one stitch, the tip's SHA-384 tree and
/// the SHA-256 tree below it each beginning with a whole null mountain of
/// `nulls` leaves (`pre + 1` commits before the first replace; `mid = 1`
/// and no later commit, so the SHA-256 tree of `nulls + 2` leaves and the
/// SHA-384 tree of `nulls + 3` are each a null mountain, a pair and a
/// tail). Both mountains are reshaped to `claimed` nulls: it is the same
/// lie at each level, the log read as `claimed - nulls` commits longer.
async fn accepted_stitched_reshapes() -> Vec<(u64, u64, u64)> {
    let mut accepted = Vec::new();
    for (pre, nulls) in RUNS {
        let p = replaced_twice(pre, 1, 0).await;
        let n = p.commit_count() as u64;
        let real = p.root_at(n).expect("root");
        for member in [nulls, nulls + 1] {
            let claim = Claim::Member {
                index: member,
                commit: bundle(&p, member as usize),
            };
            let cert = p.prove(n, &claim).await.expect("prove");
            let honest: Value = serde_json::to_value(&cert).expect("wire");
            assert_eq!(
                honest["stitches"].as_array().map(Vec::len),
                Some(1),
                "setup"
            );
            for claimed in CLAIMED {
                let shift = claimed.wrapping_sub(nulls);
                let mut w = honest.clone();
                let stitch = &mut w["stitches"][0];
                stitch["bounds"] =
                    reshaped_bounds(&honest["stitches"][0]["bounds"], nulls, claimed);
                stitch["leaf"]["size"] = json!(n.wrapping_add(shift));
                let at = honest["stitches"][0]["leaf"]["index"]
                    .as_u64()
                    .expect("index");
                stitch["leaf"]["index"] = json!(at.wrapping_add(shift));
                w["bounds"] = reshaped_bounds(&honest["bounds"], nulls, claimed);
                let below = honest["terminal"]["size"].as_u64().expect("size");
                w["terminal"]["size"] = json!(below.wrapping_add(shift));
                w["terminal"]["index"] = json!(member.wrapping_add(shift));
                let forged = serde_json::from_value(w).expect("certificate");
                let (size, index) = (n.wrapping_add(shift), member.wrapping_add(shift));
                let anchor = Anchor::pin(Root {
                    size,
                    pr: real.pr.clone(),
                });
                let asked = Claim::Member {
                    index,
                    commit: bundle(&p, member as usize),
                };
                if verify(&anchor, &forged, size, &asked).is_ok() {
                    accepted.push((nulls, claimed, member));
                }
            }
        }
    }
    accepted
}

/// A stitched membership is accepted at the true sizes alone, whatever
/// height the leading null mountains of its levels are given.
#[tokio::test]
#[ignore = "RED(null-run-height): a leading all-null mountain can be reshaped to any height, so a \
            wrong size verifies a stitched membership"]
async fn a_leading_null_mountain_cannot_be_regrown_in_a_stitch() {
    let honest: Vec<_> = RUNS
        .iter()
        .flat_map(|&(_, nulls)| [nulls, nulls + 1].map(|member| (nulls, nulls, member)))
        .collect();
    assert_eq!(accepted_stitched_reshapes().await, honest);
}
