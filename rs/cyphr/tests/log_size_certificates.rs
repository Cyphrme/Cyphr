//! A wrong stated size is refused in an extension certificate and in a
//! stitched membership certificate, in every position that states one.
//! Each test sweeps the stated sizes (and, for a stitch, the index it
//! states) over a range past the true size and asserts that the accepted
//! set is exactly the honest statement.

mod log_size_support;

use cyphr::Principal;
use cyphr::proof::{Anchor, Claim, Root, verify};
use log_size_support::{bundle, principal, replaced};
use serde_json::{Value, json};

fn extends(p: &Principal, from: usize) -> Claim {
    Claim::Extends {
        from: from as u64,
        head: p.root_at(p.commit_count() as u64).expect("root").pr,
    }
}

/// The stated head sizes the verifier accepts for each `from`, as a thin
/// client pinned at `from` and as a holder of the chain.
async fn accepted_extensions(p: &Principal, holder: bool) -> Vec<(usize, u64)> {
    let n = p.commit_count();
    let mut accepted = Vec::new();
    for from in 1..n {
        let claim = extends(p, from);
        let cert = p.prove(n as u64, &claim).await.expect("prove");
        let pinned = Anchor::pin(p.root_at(from as u64).expect("root"));
        let anchor = if holder {
            Anchor::of_chain(p.state())
        } else {
            pinned
        };
        for head_size in 1..=2 * n as u64 {
            if verify(&anchor, &cert, head_size, &claim).is_ok() {
                accepted.push((from, head_size));
            }
        }
    }
    accepted
}

/// An extension is accepted at the true head size and no other.
#[tokio::test]
async fn only_the_true_head_size_verifies_an_extension_to_a_pinned_root() {
    let p = principal(6, false).await;
    let honest: Vec<_> = (1..6).map(|from| (from, 6)).collect();
    assert_eq!(accepted_extensions(&p, false).await, honest);
}

/// The same, for a verifier that holds the chain it extends.
#[tokio::test]
async fn only_the_true_head_size_verifies_an_extension_of_a_held_chain() {
    let p = principal(6, false).await;
    let honest: Vec<_> = (1..6).map(|from| (from, 6)).collect();
    assert_eq!(accepted_extensions(&p, true).await, honest);
}

/// A first-era commit of a log of 7 (the replace at index 3), proven
/// through one stitch. The certificate states four sizes and indexes: the
/// stitch's `leaf.size` (which the verifier is also told), its
/// `leaf.index` and the terminal's `size`, which are one number (the
/// replace commit's index), and the terminal's `index`. The sweep restates
/// the first two over every pair, with the terminal's `index` honest.
#[tokio::test]
async fn only_the_true_sizes_verify_a_stitched_membership() {
    let p = replaced(2, 3).await;
    let n = p.commit_count() as u64;
    assert_eq!(n, 7, "setup");
    let real = p.root_at(n).expect("root");
    let mut accepted = Vec::new();
    for index in [1u64, 2] {
        let claim = Claim::Member {
            index,
            commit: bundle(&p, index as usize),
        };
        let honest: Value =
            serde_json::to_value(p.prove(n, &claim).await.expect("prove")).expect("wire");
        assert_eq!(
            honest["stitches"].as_array().map(Vec::len),
            Some(1),
            "setup"
        );
        assert_eq!(
            honest["terminal"]["size"],
            json!(3),
            "setup: the replace is at 3"
        );
        for size in 1..=2 * n {
            for leaf_index in (index + 1)..size {
                let mut w = honest.clone();
                w["stitches"][0]["leaf"]["size"] = json!(size);
                w["stitches"][0]["leaf"]["index"] = json!(leaf_index);
                w["terminal"]["size"] = json!(leaf_index);
                let cert = serde_json::from_value(w).expect("certificate");
                let anchor = Anchor::pin(Root {
                    size,
                    pr: real.pr.clone(),
                });
                if verify(&anchor, &cert, size, &claim).is_ok() {
                    accepted.push((index, size, leaf_index));
                }
            }
        }
    }
    assert_eq!(accepted, vec![(1, n, 3), (2, n, 3)]);
}

/// The `(true from, stated from)` pairs a thin client accepts: it pins the
/// root of the log of `from` commits but is told the size `stated`, and the
/// certificate (built for the true `from`) opens that root as its base. The
/// stated size ranges over 1..=n.
async fn accepted_from_sizes(p: &Principal) -> Vec<(usize, usize)> {
    let n = p.commit_count();
    let mut accepted = Vec::new();
    for from in 1..n {
        let cert = p.prove(n as u64, &extends(p, from)).await.expect("prove");
        let pr = p.root_at(from as u64).expect("root").pr;
        for stated in 1..=n {
            let anchor = Anchor::pin(Root {
                size: stated as u64,
                pr: pr.clone(),
            });
            if verify(&anchor, &cert, n as u64, &extends(p, stated)).is_ok() {
                accepted.push((from, stated));
            }
        }
    }
    accepted
}

/// An extension is accepted from the true base size and from no other: a
/// pinned root stated at a size it does not have, whose consistency proof
/// is the genuine one for the true size, is refused (by the consistency
/// proof, which binds both sizes; the base has no boundary opening of its own).
#[tokio::test]
async fn only_the_true_base_size_verifies_an_extension() {
    for multi in [false, true] {
        let p = principal(7, multi).await;
        let honest: Vec<_> = (1..7).map(|from| (from, from)).collect();
        assert_eq!(accepted_from_sizes(&p).await, honest, "multi={multi}");
    }
}

/// The same across a replace: the extension crosses one stitch.
#[tokio::test]
async fn only_the_true_base_size_verifies_an_extension_across_a_replace() {
    let p = replaced(2, 3).await;
    let honest: Vec<_> = (1..7).map(|from| (from, from)).collect();
    assert_eq!(accepted_from_sizes(&p).await, honest);
}
