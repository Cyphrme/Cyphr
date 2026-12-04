//! Property: over random histories (nonces, key creations, replaces and
//! deletes across ES256, ES384 and Ed25519, so a hash family is opened,
//! dropped and opened again, with runs of null leaves in front of and inside
//! its tree), no forgery of a size or an index verifies, for membership,
//! extension and stitched certificates: a restated size or index, a leading
//! null mountain given another height, an opener moved. The honest
//! certificates are accepted by the property beside this one
//! (`log_size_honest_property`); here only refusals are asserted, and the
//! forgeries are built from the honest certificate of each case so they
//! reach the verifier whole.

mod log_size_support;

use cyphr::Principal;
use cyphr::proof::{Anchor, Certificate, Claim, Root, verify};
use log_size_support::{bundle, history, null_reshaped, restated};
use proptest::prelude::*;
use serde_json::{Value, json};

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
}

/// Whether `w`, restated or not, verifies for `claim` at `size` against
/// `anchor`. An edit that does not parse is a refusal.
fn accepted(anchor: &Anchor<'_>, w: &Value, size: u64, claim: &Claim) -> bool {
    serde_json::from_value::<Certificate>(w.clone())
        .is_ok_and(|c| verify(anchor, &c, size, claim).is_ok())
}

fn pin(p: &Principal, size: u64, root_of: u64) -> Anchor<'static> {
    Anchor::pin(Root {
        size,
        pr: p.root_at(root_of).expect("root").pr,
    })
}

/// The members to attack: the first, a middle and the last commit.
fn members(n: u64) -> Vec<u64> {
    let mut m = vec![0, n / 2, n - 1];
    m.dedup();
    m
}

/// The level of `w` that carries openers, if any.
fn opener_level(w: &mut Value) -> Option<&mut Value> {
    if w["openers"].as_array().is_some_and(|o| !o.is_empty()) {
        return Some(w);
    }
    let stitches = w["stitches"].as_array_mut()?;
    stitches
        .iter_mut()
        .find(|s| s["openers"].as_array().is_some_and(|o| !o.is_empty()))
}

/// The length of the leading null mountain of a membership certificate's
/// terminal tree, when it is a whole mountain of at least 4 leaves.
fn leading_null_mountain(w: &Value) -> Option<u64> {
    let ends = w["bounds"].as_array()?;
    let null = |e: &Value| e["txs"].is_null();
    let (first, last) = (ends.first()?, ends.get(1)?);
    let len = last["index"].as_u64()? + 1;
    (null(first) && null(last) && first["index"] == 0 && len >= 4 && len.is_power_of_two())
        .then_some(len)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 20, ..ProptestConfig::default() })]

    /// A restated size or index, a reshaped leading null mountain and a
    /// moved opener are refused in every membership certificate.
    #[test]
    fn no_forged_membership_verifies(ops in prop::collection::vec((0u8..4, 0u8..3), 3..28)) {
        runtime().block_on(async {
            let p = history(&ops).await;
            let n = p.commit_count() as u64;
            for member in members(n) {
                let claim = Claim::Member { index: member, commit: bundle(&p, member as usize) };
                let honest: Value =
                    serde_json::to_value(p.prove(n, &claim).await.expect("prove")).expect("wire");
                for m in 1..=2 * n {
                    for i in [0, member, member + 1, m - 1] {
                        if i >= m || (m, i) == (n, member) {
                            continue;
                        }
                        let w = serde_json::to_value(restated(&honest, m, i)).expect("wire");
                        let asked = Claim::Member { index: i, commit: bundle(&p, member as usize) };
                        prop_assert!(
                            !accepted(&pin(&p, m, n), &w, m, &asked),
                            "member {} of {} stated as {} of {}", member, n, i, m
                        );
                    }
                }
                if let Some(nulls) = leading_null_mountain(&honest) {
                    for claimed in [nulls * 2, nulls * 8, (nulls / 2).max(4)] {
                        if claimed == nulls {
                            continue;
                        }
                        let (c, size, index) = null_reshaped(&honest, nulls, claimed, member);
                        let w = serde_json::to_value(c).expect("wire");
                        let asked = Claim::Member { index, commit: bundle(&p, member as usize) };
                        prop_assert!(
                            !accepted(&pin(&p, size, n), &w, size, &asked),
                            "null run {} of member {} of {} claimed {}", nulls, member, n, claimed
                        );
                    }
                }
                let mut moved = honest.clone();
                if let Some(level) = opener_level(&mut moved) {
                    let at = level["openers"][0]["index"].as_u64().expect("index");
                    level["openers"][0]["index"] = json!(at + 1);
                    level["openers"][0]["leaf"]["index"] = json!(at + 1);
                    prop_assert!(
                        !accepted(&pin(&p, n, n), &moved, n, &claim),
                        "an opener of member {} of {} moved", member, n
                    );
                }
            }
            Ok(())
        })?;
    }

    /// A restated head size or base size is refused in every extension
    /// certificate, and a restated stitch size or index in every stitched
    /// membership certificate.
    #[test]
    fn no_forged_extension_or_stitch_verifies(
        ops in prop::collection::vec((0u8..4, 0u8..3), 3..28)) {
        runtime().block_on(async {
            let p = history(&ops).await;
            let n = p.commit_count() as u64;
            for from in 1..n {
                let head = p.root_at(n).expect("root").pr;
                let claim = Claim::Extends { from, head };
                let w: Value =
                    serde_json::to_value(p.prove(n, &claim).await.expect("prove")).expect("wire");
                for size in [n - 1, n + 1, 2 * n] {
                    prop_assert!(
                        !accepted(&pin(&p, from, from), &w, size, &claim),
                        "an extension from {} to {} stated as to {}", from, n, size
                    );
                }
                for stated in [from.saturating_sub(1).max(1), from + 1] {
                    if stated == from {
                        continue;
                    }
                    let lied = Anchor::pin(Root {
                        size: stated,
                        pr: p.root_at(from).expect("root").pr,
                    });
                    let asked = Claim::Extends { from: stated, head: p.root_at(n).expect("root").pr };
                    prop_assert!(
                        !accepted(&lied, &w, n, &asked),
                        "an extension from {} stated as from {}", from, stated
                    );
                }
            }
            for member in members(n) {
                let claim = Claim::Member { index: member, commit: bundle(&p, member as usize) };
                let honest: Value =
                    serde_json::to_value(p.prove(n, &claim).await.expect("prove")).expect("wire");
                let Some(at) = honest["stitches"][0]["leaf"]["index"].as_u64() else {
                    continue;
                };
                for size in [n - 1, n + 1, 2 * n] {
                    let mut w = honest.clone();
                    w["stitches"][0]["leaf"]["size"] = json!(size);
                    prop_assert!(
                        !accepted(&pin(&p, size, n), &w, size, &claim),
                        "member {} of {} stitched at size {}", member, n, size
                    );
                }
                for index in [at.saturating_sub(1), at + 1] {
                    let mut w = honest.clone();
                    w["stitches"][0]["leaf"]["index"] = json!(index);
                    prop_assert!(
                        !accepted(&pin(&p, n, n), &w, n, &claim),
                        "member {} of {} stitch at {} stated at {}", member, n, at, index
                    );
                }
            }
            Ok(())
        })?;
    }
}
