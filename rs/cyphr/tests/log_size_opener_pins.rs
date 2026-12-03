//! Pins for the checks of an opener (the commit that pins a run of nulls):
//! the recursion into the log its `pre` binds, and the mountain the opener
//! must lie in. Each test builds an input that only that check refuses, so
//! removing the check alone turns it red.

mod log_size_support;

use cyphr::eml::Hasher as _;
use cyphr::proof::{Anchor, Certificate, Claim, Root, verify};
use cyphr::{HashAlg, MaltHasher, Principal};
use log_size_support::{b64, bundle, gapped_twice, null_reshaped, replaced};
use serde_json::{Value, json};

/// Whether `w` verifies as `member` restated at `(size, index)` under the
/// true Principal Root pinned at `size`.
fn verifies(p: &Principal, w: &Value, size: u64, index: u64, member: u64) -> bool {
    let Ok(cert) = serde_json::from_value::<Certificate>(w.clone()) else {
        return false;
    };
    let pr = p.root_at(p.commit_count() as u64).expect("root").pr;
    let claim = Claim::Member {
        index,
        commit: bundle(p, member as usize),
    };
    verify(&Anchor::pin(Root { size, pr }), &cert, size, &claim).is_ok()
}

/// A leading null mountain of 4 leaves reshaped to `claimed`, the opener
/// moved to the first leaf after it, and the log the opener's `pre` binds
/// left alone (`left`), restated to the new size by padding its paths with
/// nulls (`null`) or by repeating the last sibling (`repeat`). The forgeries
/// that survive only if the opener's log is not shown to be of the size
/// its index names.
async fn shifted_opener(variant: &str) -> Vec<bool> {
    let p = replaced(3, 1).await;
    let n = p.commit_count() as u64;
    let member = n - 1;
    let claim = Claim::Member {
        index: member,
        commit: bundle(&p, member as usize),
    };
    let cert = p.prove(n, &claim).await.expect("prove");
    let honest: Value = serde_json::to_value(&cert).expect("wire");
    assert_eq!(honest["openers"].as_array().map(Vec::len), Some(1), "setup");
    let mut out = Vec::new();
    for claimed in [8u64, 16] {
        let (forged, size, index) = null_reshaped(&honest, 4, claimed, member);
        let mut w = serde_json::to_value(&forged).expect("wire");
        w["openers"] = honest["openers"].clone();
        let shift = claimed - 4;
        let o = &mut w["openers"][0];
        o["index"] = json!(4 + shift);
        o["leaf"]["index"] = json!(4 + shift);
        o["leaf"]["size"] = json!(size);
        if variant != "left" {
            let levels = (4 + shift).trailing_zeros() as usize;
            let mut nested = Vec::new();
            for (i, (idx, position)) in [(0u64, 0), (3 + shift, 1)].into_iter().enumerate() {
                let mut b = honest["openers"][0]["bounds"][i].clone();
                b["index"] = json!(idx);
                let mut steps = b["steps"].as_array().expect("steps").clone();
                for _ in 2..levels {
                    let sibling = if variant == "null" {
                        json!(b64(&MaltHasher::new(HashAlg::Sha512).leaf(&[])))
                    } else {
                        steps.last().expect("a step")["siblings"][0].clone()
                    };
                    steps.push(json!({"position": position, "siblings": [sibling]}));
                }
                b["steps"] = Value::Array(steps);
                nested.push(b);
            }
            w["openers"][0]["bounds"] = Value::Array(nested);
        }
        out.push(verifies(&p, &w, size, index, member));
    }
    out
}

/// Pin for the recursion into an opener's log: with the opener moved to
/// the index the lie names, its leaf path, its opening and its range all
/// agree; only the log its `pre` binds, which is of the true size, can
/// refuse it, whether left alone or restated by padding.
#[tokio::test]
async fn a_shifted_opener_is_refused_by_the_log_it_binds() {
    for variant in ["left", "null", "repeat"] {
        assert_eq!(
            shifted_opener(variant).await,
            vec![false, false],
            "variant {variant}"
        );
    }
}

/// Pin for the opener's range: a log with two runs of nulls and an opener for
/// each, the two swapped. Each is a genuine commit of the family whose
/// `pre` lacks it, with its true path, opening and nested log, in the
/// run's own level but not in the mountain that follows its own run.
#[tokio::test]
async fn an_opener_outside_the_mountain_after_its_run_is_refused() {
    let p = gapped_twice().await;
    let n = p.commit_count() as u64;
    let member = n - 1;
    let claim = Claim::Member {
        index: member,
        commit: bundle(&p, member as usize),
    };
    let cert = p.prove(n, &claim).await.expect("prove");
    let honest: Value = serde_json::to_value(&cert).expect("wire");
    assert_eq!(honest["terminal"]["alg"], "SHA-256", "setup");
    assert_eq!(honest["openers"].as_array().map(Vec::len), Some(2), "setup");
    assert!(verifies(&p, &honest, n, member, member), "control");
    let mut swapped = honest.clone();
    swapped["openers"] = json!([honest["openers"][1], honest["openers"][0]]);
    assert!(!verifies(&p, &swapped, n, member, member));
}

/// Pin for the own-family refusal: in the log with two null runs, commit 25
/// (inside the mountain after the first run, so within the opener's range)
/// is a genuine commit signed by the re-added ES256 key, so its arrow binds
/// SHA-256 and its `pre` is that family's log alone. It is shown with its
/// true path and opening, and the nested log of 25 leaves it binds (the
/// boundary and opener of the prefix's certificate for commit 24, with
/// leaf 24 shown). Only the rule that an opener's state before it lacks the
/// level's own family refuses it.
#[tokio::test]
async fn an_opener_whose_pre_holds_its_own_family_is_refused() {
    let p = gapped_twice().await;
    let n = p.commit_count() as u64;
    let member = n - 1;
    let honest: Value = serde_json::to_value(
        p.prove(
            n,
            &Claim::Member {
                index: member,
                commit: bundle(&p, member as usize),
            },
        )
        .await
        .expect("prove"),
    )
    .expect("wire");
    assert!(verifies(&p, &honest, n, member, member), "control");
    let prefix: Value = serde_json::to_value(
        p.prove(
            25,
            &Claim::Member {
                index: 24,
                commit: bundle(&p, 24),
            },
        )
        .await
        .expect("prove the prefix"),
    )
    .expect("wire");
    assert_eq!(prefix["terminal"]["alg"], "SHA-256", "setup");
    let mut nested = prefix["bounds"].as_array().expect("bounds").clone();
    let mut at24 = honest["bounds"]
        .as_array()
        .expect("bounds")
        .iter()
        .find(|e| e["index"] == 24)
        .expect("the boundary shows leaf 24")
        .clone();
    at24["steps"] = prefix["terminal"]["steps"].clone();
    nested.push(at24);
    let opener = json!({
        "index": 25,
        "leaf": p.log_path(HashAlg::Sha256, 25, n).await.expect("path"),
        "opening": p.log_opening(25).expect("opening"),
        "bounds": nested,
        "openers": prefix["openers"],
    });
    let mut forged = honest.clone();
    forged["openers"][0] = opener;
    serde_json::from_value::<Certificate>(forged.clone()).expect("the forgery parses");
    assert!(!verifies(&p, &forged, n, member, member));
}
