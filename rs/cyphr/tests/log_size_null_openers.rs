//! A run of null leaves that cannot be told apart by its boundary openings
//! is pinned by an opener: the commit that ends it, opened as a stitch
//! opens one (its path, its transaction opening and the boundary of the
//! family its arrow binds). A level carries `openers` beside its `bounds`,
//! one for each such run that is not last, in run order; an opener that is
//! missing, extra, moved, or outside the mountain that follows the run is
//! refused, and so is a level whose run has none.
//!
//! The wire read here is the serde form of the certificate: a level (the
//! certificate for its terminal, each stitch) has an `openers` list of
//! `{index, leaf, opening, bounds, openers}`.

mod log_size_support;

use cyphr::Principal;
use cyphr::proof::{Anchor, Certificate, Claim, verify};
use log_size_support::{bundle, replaced, replaced_twice};
use serde_json::{Value, json};

/// What a verifier says of `w` as the certificate of `member` at the true
/// size, as a thin client pinned at the tip. An edit that no longer parses
/// is a refusal too.
fn verdict(p: &Principal, w: &Value, member: u64) -> Result<(), String> {
    let n = p.commit_count() as u64;
    let cert: Certificate = serde_json::from_value(w.clone()).map_err(|e| e.to_string())?;
    let claim = Claim::Member {
        index: member,
        commit: bundle(p, member as usize),
    };
    verify(&Anchor::pin(p.root_at(n).expect("root")), &cert, n, &claim).map_err(|e| e.to_string())
}

/// The honest certificate of `member` and the level under test: the
/// terminal level (`path` empty) or the stitch's.
async fn honest(p: &Principal, member: u64) -> Value {
    let n = p.commit_count() as u64;
    let claim = Claim::Member {
        index: member,
        commit: bundle(p, member as usize),
    };
    serde_json::to_value(p.prove(n, &claim).await.expect("prove")).expect("wire")
}

/// The level at `stitch` (the terminal when `None`).
fn level(w: &mut Value, stitch: Option<usize>) -> &mut Value {
    match stitch {
        Some(i) => &mut w["stitches"][i],
        None => w,
    }
}

/// An edit of a level of a certificate's wire form.
type Edit = Box<dyn Fn(&mut Value)>;

/// Mutations of a level's openers, each refused by a verifier that requires
/// exactly the openers the runs name.
async fn assert_openers_required(p: &Principal, member: u64, stitch: Option<usize>) {
    let mut w = honest(p, member).await;
    let openers = level(&mut w, stitch)["openers"].clone();
    assert_eq!(
        openers.as_array().map(Vec::len),
        Some(1),
        "the honest level carries its one opener"
    );
    assert_eq!(
        verdict(p, &w, member),
        Ok(()),
        "control: the honest certificate"
    );
    let at = openers[0]["index"].as_u64().expect("an opener index");
    let edits: Vec<(&str, Edit)> = vec![
        ("missing", Box::new(|l| l["openers"] = json!([]))),
        (
            "extra",
            Box::new({
                let o = openers[0].clone();
                move |l| {
                    let list = l["openers"].as_array_mut().expect("list");
                    list.push(o.clone());
                }
            }),
        ),
        (
            "moved up",
            Box::new(move |l| l["openers"][0]["index"] = json!(at + 1)),
        ),
        (
            "moved down",
            Box::new(move |l| l["openers"][0]["index"] = json!(at - 1)),
        ),
        (
            "at leaf 0",
            Box::new(|l| l["openers"][0]["index"] = json!(0)),
        ),
    ];
    for (what, edit) in edits {
        let mut forged = w.clone();
        edit(level(&mut forged, stitch));
        assert!(
            verdict(p, &forged, member).is_err(),
            "an opener {what} verified"
        );
    }
}

/// The null run before a family's first leaf (4 leaves, then a replace and
/// a commit) is pinned by an opener at the replace.
#[tokio::test]
#[ignore = "RED(null-run-openers): a null run before a family's first leaf carries no opener"]
async fn a_leading_null_run_needs_exactly_its_opener() {
    let p = replaced(3, 1).await;
    assert_openers_required(&p, 5, None).await;
}

/// The same at a stitch: the tip's tree of 7 leaves has 6 leading nulls.
#[tokio::test]
#[ignore = "RED(null-run-openers): a null run at a stitch level carries no opener"]
async fn a_null_run_at_a_stitch_level_needs_exactly_its_opener() {
    let p = replaced_twice(3, 1, 0).await;
    assert_openers_required(&p, 5, Some(0)).await;
}
