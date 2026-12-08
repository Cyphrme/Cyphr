//! Rule F (SPEC 15.8: "Keys that were only added in the abandoned branch
//! are not part of KR"): at a contest only a key of the fork point's key
//! set speaks. A key a branch introduces above the fork point neither
//! extends a child nor selects one by proof of possession.
//!
//! The scene: `p0` -> contest between `h` (signed `k`) and `r` (signed `k`,
//! introduces `eve`); each is extended by one more commit.

use cyphr::fork::{Assessment, Consensus, Held, assessment, pop_speaks};
use proptest::prelude::*;

fn held(id: &str, sequence: u64, pre: &str, signer: &str, introduced: &[&str]) -> Held {
    Held {
        sequence,
        id: format!("c-{id}"),
        pre: Some(pre.to_owned()),
        pr: id.to_owned(),
        signed: vec![signer.to_owned()],
        introduced: introduced.iter().map(|k| (*k).to_owned()).collect(),
        via_embedded: false,
    }
}

fn base() -> Held {
    Held {
        sequence: 0,
        id: "c-p0".to_owned(),
        pre: None,
        pr: "p0".to_owned(),
        signed: vec!["k".to_owned()],
        introduced: vec!["k".to_owned()],
        via_embedded: false,
    }
}

/// `h` and `r` over `p0`; `h2` by `h_signer` extends `h`, `r2` by
/// `r_signer` extends `r`.
fn scene(h_signer: &str, r_signer: &str) -> Vec<Held> {
    vec![
        base(),
        held("h", 1, "p0", "k", &[]),
        held("r", 1, "p0", "k", &["eve"]),
        held("h2", 2, "h", h_signer, &[]),
        held("r2", 2, "r", r_signer, &[]),
    ]
}

fn pops(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(pr, k)| ((*pr).to_owned(), (*k).to_owned()))
        .collect()
}

fn verdict(a: &Assessment) -> (Consensus, Vec<String>) {
    (a.consensus, a.heads.clone())
}

/// A key the rival introduced cannot extend it: the fork stays resolved
/// on the honest branch. Red if the rival's own key counts as extending.
#[test]
fn a_key_introduced_on_the_rival_does_not_extend_it() {
    let a = assessment(&scene("k", "eve"), &[]);
    assert_eq!(verdict(&a), (Consensus::Active, vec!["c-h2".to_owned()]));
}

/// Both extended by fork-point keys is still Error (#203).
#[test]
fn both_extended_by_fork_point_keys_is_error() {
    let a = assessment(&scene("k", "k"), &[]);
    assert_eq!(a.consensus, Consensus::Error);
}

/// A proof of possession by that key selects nothing, in an unresolved
/// fork and a resolved one.
#[test]
fn a_pop_by_a_post_fork_key_selects_nothing() {
    let by_eve = pops(&[("r2", "eve")]);
    let resolved = assessment(&scene("k", "eve"), &by_eve);
    assert_eq!(
        verdict(&resolved),
        (Consensus::Active, vec!["c-h2".to_owned()])
    );
    let open = assessment(&scene("k", "k"), &by_eve);
    assert_eq!(open.consensus, Consensus::Error);
    let by_owner = assessment(&scene("k", "k"), &pops(&[("r2", "k")]));
    assert_eq!(
        verdict(&by_owner),
        (Consensus::Active, vec!["c-r2".to_owned()])
    );
}

proptest! {
    /// The verdict does not depend on the order the commits and proofs
    /// are held in.
    #[test]
    fn the_verdict_is_order_free(
        seed in any::<u64>(),
        eve_pop in any::<bool>(),
        r_by_eve in any::<bool>(),
    ) {
        let mut held = scene("k", if r_by_eve { "eve" } else { "k" });
        let proofs = if eve_pop { pops(&[("r2", "eve"), ("h2", "k")]) } else { pops(&[("h2", "k")]) };
        let want = assessment(&held, &proofs);
        let n = held.len();
        held.rotate_left((seed % n as u64) as usize);
        held.reverse();
        let got = assessment(&held, &proofs);
        prop_assert_eq!(verdict(&got), verdict(&want));
    }
}

/// Genesis keys are the principal's own, not added after a fork point:
/// one commit by a genesis key over one of two genesis commits selects it.
/// Pins the exemption for position 0.
#[test]
fn a_genesis_key_extends_a_genesis_contest() {
    let genesis = |id: &str| Held {
        sequence: 0,
        id: format!("c-{id}"),
        pre: None,
        pr: id.to_owned(),
        signed: vec!["k".to_owned()],
        introduced: vec!["k".to_owned()],
        via_embedded: false,
    };
    let held = vec![genesis("a"), genesis("b"), held("a1", 1, "a", "k", &[])];
    let a = assessment(&held, &[]);
    assert_eq!(verdict(&a), (Consensus::Active, vec!["c-a1".to_owned()]));
}

/// A proof speaks only when its signer is no key added after the fork
/// point on the asserted line; a line with no contest has none to add
/// after, and a proof naming nothing held selects nothing.
#[test]
fn a_proof_speaks_unless_its_signer_was_added_after_the_fork() {
    let held = scene("k", "eve");
    assert!(!pop_speaks(&held, "r2", "eve"), "eve was added on r");
    assert!(pop_speaks(&held, "r2", "k"), "k is a fork-point key");
    assert!(pop_speaks(&held, "h2", "k"));
    assert!(pop_speaks(&held, "nothing-held", "eve"));
    assert!(pop_speaks(&[base()], "p0", "eve"), "no contest on the line");
}

/// A commit signed through an embedded principal never extends at a fork,
/// whichever key signed it: both branches extended, one of them through an
/// embedded member, is a fork the principal has resolved.
#[test]
fn a_commit_through_an_embedded_principal_never_extends() {
    let mut held = scene("k", "k");
    assert_eq!(assessment(&held, &[]).consensus, Consensus::Error);
    for h in held.iter_mut().filter(|h| h.id == "c-r2") {
        h.via_embedded = true;
    }
    let a = assessment(&held, &[]);
    assert_eq!(verdict(&a), (Consensus::Active, vec!["c-h2".to_owned()]));
}
