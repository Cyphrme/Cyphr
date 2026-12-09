//! Rule F (SPEC 15.8: "Keys that were only added in the abandoned branch
//! are not part of KR"): at a contest only a key of the fork point's key
//! set speaks. A key a branch introduces above the fork point neither
//! extends a child nor selects one by proof of possession.
//!
//! The scene: `p0` -> contest between `h` (signed `k`) and `r` (signed `k`,
//! introduces `eve`); each is extended by one more commit.

use cyphr::fork::{Asserted, Assessment, Consensus, Held, Via, assessment, pop_speaks};
use proptest::prelude::*;
use test_fixtures::fork::{digest, reauthored, tmb};

/// The spelling of the id a label stands for.
fn name(label: &str) -> String {
    digest(label).to_string()
}

fn held(id: &str, sequence: u64, pre: &str, signer: &str, introduced: &[&str]) -> Held {
    test_fixtures::fork::held(
        sequence,
        &format!("c-{id}"),
        Some(pre),
        id,
        vec![tmb(signer)],
        introduced.iter().map(|k| tmb(k)).collect(),
        Via::Direct,
    )
}

fn base() -> Held {
    genesis("p0")
}

/// A genesis commit by `k`, which it introduces.
fn genesis(id: &str) -> Held {
    test_fixtures::fork::held(
        0,
        &format!("c-{id}"),
        None,
        id,
        vec![tmb("k")],
        vec![tmb("k")],
        Via::Direct,
    )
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

fn pops(pairs: &[(&str, &str)]) -> Vec<Asserted> {
    pairs
        .iter()
        .map(|(pr, k)| Asserted {
            pr: digest(pr),
            signer: tmb(k),
        })
        .collect()
}

fn verdict(a: &Assessment) -> (Consensus, Vec<String>) {
    (
        a.consensus,
        a.heads.iter().map(ToString::to_string).collect::<Vec<_>>(),
    )
}

/// A key the rival introduced cannot extend it: the fork stays resolved
/// on the honest branch. Red if the rival's own key counts as extending.
#[test]
fn a_key_introduced_on_the_rival_does_not_extend_it() {
    let a = assessment(&scene("k", "eve"), &[]);
    assert_eq!(verdict(&a), (Consensus::Active, vec![name("c-h2")]));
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
    assert_eq!(verdict(&resolved), (Consensus::Active, vec![name("c-h2")]));
    let open = assessment(&scene("k", "k"), &by_eve);
    assert_eq!(open.consensus, Consensus::Error);
    let by_owner = assessment(&scene("k", "k"), &pops(&[("r2", "k")]));
    assert_eq!(verdict(&by_owner), (Consensus::Active, vec![name("c-r2")]));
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
    let held = vec![genesis("a"), genesis("b"), held("a1", 1, "a", "k", &[])];
    let a = assessment(&held, &[]);
    assert_eq!(verdict(&a), (Consensus::Active, vec![name("c-a1")]));
}

/// A proof speaks only when its signer is no key added after the fork
/// point on the asserted line; a line with no contest has none to add
/// after, and a proof naming nothing held selects nothing.
#[test]
fn a_proof_speaks_unless_its_signer_was_added_after_the_fork() {
    let held = scene("k", "eve");
    let speaks = |pr: &str, signer: &str| {
        pop_speaks(
            &held,
            &Asserted {
                pr: digest(pr),
                signer: tmb(signer),
            },
        )
    };
    assert!(!speaks("r2", "eve"), "eve was added on r");
    assert!(speaks("r2", "k"), "k is a fork-point key");
    assert!(speaks("h2", "k"));
    assert!(speaks("nothing-held", "eve"));
    assert!(
        pop_speaks(
            &[base()],
            &Asserted {
                pr: digest("p0"),
                signer: tmb("eve"),
            }
        ),
        "no contest on the line"
    );
}

/// A commit signed through an embedded principal never extends at a fork,
/// whichever key signed it: both branches extended, one of them through an
/// embedded member, is a fork the principal has resolved.
#[test]
fn a_commit_through_an_embedded_principal_never_extends() {
    let mut held = scene("k", "k");
    assert_eq!(assessment(&held, &[]).consensus, Consensus::Error);
    for h in held.iter_mut().filter(|h| *h.id() == digest("c-r2")) {
        *h = reauthored(h, h.authorship().signers().to_vec(), vec![], Via::Embedded);
    }
    let a = assessment(&held, &[]);
    assert_eq!(verdict(&a), (Consensus::Active, vec![name("c-h2")]));
}
