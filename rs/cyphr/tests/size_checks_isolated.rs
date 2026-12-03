//! Pins for the size rules, each one a regression pin for a named check
//! that another refusal used to hide: the path-length check of
//! `verify_inclusion`, the stated-size-and-index check of a membership
//! certificate, and the three gates of the key-inclusion verifier. Each
//! test builds an input that only its own check refuses (every other
//! check of the same verifier is satisfied), so removing that check alone
//! makes the test fail.
//!
//! The key verifier names one cause (`Cause::Key`) for all three of its
//! gates, so the tests tell the gates apart by construction and not by
//! the error.

mod inclusion_support;
mod log_size_support;

use cyphr::commit_root::{MaltHasher, verify_inclusion};
use cyphr::eml::{Hasher as _, InclusionProof, ProofStep};
use cyphr::proof::{Cause, ProofError, Root};
use cyphr::{HashAlg, KeyOpening, MultihashDigest, PrincipalRoot, verify_key_inclusion};
use inclusion_support::{Spec, key_of, kp_for, leaf_of, world};
use log_size_support::{at, bundle, honest, principal, restated};

// ---- the path-length check of `verify_inclusion` ----

fn step(position: usize, sibling: &[u8]) -> ProofStep {
    ProofStep {
        position,
        siblings: vec![sibling.to_vec()],
    }
}

struct Four {
    h: MaltHasher,
    l: Vec<Vec<u8>>,
    y: Vec<u8>,
    root: Vec<u8>,
}

fn four() -> Four {
    let h = MaltHasher::new(HashAlg::Sha256);
    let l: Vec<Vec<u8>> = (1..=4u8).map(|i| vec![i; 32]).collect();
    let x = h.node(&[&l[0], &l[1]]);
    let y = h.node(&[&l[2], &l[3]]);
    let root = h.node(&[&x, &y]);
    Four { h, l, y, root }
}

fn proof(path: Vec<ProofStep>) -> InclusionProof {
    InclusionProof { path }
}

/// Pin: a path of the skeleton's length reaches the root (the control for
/// the two refusals below).
#[test]
fn the_exact_length_path_verifies() {
    let f = four();
    let p = proof(vec![step(0, &f.l[1]), step(0, &f.y)]);
    assert!(verify_inclusion(&f.h, &f.l[0], 0, 4, &p, &f.root));
}

/// Pin for the path-length check: the two steps that reach a tree of four
/// reach it again as leaf 0 of a tree of two, the first step rebuilding
/// the leaf; only the length refuses.
#[test]
fn a_path_one_step_longer_than_the_skeleton_is_refused() {
    let f = four();
    let p = proof(vec![step(0, &f.l[1]), step(0, &f.y)]);
    assert!(!verify_inclusion(&f.h, &f.l[0], 0, 2, &p, &f.root));
}

// ---- the stated-size-and-index check of a membership certificate ----

/// Pin for the stated-size-and-index check: a certificate that states a
/// (size, index) other than the one asked is refused by that check, even
/// where its path, read at the stated size and index, reaches the root
/// (genuine commit 2 of 3 stated as commit 1 of 2). The cause is a
/// mismatch of the stated path ("a path to ..."), not the failed fold
/// ("the transaction root is not the leaf ...").
#[tokio::test]
async fn a_stated_size_or_index_other_than_the_one_asked_is_refused_by_the_stated_check() {
    let mut wrong = Vec::new();
    for n in [3usize, 4] {
        let p = principal(n, false).await;
        let real: Root = p.root_at(n as u64).expect("root");
        for c in 0..n {
            let w = honest(&p, c).await;
            let b = bundle(&p, c);
            let asked = (n as u64, c as u64);
            assert_eq!(
                at(&real, &restated(&w, asked.0, asked.1), asked.0, asked.1, &b),
                Ok(()),
                "control {n}/{c}"
            );
            for m in 1..=2 * n as u64 {
                for i in 0..m {
                    if (m, i) == asked {
                        continue;
                    }
                    let cert = restated(&w, m, i);
                    let anchor = cyphr::proof::Anchor::pin(real.clone());
                    let claim = cyphr::proof::Claim::Member {
                        index: asked.1,
                        commit: b.clone(),
                    };
                    let r = cyphr::proof::verify(&anchor, &cert, asked.0, &claim);
                    let stated_check = matches!(&r, Err(e @ ProofError::Refuted(_))
                        if matches!(e.cause(), Cause::Mismatch(t) if t.starts_with("a path to")));
                    if !stated_check {
                        wrong.push((n, c, m, i, r));
                    }
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "not refused by the stated check: {wrong:?}"
    );
}

// ---- the three gates of `verify_key_inclusion` ----

const KEYS: Spec = Spec {
    keys: 4,
    kt_nonces: 0,
    at_nonces: 0,
    pr_nonces: 0,
    data: false,
};

fn is_key_refusal(r: Result<(), ProofError>) -> bool {
    matches!(&r, Err(e) if *e.cause() == Cause::Key)
}

/// The opening re-folded, with a Principal Root crafted to be its root: the
/// lists above the Key Tree each carry the fold below at child 0, except
/// the list `broken` (0 = AT, 1 = ST, 2 = PT), which gets a filler at
/// child 0 and the fold at child 1. Every fold is consistent, so only the
/// slot gate can tell the broken opening apart.
fn refolded(op: &KeyOpening, broken: Option<usize>) -> (KeyOpening, PrincipalRoot) {
    let h = MaltHasher::new(op.alg);
    let fold = |l: &[Vec<u8>]| {
        let refs: Vec<&[u8]> = l.iter().map(Vec::as_slice).collect();
        cyphr::eml::nary_mr(&h, &refs)
    };
    let mut digest = fold(op.kt.last().expect("a Key Tree list"));
    let mut lists = [op.at.clone(), op.st.clone(), op.pt.clone()];
    for (n, list) in lists.iter_mut().enumerate() {
        list[0] = digest.clone();
        if broken == Some(n) {
            list.insert(0, vec![7u8; digest.len()]);
        }
        digest = fold(list);
    }
    let [at, st, pt] = lists;
    let pr = PrincipalRoot(MultihashDigest::from_single(op.alg, digest).expect("a variant"));
    (
        KeyOpening {
            alg: op.alg,
            kt: op.kt.clone(),
            at,
            st,
            pt,
        },
        pr,
    )
}

/// Pin for the leaf-in-list gate: a member's genuine opening, shown for a
/// stranger's key, folds level by level and to the pinned root in every
/// way except that the key's leaf is not in its first list.
#[tokio::test]
async fn an_opening_without_the_keys_leaf_is_refused_at_the_leaf_gate() {
    let mut w = world(KEYS).await;
    let alg = HashAlg::Sha256;
    let (a, b) = (key_of(&kp_for(9)), key_of(&w.ks[1]));
    let other = w.p.key_opening(b.tmb(), alg).await.expect("opening");
    assert!(
        !other.kt[0].contains(&leaf_of(&a, alg)),
        "setup: the stranger's leaf is not in the bucket"
    );
    assert_eq!(
        verify_key_inclusion(&b, w.p.pr(), &other),
        Ok(()),
        "control"
    );
    assert!(is_key_refusal(verify_key_inclusion(&a, w.p.pr(), &other)));
}

/// Pin for the slot gate: with the lists above the Key Tree re-folded and
/// the root crafted to match, the honest opening verifies, and the same
/// opening with the fold below not at child 0 of the AT, the ST or the PT
/// list is refused; nothing but that gate is violated.
#[tokio::test]
async fn an_opening_whose_fold_is_not_at_child_zero_is_refused_at_the_slot_gate() {
    let mut w = world(KEYS).await;
    let alg = HashAlg::Sha256;
    let key = key_of(&w.ks[1]);
    let op = w.p.key_opening(key.tmb(), alg).await.expect("opening");
    let (same, pr) = refolded(&op, None);
    assert_eq!(verify_key_inclusion(&key, &pr, &same), Ok(()), "control");
    for list in 0..3 {
        let (forged, pr) = refolded(&op, Some(list));
        assert!(
            is_key_refusal(verify_key_inclusion(&key, &pr, &forged)),
            "fold below not at child 0 of list {list}"
        );
    }
}

/// Pin for the root gate: the genuine opening of a key of one principal
/// against another principal's root folds at every level and holds the key's
/// leaf; only the root differs.
#[tokio::test]
async fn an_opening_that_folds_to_another_root_is_refused_at_the_root_gate() {
    let mut w = world(KEYS).await;
    let elsewhere = world(KEYS).await;
    let alg = HashAlg::Sha256;
    let key = key_of(&w.ks[1]);
    let op = w.p.key_opening(key.tmb(), alg).await.expect("opening");
    assert_eq!(verify_key_inclusion(&key, w.p.pr(), &op), Ok(()), "control");
    assert!(is_key_refusal(verify_key_inclusion(
        &key,
        elsewhere.p.pr(),
        &op
    )));
}
