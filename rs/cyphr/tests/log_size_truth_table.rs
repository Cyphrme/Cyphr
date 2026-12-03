//! The portable verifier refuses every wrong log size and every wrong
//! index. A genuine commit, shown with genuine siblings, is a member of a
//! pinned root at exactly one (size, index): the true one. Each test builds
//! real principals and forges only the size and index a certificate states
//! (and the size the verifier is told), then asserts the whole truth table:
//! the accepted set is the singleton of honest claims, not a count of
//! refusals.
//!
//! A tree of `n` leaves and a tree of `m` leaves can share a skeleton for
//! one index (the same positions, the same number of steps), so the
//! genuine sibling hashes of the true size fold to the same root under the
//! false size unless the verifier opens the boundary of each mountain.

mod log_size_support;

use cyphr::Principal;
use log_size_support::{at, bundle, honest, is_refusal, principal, replaced, restated};

/// Every (claimed commit, certificate's commit, stated size, stated index)
/// the verifier accepts, over stated sizes 1..=2n and indexes below the
/// size, with the certificate of the claimed commit and of its neighbour,
/// for the commits from `first` on (a commit before the family of the
/// terminal tree needs a stitch, whose sizes are not the terminal's).
async fn accepted(p: &Principal, first: usize) -> Vec<(usize, usize, u64, u64)> {
    let n = p.commit_count();
    let real = p.root_at(n as u64).expect("root");
    let mut certs = Vec::new();
    for k in 0..n {
        certs.push(honest(p, k).await);
    }
    let (mut accepted, mut odd) = (Vec::new(), Vec::new());
    for c in first..n {
        let mut ks = vec![c, first + (c + 1 - first) % (n - first)];
        ks.dedup();
        for k in ks {
            for m in 1..=2 * n as u64 {
                for i in 0..m {
                    let r = at(&real, &restated(&certs[k], m, i), m, i, &bundle(p, c));
                    match r {
                        Ok(()) => accepted.push((c, k, m, i)),
                        Err(_) if is_refusal(&r) => {},
                        Err(_) => odd.push((c, k, m, i, r)),
                    }
                }
            }
        }
    }
    assert!(odd.is_empty(), "refused with an untyped cause: {odd:?}");
    accepted
}

fn honest_only(first: usize, n: usize) -> Vec<(usize, usize, u64, u64)> {
    (first..n).map(|c| (c, c, n as u64, c as u64)).collect()
}

/// A commit is accepted if and only if the stated size is the true size
/// and the stated index its real one.
#[tokio::test]
async fn only_the_true_size_and_index_verify() {
    for n in 1..=9 {
        let p = principal(n, false).await;
        assert_eq!(
            accepted(&p, 0).await,
            honest_only(0, n),
            "log of {n} commits"
        );
    }
}

/// The same truth table on a principal carrying two hash algorithms.
#[tokio::test]
async fn only_the_true_size_and_index_verify_with_two_hash_algorithms() {
    for n in 2..=9 {
        let p = principal(n, true).await;
        assert_eq!(
            accepted(&p, 0).await,
            honest_only(0, n),
            "log of {n} commits"
        );
    }
}

/// The same truth table on principals whose terminal family begins with a
/// whole null mountain of 4, 8 and 16 leaves (a replace after 3, 7 and 15
/// commits, then one more commit): only the stated size and index of the
/// honest certificate are restated here.
#[tokio::test]
async fn only_the_true_size_and_index_verify_after_a_null_run() {
    for pre in [3usize, 7, 15] {
        let p = replaced(pre, 1).await;
        let n = p.commit_count();
        assert_eq!(
            accepted(&p, pre + 1).await,
            honest_only(pre + 1, n),
            "replace after {pre}"
        );
    }
}

/// True 3 claimed 2: genuine commit 2 as commit 1 of a 2-commit log.
#[tokio::test]
async fn a_genuine_commit_is_not_commit_one_of_a_smaller_log() {
    let p = principal(3, false).await;
    let real = p.root_at(3).expect("root");
    let c2 = bundle(&p, 2);
    let w = honest(&p, 2).await;
    let control = at(&real, &restated(&w, 3, 2), 3, 2, &c2);
    assert_eq!(control, Ok(()), "control: commit 2 of 3 at its true size");
    let r = at(&real, &restated(&w, 2, 1), 2, 1, &c2);
    assert!(is_refusal(&r), "genuine commit 2 as commit 1 of 2: {r:?}");
}

/// True 4 claimed 6, at index 4: the genuine commit 2, whose path folds
/// the same way under a log of six.
#[tokio::test]
async fn a_genuine_commit_is_not_index_four_of_a_larger_log() {
    let p = principal(4, false).await;
    let real = p.root_at(4).expect("root");
    let c2 = bundle(&p, 2);
    let w = honest(&p, 2).await;
    let control = at(&real, &restated(&w, 4, 2), 4, 2, &c2);
    assert_eq!(control, Ok(()), "control: commit 2 of 4 at its true size");
    let r = at(&real, &restated(&w, 6, 4), 6, 4, &c2);
    assert!(is_refusal(&r), "genuine commit 2 as commit 4 of 6: {r:?}");
}

/// Metamorphic: from an accepted claim, change only the stated size (the
/// certificate's and the verifier's), everything else byte-identical, and
/// the claim must stop verifying.
#[tokio::test]
async fn changing_only_the_stated_size_flips_accept_to_refuse() {
    let mut offenders = Vec::new();
    for n in [3usize, 4, 6, 8] {
        let p = principal(n, false).await;
        let real = p.root_at(n as u64).expect("root");
        for c in 0..n {
            let w = honest(&p, c).await;
            let b = bundle(&p, c);
            assert_eq!(
                at(
                    &real,
                    &restated(&w, n as u64, c as u64),
                    n as u64,
                    c as u64,
                    &b
                ),
                Ok(()),
                "control {n}/{c}"
            );
            for m in (c as u64 + 1)..=2 * n as u64 {
                if m != n as u64 && at(&real, &restated(&w, m, c as u64), m, c as u64, &b).is_ok() {
                    offenders.push((n, c, m));
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "(true size, index, accepted size): {offenders:?}"
    );
}

/// Metamorphic: change only the stated index, at the true size.
#[tokio::test]
async fn changing_only_the_stated_index_flips_accept_to_refuse() {
    let mut offenders = Vec::new();
    for n in [3usize, 4, 6, 8] {
        let p = principal(n, false).await;
        let real = p.root_at(n as u64).expect("root");
        for c in 0..n {
            let w = honest(&p, c).await;
            let b = bundle(&p, c);
            assert_eq!(
                at(
                    &real,
                    &restated(&w, n as u64, c as u64),
                    n as u64,
                    c as u64,
                    &b
                ),
                Ok(()),
                "control {n}/{c}"
            );
            for i in (0..n as u64).filter(|&i| i != c as u64) {
                let r = at(&real, &restated(&w, n as u64, i), n as u64, i, &b);
                if !is_refusal(&r) {
                    offenders.push((n, c, i));
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "(size, index, accepted index): {offenders:?}"
    );
}
