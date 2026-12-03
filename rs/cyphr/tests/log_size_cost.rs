//! The boundary a certificate must open is small and cheap to name, and a
//! claimed size is never walked: a verifier told a log of `u64::MAX` commits
//! refuses in bounded work, and the set of leaves it demands is computed
//! from the size alone, `O(log size)` of them.

mod log_size_support;

use cyphr::commit_root::boundary_leaves;
use cyphr::probe;
use log_size_support::{at, bundle, honest, is_refusal, principal, restated};

/// The first and last leaf of each mountain of `size`, by the binary
/// digits of `size` read high to low: the definition, computed the long
/// way.
fn by_digits(size: u64) -> Vec<u64> {
    let mut leaves = Vec::new();
    let mut first = 0u64;
    for bit in (0..64).rev() {
        let mountain = 1u64 << bit;
        if size & mountain != 0 {
            leaves.push(first);
            leaves.push(first + mountain - 1);
            first += mountain;
        }
    }
    leaves.dedup();
    leaves
}

/// The demanded leaves are the first and last of each mountain, for every
/// small size and for sizes at the top of the range, and there are at most
/// `2 * 64` of them however large the size.
#[test]
fn the_boundary_is_the_ends_of_each_mountain_and_is_small() {
    for size in (1..=300u64).chain([1 << 20, (1 << 20) + 1, u64::MAX - 1, u64::MAX]) {
        assert_eq!(boundary_leaves(size), by_digits(size), "size {size}");
        assert!(boundary_leaves(size).len() <= 128, "size {size}");
    }
}

/// A claimed size near `u64::MAX` is refused as a typed refusal after a
/// bounded number of hashes (the work is the same as for a small log), for
/// a claim at the first and at the last index of it.
#[tokio::test]
async fn a_size_near_the_top_of_the_range_is_refused_in_bounded_work() {
    let p = principal(4, false).await;
    let real = p.root_at(4).expect("root");
    let w = honest(&p, 2).await;
    let b = bundle(&p, 2);
    let honest_cost = {
        let before = probe::hashes();
        assert_eq!(at(&real, &restated(&w, 4, 2), 4, 2, &b), Ok(()), "control");
        probe::hashes() - before
    };
    assert!(honest_cost > 0, "the probe counts the verifier's hashes");
    for size in [u64::MAX, u64::MAX - 1] {
        for index in [0, 2, size - 1] {
            let before = probe::hashes();
            let r = at(&real, &restated(&w, size, index), size, index, &b);
            let cost = probe::hashes() - before;
            assert!(is_refusal(&r), "size {size} index {index}: {r:?}");
            assert!(
                cost <= 4 * honest_cost,
                "size {size} index {index}: {cost} hashes against {honest_cost} for a log of 4"
            );
        }
    }
}
