//! `derive_lifecycle_state` against SPEC 11.2's row predicates, over the
//! whole boolean domain.

use cyphr::lifecycle::{LifecycleState, derive_lifecycle_state};

/// Independent reference oracle built directly from SPEC §11.2's
/// literal row predicates (NOT sharing logic with `derive_lifecycle_state`),
/// resolved by first-match precedence. Deliberately re-derives the
/// matrix from the SPEC text rather than mirroring the implementation, so
/// this test can catch a mis-ordered or mis-transcribed precedence chain
/// in the implementation.
///
/// `is_deleted && is_frozen` is SPEC-asserted unreachable
/// (SPEC §11.2) and is excluded from this oracle; it is covered
/// separately by `d_and_f_resolves_by_precedence` below.
fn spec_row_oracle(d: bool, f: bool, k: bool, c: bool) -> Option<LifecycleState> {
    let m = k; // CanMutateAR == HasActiveKeys below Level 5.
    let rows: [(bool, LifecycleState); 6] = [
        (d && !k, LifecycleState::Nuked),
        (d && !f, LifecycleState::Deleted),
        (!k && !c, LifecycleState::Dead),
        (!m && c && !d, LifecycleState::Zombie),
        (f && !d && m && k, LifecycleState::Frozen),
        (!d && !f && m && k, LifecycleState::Active),
    ];
    rows.into_iter()
        .find(|(matches, _)| *matches)
        .map(|(_, s)| s)
}

/// Backs SPEC 11 (lifecycle table): every reachable (deleted, frozen, keys, data) cell derives
/// the state the spec matrix names. Exhaustive over the boolean domain, which no signed
/// scenario enumerates.
#[test]
fn matches_spec_matrix_over_reachable_domain() {
    for d in [false, true] {
        for f in [false, true] {
            for k in [false, true] {
                for c in [false, true] {
                    if d && f {
                        continue; // SPEC-asserted unreachable; see below.
                    }
                    if c && !k {
                        continue; // CanDataAction implies HasActiveKeys.
                    }
                    let Some(expected) = spec_row_oracle(d, f, k, c) else {
                        panic!("oracle has no row for d={d} f={f} k={k} c={c}");
                    };
                    let actual = derive_lifecycle_state(d, f, k, c);
                    assert_eq!(
                        actual, expected,
                        "d={d} f={f} k={k} c={c}: expected {expected:?}, got {actual:?}"
                    );
                }
            }
        }
    }
}

/// The SPEC-undefined `is_deleted && is_frozen` cell resolves via the
/// same first-match precedence used for every other overlap: Deleted (rank 2)
/// before Frozen (rank 5). This cell is unreachable through
/// `Principal::lifecycle_state` (SPEC §11.2 asserts Deleted and
/// Frozen mutually exclusive) but the pure function is still exercised
/// directly here to prove totality.
#[test]
fn d_and_f_resolves_by_precedence() {
    assert_eq!(
        derive_lifecycle_state(true, true, true, false),
        LifecycleState::Deleted
    );
    assert_eq!(
        derive_lifecycle_state(true, true, true, true),
        LifecycleState::Deleted
    );
    // With no active keys, Nuked (rank 1) still outranks Deleted.
    assert_eq!(
        derive_lifecycle_state(true, true, false, false),
        LifecycleState::Nuked
    );
}
