//! Principal lifecycle state derivation (SPEC.md §11).

/// The six base lifecycle states a principal may occupy (SPEC §11.2,
/// §11.2 States).
///
/// `Errored` (SPEC.md §11.1) is not a variant here: it is an orthogonal flag
/// that may accompany any base state, observable separately via
/// [`crate::principal::Principal::is_errored`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LifecycleState {
    /// Normal operating state.
    Active,
    /// Frozen via `freeze/create`, not yet undone by `freeze/delete`.
    Frozen,
    /// `principal/delete` signed; no new transactions or actions possible.
    Deleted,
    /// (Level 4+) AR mutation impossible, but data actions still possible.
    Zombie,
    /// No active keys and no data-action capability remain.
    Dead,
    /// Deleted with all keys revoked or deleted; the most terminal state.
    Nuked,
}

/// Derive the base lifecycle state from the four independent SPEC §11.1
/// conditions relevant below Level 5.
///
/// `CanMutateAR` is not a parameter: SPEC §11.3 states it is
/// non-monotonic in key count only at Level 5+, so below Level 5 it always
/// equals `has_active_keys` — it is computed here rather than accepted as a
/// possibly-inconsistent input, which also makes `CanMutateAR != HasActiveKeys`
/// unreachable by construction rather than by convention.
///
/// Resolves SPEC §11.2's row overlaps by first-match precedence — Nuked,
/// Deleted, Dead, Zombie, Frozen, Active — which is SPEC's
/// own severity/containment ordering made explicit (SPEC §11.2: Nuked
/// is "the most terminal state," a strict sub-case of both Deleted and Dead).
///
/// The same precedence also resolves the one cell SPEC's literal row
/// predicates leave undefined: `is_deleted && is_frozen`. SPEC.md states
/// these flags are mutually exclusive ("a principal cannot be frozen and
/// deleted at the same time"), so no valid input reaches this branch through
/// [`crate::principal::Principal::lifecycle_state`] — but a pure function
/// must still be total over its raw boolean domain, so it is resolved the
/// same way the SPEC already resolves every other overlap: Deleted (rank 2)
/// wins over Frozen (rank 5).
pub fn derive_lifecycle_state(
    is_deleted: bool,
    is_frozen: bool,
    has_active_keys: bool,
    can_data_action: bool,
) -> LifecycleState {
    let can_mutate_ar = has_active_keys;
    if is_deleted && !has_active_keys {
        LifecycleState::Nuked
    } else if is_deleted {
        LifecycleState::Deleted
    } else if !has_active_keys && !can_data_action {
        LifecycleState::Dead
    } else if !can_mutate_ar && can_data_action {
        LifecycleState::Zombie
    } else if is_frozen {
        LifecycleState::Frozen
    } else {
        LifecycleState::Active
    }
}
