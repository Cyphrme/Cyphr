//! Principal lifecycle state derivation (SPEC.md §11).

/// The six base lifecycle states a principal may occupy (SPEC §11.2,
/// §11.2 States).
///
/// `Errored` (SPEC.md §11.1) is not a variant here: it is an orthogonal flag
/// that may accompany any base state, found by the fork assessment
/// ([`crate::fork::assessment`]).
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
/// `CanMutateAR` is not a parameter: SPEC §11.3 makes it non-monotonic in key
/// count only at Level 5+, so below it equals `has_active_keys`; computing it
/// here makes `CanMutateAR != HasActiveKeys` unreachable. SPEC §11.2's
/// overlapping rows resolve by first match in its own severity order: Nuked,
/// Deleted, Dead, Zombie, Frozen, Active. The same order covers
/// `is_deleted && is_frozen`, which SPEC §11.4 makes mutually exclusive: the
/// function stays total over its boolean domain, and Deleted wins.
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
