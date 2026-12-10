//! A principal's lifecycle position, as two enums rather than five flags.
//!
//! [`Standing`] is where it stands (SPEC 11.1 `Frozen` and `Deleted` are
//! mutually exclusive, 11.2) and [`GenesisProgress`] how far its genesis
//! commit has come (SPEC 5.1). A pending delete exists only inside
//! `Deleted`, and a pending `principal/create` only after the genesis keys,
//! so the states the old flags could not meaningfully combine are not
//! values.

use crate::error::{Error, Result};
use crate::parsed_coz::{DeletedRule, Gate};

/// Where a principal stands (SPEC 11.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Standing {
    /// Neither frozen nor deleted.
    Active,
    /// `freeze/create` is active and `freeze/delete` has not undone it.
    Frozen,
    /// `principal/delete` has been signed.
    Deleted {
        /// The commit that applied the delete is still open, so its
        /// finalizer is exempt from the deleted gate. Cleared when that
        /// commit is staged, on the projected state the commit adopts.
        pending_finalize: bool,
    },
}

impl Standing {
    pub(crate) fn is_frozen(self) -> bool {
        matches!(self, Self::Frozen)
    }

    pub(crate) fn is_deleted(self) -> bool {
        matches!(self, Self::Deleted { .. })
    }

    /// Whether a kind of this `gate` may be applied at this standing. The
    /// deleted rule is judged first; Deleted and Frozen exclude each
    /// other, so the order only fixes which refusal a state can give.
    ///
    /// # Errors
    ///
    /// `AlreadyDeleted` or `Frozen`.
    pub(crate) fn admit(self, gate: Gate) -> Result<()> {
        match self {
            Self::Deleted { pending_finalize } => match gate.deleted {
                DeletedRule::Exempt => Ok(()),
                DeletedRule::ExemptIfPending if pending_finalize => Ok(()),
                DeletedRule::ExemptIfPending | DeletedRule::Gated => Err(Error::AlreadyDeleted),
            },
            Self::Frozen if !gate.frozen_exempt => Err(Error::Frozen),
            Self::Frozen | Self::Active => Ok(()),
        }
    }

    /// `freeze/create` (SPEC 14.9.1): only an Active principal freezes.
    ///
    /// # Errors
    ///
    /// `AlreadyDeleted` or `AlreadyFrozen`.
    pub(crate) fn freeze(self) -> Result<Self> {
        match self {
            Self::Active => Ok(Self::Frozen),
            Self::Frozen => Err(Error::AlreadyFrozen),
            Self::Deleted { .. } => Err(Error::AlreadyDeleted),
        }
    }

    /// `freeze/delete` (SPEC 14.9.3): only a Frozen principal thaws.
    ///
    /// # Errors
    ///
    /// `NotFrozen`.
    pub(crate) fn thaw(self) -> Result<Self> {
        match self {
            Self::Frozen => Ok(Self::Active),
            Self::Active | Self::Deleted { .. } => Err(Error::NotFrozen),
        }
    }

    /// `principal/delete` (SPEC 11.4): an Active or Frozen principal is
    /// deleted, its commit still open. Deleted subsumes Frozen (SPEC 11.2
    /// mutual exclusivity).
    ///
    /// # Errors
    ///
    /// `AlreadyDeleted`.
    pub(crate) fn delete(self) -> Result<Self> {
        match self {
            Self::Active | Self::Frozen => Ok(Self::Deleted {
                pending_finalize: true,
            }),
            Self::Deleted { .. } => Err(Error::AlreadyDeleted),
        }
    }

    /// The delete's own commit has been staged.
    pub(crate) fn finalized(self) -> Self {
        match self {
            Self::Deleted { .. } => Self::Deleted {
                pending_finalize: false,
            },
            other => other,
        }
    }
}

/// How far the genesis commit has come (SPEC 5.1). Only forward.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GenesisProgress {
    /// The genesis key's own `key/create` has not applied: the key sits in
    /// the KT from construction, so a principal that never commits
    /// (Levels 1 and 2) still has one, and this tells it from a key in KR.
    KeysPending,
    /// The genesis key is created (SPEC 5.1 step 1, 7.7 Example 1).
    KeysCreated,
    /// `principal/create` applied: the PG is the state at it, so only the
    /// `commit/create` may follow (SPEC 5.1 steps 3-4).
    PrincipalPending,
    /// The genesis commit is staged.
    Done,
}

impl GenesisProgress {
    /// Whether the genesis key's `key/create` has applied.
    pub(crate) fn keys_created(self) -> bool {
        !matches!(self, Self::KeysPending)
    }

    /// Whether only the `commit/create` may follow.
    pub(crate) fn principal_pending(self) -> bool {
        matches!(self, Self::PrincipalPending)
    }

    /// The commit carrying the genesis `principal/create` has been staged.
    pub(crate) fn finalized(self) -> Self {
        match self {
            Self::PrincipalPending => Self::Done,
            other => other,
        }
    }
}
