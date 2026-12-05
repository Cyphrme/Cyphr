//! Action types for Data State (Level 4+).
//!
//! Per SPEC §4.3, actions are signed Coz messages representing user actions.
//! They are recorded in the Data State (DS) for Authenticated Atomic Actions (AAA).

use coz::{Czd, Thumbprint};

use crate::state::HashAlg;

/// A verified action (Level 4+).
///
/// Actions are arbitrary signed Coz messages that represent user actions.
/// Unlike cozies which mutate Auth State, actions are recorded in
/// Data State and can represent any application-specific operation.
///
/// This struct can only be created through verification. Fields are
/// crate-internal to prevent external direct construction.
#[derive(Debug)]
#[cfg_attr(not(any(test, feature = "test-utils")), derive(Clone))]
pub struct Action {
    /// Action type from `typ` field (e.g., "cyphr.me/comment/create").
    pub(crate) typ: String,
    /// Signer's thumbprint.
    pub(crate) signer: Thumbprint,
    /// Action timestamp.
    pub(crate) now: i64,
    /// Coz digest (unique identifier).
    pub(crate) czd: Czd,
    /// The hash algorithm `czd` is in: the signing key's.
    pub(crate) hash_alg: HashAlg,
    /// Raw Coz message: the signed payload (including application-specific
    /// fields) and signature, for storage/export.
    pub(crate) raw: crate::parsed_coz::SignedCoz,
}

#[cfg(any(test, feature = "test-utils"))]
impl Clone for Action {
    fn clone(&self) -> Self {
        crate::probe::action_cloned();
        Self {
            typ: self.typ.clone(),
            signer: self.signer.clone(),
            now: self.now,
            czd: self.czd.clone(),
            hash_alg: self.hash_alg,
            raw: self.raw.clone(),
        }
    }
}

impl Action {
    /// Create an action from already-verified, extracted values (internal).
    ///
    /// Used when we extract fields from raw JSON rather than parsing into coz::Pay.
    /// The raw CozJson preserves the original message for storage/export.
    pub(crate) fn new(
        typ: String,
        signer: Thumbprint,
        now: i64,
        czd: Czd,
        hash_alg: HashAlg,
        raw: crate::parsed_coz::SignedCoz,
    ) -> Self {
        Self {
            typ,
            signer,
            now,
            czd,
            hash_alg,
            raw,
        }
    }

    /// Create an action from an already-verified Pay message (internal).
    #[cfg(test)]
    pub(crate) fn from_pay(
        pay: &coz::Pay,
        czd: Czd,
        raw: crate::parsed_coz::SignedCoz,
    ) -> Option<Self> {
        let signer = pay.tmb.clone()?;
        let now = pay.now?;
        let typ = pay.typ.clone()?;
        let hash_alg = coz::Alg::from_str(pay.alg.as_deref()?)?.hash_alg();

        Some(Self {
            typ,
            signer,
            now,
            czd,
            hash_alg,
            raw,
        })
    }

    /// Get the action type.
    pub fn typ(&self) -> &str {
        &self.typ
    }

    /// Get the signer's thumbprint.
    pub fn signer(&self) -> &Thumbprint {
        &self.signer
    }

    /// Get the action timestamp.
    pub fn now(&self) -> i64 {
        self.now
    }

    /// Get the Coz digest.
    pub fn czd(&self) -> &Czd {
        &self.czd
    }

    /// The hash algorithm the Coz digest is in.
    pub fn hash_alg(&self) -> HashAlg {
        self.hash_alg
    }

    /// Get the raw Coz message for storage/export.
    pub fn raw(&self) -> &crate::parsed_coz::SignedCoz {
        &self.raw
    }
}
