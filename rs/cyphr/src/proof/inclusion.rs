//! Portable inclusion verifiers: a third party holding only a trusted
//! Principal Root checks a key or a commit against it, with no access to
//! the principal's store.
//!
//! Declared ahead of their implementation so the acceptance tests compile
//! against the final signatures; every function refuses until then.

use super::{Cause, Certificate, ProofError};
use crate::error::Error;
use crate::replay::WireBundle;
use crate::{HashAlg, Key, PrincipalRoot, PrincipalState};

/// What a holder discloses so a third party can recompute `pr` from one
/// key, in one hash family: the digests each tree level folds, bucket
/// first and the root node last, never a shape, an index or an
/// intermediate root.
///
/// The family is labelled once, here; the digests are raw bytes of that
/// family's width.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyOpening {
    /// The family every digest below belongs to.
    pub alg: HashAlg,
    /// The Key Tree: the digest lists along the thumbprint's path, as
    /// `Tree::opening` returns them. The member's leaf is in the first; the
    /// last folds to KR.
    pub kt: Vec<Vec<Vec<u8>>>,
    /// The Auth Tree root's children: child 0 is KR, and the fold is AR.
    pub at: Vec<Vec<u8>>,
    /// The State Tree root's children: child 0 is AR, and the fold is SR.
    pub st: Vec<Vec<u8>>,
    /// The Principal Tree root's children: child 0 is SR, and the fold is
    /// the Principal Root's variant in `alg`.
    pub pt: Vec<Vec<u8>>,
}

/// `key`'s thumbprint is a leaf of the Key Tree under `pr`: a leaf, which a
/// revoked key keeps, and which a Key Tree nonce of equal bytes would also
/// satisfy; not "an active key".
///
/// # Errors
///
/// [`ProofError::Refuted`] when the opening does not fold to `pr`'s variant
/// in the opening's family, or `pr` has none; [`ProofError::Malformed`] when
/// a list is out of bounds.
pub fn verify_key_inclusion(
    _key: &Key,
    _pr: &PrincipalRoot,
    _opening: &KeyOpening,
) -> Result<(), ProofError> {
    Err(Cause::Framing("key inclusion verification is not implemented".into()).into())
}

/// `commit` is commit `index` of the log of `size` commits whose Principal
/// Root is `pr`, by `certificate` alone.
///
/// # Errors
///
/// As [`verify`](super::verify) for a `Member` claim pinned at `pr`.
pub fn verify_transaction_inclusion(
    _pr: &PrincipalRoot,
    _size: u64,
    _index: u64,
    _commit: &WireBundle,
    _certificate: &Certificate,
) -> Result<(), ProofError> {
    Err(Cause::Framing("transaction inclusion verification is not implemented".into()).into())
}

impl PrincipalState {
    /// The opening of the key `tmb` in family `alg`, at the tip.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownKey`] if the Key Tree holds no such thumbprint (a
    /// deleted key); a revoked key stays a leaf and has an opening.
    pub fn key_opening(
        &self,
        _tmb: &coz::Thumbprint,
        _alg: HashAlg,
    ) -> crate::error::Result<KeyOpening> {
        Err(Error::Storage("key opening is not implemented".into()))
    }
}
