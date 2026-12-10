//! Portable inclusion verifiers: a third party holding only a trusted
//! Principal Root checks a key or a commit against it, with no access to
//! the principal's store.
//!
//! Both verifiers are thin: the key verifier folds the digest lists the
//! opening discloses with the protocol's own `nary_mr`, and the transaction
//! verifier is [`verify`](super::verify) pinned at the given root, so a
//! claim has one verifier and no second copy of its fold.

use super::verify::fold_list;
use super::wire::width;
use super::{Anchor, Cause, Certificate, Claim, ProofError, Root};
use crate::error::Error;
use crate::replay::CommitWire;
use crate::state_trees::{Component, StateTrees, leaf_digest};
use crate::{HashAlg, Key, Principal, PrincipalRoot};

/// Most digests in one list: a bucket's 256 entries, or a split's 256
/// byte-children and the entry at the prefix itself.
const MAX_LIST: usize = 257;
/// Most lists in a Key Tree opening: one per level of a key of at most
/// 256 bytes.
const MAX_LEVELS: usize = 256;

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
    key: &Key,
    pr: &PrincipalRoot,
    opening: &KeyOpening,
) -> Result<(), ProofError> {
    let KeyOpening {
        alg,
        kt,
        at,
        st,
        pt,
    } = opening;
    let alg = *alg;
    let framed = |list: &[Vec<u8>]| {
        (1..=MAX_LIST).contains(&list.len()) && list.iter().all(|d| d.len() == width(alg))
    };
    if kt.is_empty()
        || kt.len() > MAX_LEVELS
        || !kt.iter().all(|l| framed(l))
        || ![at, st, pt].into_iter().all(|l| framed(l))
    {
        return Err(Cause::Framing("an opening list out of bounds".into()).into());
    }
    let root = pr.0.get(alg).ok_or(Cause::Family)?;

    // Each level's fold is a child of the next: the member's leaf in the
    // first list, then the Key Tree's root KR, AR, SR, at their fixed place
    // (child 0) in AT, ST and PT, and the last fold is the pinned root.
    let mut digest = leaf_digest(key.tmb().as_bytes(), key.hash_alg(), alg);
    for list in kt {
        if !list.contains(&digest) {
            return Err(Cause::Key.into());
        }
        digest = fold_list(alg, list);
    }
    for list in [at, st, pt] {
        if list.first() != Some(&digest) {
            return Err(Cause::Key.into());
        }
        digest = fold_list(alg, list);
    }
    if digest == root {
        Ok(())
    } else {
        Err(Cause::Key.into())
    }
}

/// `commit` is commit `index` of the log of `size` commits whose Principal
/// Root is `pr`, by `certificate` alone.
///
/// # Errors
///
/// As [`verify`](super::verify) for a `Member` claim pinned at `pr`.
pub fn verify_transaction_inclusion(
    pr: &PrincipalRoot,
    size: u64,
    index: u64,
    commit: &CommitWire,
    certificate: &Certificate,
) -> Result<(), ProofError> {
    let pin = Anchor::pin(Root {
        size,
        pr: pr.clone(),
    });
    let claim = Claim::Member {
        index,
        commit: commit.clone(),
    };
    super::verify(&pin, certificate, size, &claim)
}

impl<S: eml::Storage> Principal<S> {
    /// The opening of the key `tmb` in family `alg`, at the tip: read from
    /// the principal's stored trees, with nothing rebuilt.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownKey`] if the Key Tree holds no such thumbprint (a
    /// deleted key); a revoked key stays a leaf and has an opening.
    /// `Storage` if the principal does not hold its trees (it is not the
    /// tip of its store) or a record cannot be read.
    pub async fn key_opening(
        &mut self,
        tmb: &coz::Thumbprint,
        alg: HashAlg,
    ) -> crate::error::Result<KeyOpening> {
        let (trees, store) = self.tip_trees_and_store()?;
        let kt = trees
            .opening(
                store,
                Component::Key,
                &StateTrees::key_member(tmb.as_bytes()),
                alg,
            )
            .await?;
        let mut root_children = Vec::with_capacity(3);
        for component in [Component::Auth, Component::State, Component::Principal] {
            let mut levels = trees
                .opening(store, component, &StateTrees::ROLE_KEY, alg)
                .await?;
            root_children.push(levels.pop().ok_or(Error::EmptyMultihash)?);
        }
        let [at, st, pt]: [Vec<Vec<u8>>; 3] = root_children
            .try_into()
            .map_err(|_| Error::EmptyMultihash)?;
        Ok(KeyOpening {
            alg,
            kt,
            at,
            st,
            pt,
        })
    }
}
