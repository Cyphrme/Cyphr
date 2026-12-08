//! Commits as the fork rule reads them, built by name, for tests that lay
//! out a tree of commits and read the verdict back.

use coz::Thumbprint;
use cyphr::HashAlg;
use cyphr::fork::{Authorship, Held, Parent, Via};
use cyphr::state::TaggedDigest;

/// The digest a label stands for: the label's bytes, zero-padded to 32, as a
/// SHA-256 digest. One label is one digest wherever it is used, and the
/// digest's spelling is what the fork rule sorts and prints.
///
/// # Panics
///
/// On a label over 32 bytes.
#[must_use]
pub fn digest(label: &str) -> TaggedDigest {
    let mut bytes = [0u8; 32];
    assert!(label.len() <= 32, "a label is at most 32 bytes: {label}");
    bytes[..label.len()].copy_from_slice(label.as_bytes());
    TaggedDigest::new(HashAlg::Sha256, bytes.to_vec()).expect("a SHA-256 digest is 32 bytes")
}

/// The thumbprint a label stands for, as [`digest`] stands for a digest.
///
/// # Panics
///
/// On a label over 32 bytes.
pub fn tmb(label: &str) -> Thumbprint {
    Thumbprint::from_bytes(digest(label).as_bytes().to_vec())
}

/// The commit `id` at `position`, over `pre` (`None`: genesis), whose
/// Principal Root is `pr`; the strings are labels ([`digest`]).
///
/// # Panics
///
/// On a commit no commit can be (see [`Held::new`]).
#[must_use]
pub fn held(
    position: u64,
    id: &str,
    pre: Option<&str>,
    pr: &str,
    signers: Vec<Thumbprint>,
    introduced: Vec<Thumbprint>,
    via: Via,
) -> Held {
    let parent = pre.map_or(Parent::Genesis, |pre| Parent::After(digest(pre)));
    let authorship = Authorship::from_parts(signers, introduced, via).expect("a signed commit");
    Held::new(position, digest(id), parent, digest(pr), authorship).expect("a commit")
}

/// `commit` with other signers and introduced keys: the same commit
/// authored differently, for tests that vary who signed it.
///
/// # Panics
///
/// On no signers.
#[must_use]
pub fn reauthored(
    commit: &Held,
    signers: Vec<Thumbprint>,
    introduced: Vec<Thumbprint>,
    via: Via,
) -> Held {
    let authorship = Authorship::from_parts(signers, introduced, via).expect("a signed commit");
    Held::new(
        commit.position(),
        commit.id().clone(),
        commit.parent().clone(),
        commit.pr().clone(),
        authorship,
    )
    .expect("the same commit")
}
