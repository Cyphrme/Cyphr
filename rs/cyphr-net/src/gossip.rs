//! Signed gossip: the pull step over pinned peers, and the record it fills.
//!
//! Pinning ([`pin`]) and the pull step ([`pull`]) are one module because
//! they are one rule: a peer's own statements count only as the principal it
//! was pinned as signed them.
//!
//! # The pull step
//!
//! A peer here is a mirror of principal-signed objects, never a source of
//! truth, and a pinned one ([`crate::gossip`]). [`pull`] reads three things
//! from each chosen peer over its [`Connector`](crate::Connector): the heads it states
//! (`/tip`), the patch from the verifier's own tip (`/patch`), and the naked
//! revokes of the keys the verifier's record holds (`/revoked`). The
//! peer's own statements (its heads, and the tip a patch attests) count
//! only when the principal it was pinned as signed them; an answer that
//! does not verify refuses that peer for the round. Everything else is
//! replayed by the core from the verifier's own [`Record`], so what a peer
//! says changes the verdict only through commits and revokes whose
//! signatures verify:
//!
//! - **prefix-consistent**: the record becomes the longest verified chain;
//! - **two commits over one `pre`**: a [`ForkFinding`] naming both (SPEC 15.8). The record keeps
//!   the chain it held; a fork is evidence, never a merge (I2);
//! - **a verified naked revoke**: the key is inactive in the record from then on (SPEC 6.4);
//! - **a lower tip**: the peer is behind. The record never regresses.
//!
//! The anchor is the verifier's own and out of band: the genesis key, or
//! the genesis commit id ([`Anchor`]). A PG alone is not an anchor, because
//! one key set under different openers derives one PG from different
//! genesis commits, so the PG cannot tell the anchored chain from another
//! opener's.
//!
//! Peer heads are signed hints that decide what to fetch, never what to
//! believe: a head is compared with the commit ids the verifier already
//! replayed, and anything it names that the verifier does not hold is
//! fetched and replayed or ignored. A signed tip that names a commit the
//! peer's own served chain does not hold is refused.
//!
//! # Pinning
//!
//! A peer is named by its URL ([`PeerAddr`]) and pinned on first use
//! ([`pin`]): the node asks the peer's `/server` for the principal it is,
//! checks the answer is a statement signed by a key of that principal's own
//! chain, and records the principal's genesis. From then on the same URL
//! must answer as the same principal; another one is a loud error
//! ([`PinError::IdentityChanged`]) and is never re-pinned. The pin is the
//! genesis, not a key, so a rotation of the signing key changes nothing.
//!
//! A [`Peer`] exists only as the result of [`pin`], and an [`Attested`]
//! claim only as the result of a statement the pinned principal signed, so
//! no verdict can rest on a peer's unsigned word.

mod bundle;
mod fork;
mod heads;
mod pin;
mod pull;
mod record;
mod revokes;
mod verdict;

pub use bundle::{BUNDLE_PEER, import_bundle};
pub use fork::branch_bundles;
pub(crate) use fork::{fork_items, reload};
pub(crate) use heads::peer_locates;
pub use heads::{PeerHeads, peer_heads, peer_patch};
pub use pin::{
    ChallengeStore, Peer, PeerAddr, PinError, Pinned, PinnedPeer, VerifierStore, pin,
};
pub use pull::{pull, pull_with};
pub use record::{Anchor, ChainSource, DEFAULT_PATCH_CAP, Record, RecordTip, opener_of};
pub use revokes::{fetch_resyncs, fetch_revoked, verified_revokes};
pub use verdict::{
    Asserted, BranchLine, ForkFinding, PeerOutcome, PeerStanding, PullReport, RevokedKey,
    branch_lines,
};

/// A claim a peer's pinned principal signed: who signed it, the `now` the
/// signer stated, and the value.
///
/// It can be built only by a verified fetch inside this crate. Built
/// outside it, a literal does not compile:
///
/// ```compile_fail
/// use cyphr_net::gossip::Attested;
/// fn forge(by: coz::Thumbprint) -> Attested<u8> {
///     Attested { by, now: None, value: 7 }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Attested<T> {
    /// The thumbprint of the key that signed the statement.
    pub by: coz::Thumbprint,
    /// The statement's signed `now`, when it states one.
    pub now: Option<i64>,
    /// The claim.
    pub value: T,
}

impl<T> Attested<T> {
    pub(crate) fn new(by: coz::Thumbprint, now: Option<i64>, value: T) -> Self {
        Self { by, now, value }
    }
}
