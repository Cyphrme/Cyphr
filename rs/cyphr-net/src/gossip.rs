//! Signed gossip: the pull step over pinned peers, and the record it fills.
//!
//! Pinning ([`pin`]) and the pull step ([`pull`]) are one rule: a peer's own
//! statements count only as the principal it was pinned as signed them. A
//! peer is a pinned mirror of principal-signed objects, never a source of
//! truth. [`pull`] reads, over each chosen peer's
//! [`Connector`](crate::Connector), the heads it states (`/tip`), the patch
//! from the verifier's own tip (`/patch`) and the naked revokes of keys the
//! record holds (`/revoked`). An answer that does not verify refuses that
//! peer for the round; everything else is replayed by the core from the
//! verifier's own [`Record`], so a peer changes the verdict only through
//! commits and revokes whose signatures verify. The record becomes the
//! longest verified chain; two commits over one `pre` are a [`ForkFinding`]
//! kept as evidence, never merged (SPEC 15.8, I2); a verified naked revoke
//! deactivates the key (SPEC 6.4); a lower tip is a peer behind, and the
//! record never regresses.
//!
//! The anchor is the verifier's own and out of band ([`Anchor`]): the genesis
//! key or genesis commit id, never a PG alone, because one key set under
//! different openers derives one PG from different genesis commits. Heads
//! are signed hints about what to fetch, never what to believe. A [`Peer`]
//! exists only as the result of [`pin`], which asks `/server` for the
//! principal, checks a statement signed by a key of that principal's own
//! chain and records its genesis; the URL must then answer as the same
//! principal ([`PinError::IdentityChanged`] is loud and never re-pinned). The
//! pin is the genesis, not a key, so a signing-key rotation changes nothing.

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
pub use pin::{ChallengeStore, Peer, PeerAddr, PinError, Pinned, PinnedPeer, VerifierStore, pin};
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
