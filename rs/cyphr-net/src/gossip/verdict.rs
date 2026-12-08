//! What a pull reports: each peer's standing, the forks and revokes found, and the branches kept.

use coz::Thumbprint;
use cyphr::fork::Held as HeldCommit;
use cyphr::replay::CommitWire;
use cyphr::revoke::RevokeFailure;
use serde_json::Value;

use super::Attested;
use super::fork::*;
use super::heads::*;
use crate::evidence::EvidenceFailure;
use crate::patch::PatchFailure;
use crate::peer::PeerFailure;

/// Where one peer stands against the verifier's record.
#[derive(Debug)]
#[non_exhaustive]
pub enum PeerStanding {
    /// The peer's tip is the record's.
    Current,
    /// The peer was ahead; its `added` commits replayed and now extend the
    /// record.
    Extended {
        /// Commits added to the record.
        added: usize,
    },
    /// The peer's tip is an earlier commit of the record: the peer is
    /// behind (stale), and the record did not change.
    Behind {
        /// Commits the peer holds.
        peer_commits: usize,
    },
    /// The peer's chain diverges from the record's; the [`ForkFinding`] is
    /// in [`PullReport::forks`].
    Forked,
    /// The peer could not be used; nothing it served changed the record.
    Failed(PeerFailure),
}

/// What one peer did, beyond its standing.
#[derive(Debug)]
pub struct PeerOutcome {
    /// The peer's URL, as it was pinned.
    pub peer: String,
    /// Where it stands.
    pub standing: PeerStanding,
    /// What the pinned principal signed about the peer's heads this round:
    /// the one claim of the peer's own that the verdict reads. `None` when
    /// no signed answer was taken.
    pub head: Option<Attested<PeerHeads>>,
    /// Evidence items it served that did not verify.
    pub rejected_evidence: Vec<EvidenceFailure>,
    /// Naked revokes it served that did not verify.
    pub rejected_revokes: Vec<RevokeFailure>,
    /// Why its naked revokes could not be fetched, if they could not.
    pub revoke_fetch: Option<PatchFailure>,
}

/// Two commits over one `pre`: the principal forked (SPEC 15.8). The state
/// is `Error` until a commit on one branch, or a resync, resolves it.
#[derive(Debug, Clone)]
pub struct ForkFinding {
    /// The commit position both commits take.
    pub height: usize,
    /// The Principal Root both extend; `None` at height 0.
    pub pre: Option<String>,
    /// The ids of the two commits.
    pub commits: [String; 2],
    /// The commit that is not the record's, for a holder that keeps
    /// branches. It verified against the record's chain at `pre`.
    pub rival: CommitWire,
}

/// A key a verified naked revoke made inactive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedKey {
    /// The revoked key.
    pub tmb: Thumbprint,
    /// The revocation time the revoke declared. Informational: the key's
    /// cutoff is the receiver's own clock, not this (SPEC 14.12).
    pub rvk: i64,
    /// The first peer that served the revoke.
    pub peer: String,
    /// The verified envelope (`{pay, sig, keys}`), for a holder that keeps
    /// revokes and serves them on.
    pub envelope: Value,
}

/// The classification one [`pull`](super::pull::pull) reached.
#[derive(Debug, Default)]
pub struct PullReport {
    /// Each peer, in the order given.
    pub peers: Vec<PeerOutcome>,
    /// The forks found. Non-empty means the principal is in `Error`.
    pub forks: Vec<ForkFinding>,
    /// The keys newly made inactive by verified naked revokes.
    pub revoked: Vec<RevokedKey>,
    /// Commits a peer serves as evidence that extend a fork's rival,
    /// each verified on the rival's branch, lowest first per branch.
    pub extensions: Vec<CommitWire>,
    /// The commits the pull verified off the record's chain: each fork's
    /// rival and the commits past it, as the protocol's fork rule reads
    /// them ([`cyphr::fork::assessment`]).
    pub branches: Vec<HeldCommit>,
}

/// A rival branch a pull verified, with the commits that extend it: what a
/// holder replays over the chain below `height` to read a signer on it.
#[derive(Debug, Clone)]
pub struct BranchLine {
    /// The commit position the branch's first commit takes.
    pub height: usize,
    /// The branch's commits, lowest first.
    pub bundles: Vec<CommitWire>,
}

/// What [`Record::asserted`](super::record::Record::asserted) made of a set of resync proofs.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Asserted {
    /// The proofs that speak, each as the fork rule reads it (the asserted
    /// PR and the thumbprint that signed it) with the `{pay, sig}` it
    /// arrived in.
    pub proofs: Vec<(cyphr::fork::Asserted, serde_json::Value)>,
    /// The proofs that name a kept branch commit this holder could not
    /// check the signer of: judged again when its line is at hand.
    pub unplaced: Vec<serde_json::Value>,
}

/// The branches `report` verified, each with the commits that extend it,
/// paired with the position they part from the chain at.
#[must_use]
pub fn branch_lines(report: &PullReport) -> Vec<BranchLine> {
    rivals_with_their_extensions(report)
        .into_iter()
        .zip(&report.forks)
        .map(|(bundles, fork)| BranchLine {
            height: fork.height,
            bundles,
        })
        .collect()
}

impl ForkFinding {
    pub(super) fn same_fork(&self, other: &Self) -> bool {
        let sorted = |f: &Self| {
            let mut c = f.commits.clone();
            c.sort();
            c
        };
        self.height == other.height && sorted(self) == sorted(other)
    }
}
