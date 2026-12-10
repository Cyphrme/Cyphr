//! The members of the `/patch` and `/tip` answers that a server writes and
//! a client reads: one type for each, so the writer cannot drift from the
//! reader (`docs/specs/http-envelope.md`).
//!
//! Unknown members are ignored on every read: an application may carry its
//! own, and a member nothing here names cannot hurt a reader that does not
//! use it. A reader that must tell a defective entry from a defective body
//! decodes the entries itself ([`ForkPatch`] is generic over what an entry
//! is read as).

use cyphr::PrincipalGenesis;
use cyphr::fork::ForkPoint;
use cyphr::replay::CommitWire;
use cyphr::state::TaggedDigest;
use serde::{Deserialize, Serialize};

/// One commit of a served chain: its identity and its bundle in the push
/// wire form (`txs`, `keys`), flattened beside them.
#[derive(Debug, Clone, Serialize)]
pub struct ServedCommit {
    /// The commit's id.
    pub commit_id: TaggedDigest,
    /// The commit's chain position.
    pub sequence: u64,
    /// The commit's Principal Root.
    pub pr: TaggedDigest,
    /// The commit's bundle, grouped by transaction as accepted.
    #[serde(flatten)]
    pub bundle: CommitWire,
}

/// One action-only bundle (SPEC 4.8.1) of a patch: the coz objects as
/// received.
#[derive(Debug, Clone, Serialize)]
pub struct ServedActions {
    /// The coz objects (SPEC 4.6.2).
    #[serde(serialize_with = "cyphr::replay::coz_list::serialize")]
    pub blobs: Vec<Vec<u8>>,
}

/// One branch of an Error principal: the commits from the fork point to
/// its head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Branch<E> {
    /// The branch's head commit id.
    pub head: TaggedDigest,
    /// Whether this is the head of the chain the serving peer's index
    /// serves, as `/branches` marks it: the chain `/evidence` items are
    /// stated against.
    #[serde(default)]
    pub canonical: bool,
    /// The branch's commits, lowest first.
    pub entries: Vec<E>,
}

/// Why a fork's branches are no [`ForkPatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ForkPatchError {
    /// An Error patch marks no branch canonical.
    #[error("an Error patch marks no canonical branch")]
    NoCanonical,
    /// An Error patch marks more than one branch canonical.
    #[error("an Error patch marks more than one canonical branch")]
    SecondCanonical,
}

/// An Error peer's patch beyond the common chain (SPEC 15.7.1): where the
/// branches part, and each branch, exactly one of them canonical.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkPatch<E> {
    fork_point: ForkPoint,
    /// In wire order, which is the serving peer's and is kept.
    branches: Vec<Branch<E>>,
    /// The position in `branches` of the one canonical branch.
    canonical: usize,
}

impl<E> ForkPatch<E> {
    /// The fork of `branches` parting at `fork_point`.
    ///
    /// # Errors
    ///
    /// [`ForkPatchError`] unless exactly one branch is marked canonical.
    pub fn new(fork_point: ForkPoint, branches: Vec<Branch<E>>) -> Result<Self, ForkPatchError> {
        let mut marked = branches
            .iter()
            .enumerate()
            .filter(|(_, b)| b.canonical)
            .map(|(at, _)| at);
        let canonical = marked.next().ok_or(ForkPatchError::NoCanonical)?;
        if marked.next().is_some() {
            return Err(ForkPatchError::SecondCanonical);
        }
        Ok(Self {
            fork_point,
            branches,
            canonical,
        })
    }

    /// Where the branches part.
    #[must_use]
    pub fn fork_point(&self) -> &ForkPoint {
        &self.fork_point
    }

    /// Every branch, in the order the peer served them.
    #[must_use]
    pub fn branches(&self) -> &[Branch<E>] {
        &self.branches
    }

    /// The branch the peer marks canonical.
    #[must_use]
    pub fn canonical(&self) -> &Branch<E> {
        &self.branches[self.canonical]
    }

    /// The same fork with each entry read as `f` reads it.
    #[must_use]
    pub fn map<T>(self, mut f: impl FnMut(E) -> T) -> ForkPatch<T> {
        ForkPatch {
            fork_point: self.fork_point,
            canonical: self.canonical,
            branches: self
                .branches
                .into_iter()
                .map(|b| Branch {
                    head: b.head,
                    canonical: b.canonical,
                    entries: b.entries.into_iter().map(&mut f).collect(),
                })
                .collect(),
        }
    }
}

/// The payload of a `/patch` answer. A server writes it of
/// [`ServedCommit`]s and [`ServedActions`]; a client reads it of whatever
/// each entry and action is read as (the raw members, to decode one by one
/// so a defective entry is reported by position and hides no other).
#[derive(Debug, Clone)]
pub struct PatchBody<E = ServedCommit, A = ServedActions> {
    /// The principal the chain is of: always stated by a server, ignored by
    /// a reader (the signed statement and the request name the principal),
    /// and so optional there.
    pub pg: Option<PrincipalGenesis>,
    /// The commits served, lowest first; while the principal is in Error,
    /// those below the fork point.
    pub entries: Vec<E>,
    /// Every action-only bundle held: actions hold no chain position, so
    /// they are served whatever range the commits cover.
    pub actions: Vec<A>,
    /// While the principal is in Error: where the branches part and each
    /// branch to its head. Absent while Active.
    pub fork: Option<ForkPatch<E>>,
}

#[derive(Serialize)]
struct PatchOut<'a, E, A> {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "principal_id")]
    pg: Option<&'a PrincipalGenesis>,
    entries: &'a [E],
    actions: &'a [A],
    #[serde(skip_serializing_if = "Option::is_none")]
    fork_point: Option<&'a ForkPoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    branches: Option<&'a [Branch<E>]>,
}

impl<E: Serialize, A: Serialize> Serialize for PatchBody<E, A> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        PatchOut {
            pg: self.pg.as_ref(),
            entries: &self.entries,
            actions: &self.actions,
            fork_point: self.fork.as_ref().map(ForkPatch::fork_point),
            branches: self.fork.as_ref().map(ForkPatch::branches),
        }
        .serialize(serializer)
    }
}

#[derive(Deserialize)]
struct PatchIn<E, A> {
    #[serde(default)]
    #[serde(rename = "principal_id")]
    pg: Option<PrincipalGenesis>,
    entries: Vec<E>,
    #[serde(default = "Vec::new")]
    actions: Vec<A>,
    #[serde(default)]
    fork_point: Option<ForkPoint>,
    #[serde(default = "Option::default")]
    branches: Option<Vec<Branch<E>>>,
}

impl<'de, E: Deserialize<'de>, A: Deserialize<'de>> Deserialize<'de> for PatchBody<E, A> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let wire = PatchIn::<E, A>::deserialize(deserializer)?;
        let fork = match (wire.fork_point, wire.branches) {
            (None, None) => None,
            (Some(point), Some(branches)) => {
                Some(ForkPatch::new(point, branches).map_err(D::Error::custom)?)
            },
            (Some(_), None) => return Err(D::Error::custom("fork_point without branches")),
            (None, Some(_)) => return Err(D::Error::custom("fork_point: missing")),
        };
        Ok(Self {
            pg: wire.pg,
            entries: wire.entries,
            actions: wire.actions,
            fork,
        })
    }
}

/// One head an Error `/tip` or a held statement names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldHead {
    /// The head commit's id.
    pub commit_id: TaggedDigest,
    /// The head's chain position.
    pub sequence: u64,
    /// When the server first stored the commit (Unix seconds), as it
    /// states; absent from a statement that does not.
    #[serde(default)]
    pub held_since: Option<i64>,
}
