//! Offline verification of evidence: proof, checkable by anyone from
//! signatures and the chain alone, that a principal forked.
//!
//! Nothing here asks to be believed. A served item names claims; this
//! module replays or re-verifies every one of them from keys the caller's
//! own replayed chain holds, so a serving peer can neither fabricate
//! evidence nor erase it (`arch-evidence-is-portable`).
//!
//! # Items
//!
//! Each item is self-describing, with a `kind` and the principal's `pg`.
//! The one kind is `principal-fork`: `{pg, height, pre, a, b}` where `a`
//! and `b` are commit bundles (SPEC 4.6.2), two distinct commits that both
//! verify against the principal's state at `pre`, the Principal Root after
//! commit `height - 1` (`null` at height 0). Checked by
//! [`verify_principal_fork`], which replays the commits from that state; no
//! server signature takes part, so it convicts no server
//! (`arch-principal-fork-evidence`).
//!
//! # Replay copy
//!
//! [`replay_chain`] replays commits onto a principal the way `peer.rs`
//! and `cyphr-storage` do; the core has no public replay entry point, so
//! this is a third copy of that rule. HA1 replaces all three with one core
//! function.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use cyphr::eml::MemoryStorage;
use cyphr::replay::{BundleId, CommitWire, WireBundle};
use cyphr::state::TaggedDigest;
use cyphr::{Principal, PrincipalGenesis, StateDigest as _};
use serde::Deserialize as _;
use serde_json::Value;

use crate::patch::PatchEntry;

/// The most coz blobs one served commit may carry; a bound on what an
/// untrusted item can make the verifier decode.
const MAX_COMMIT_BLOBS: usize = 1024;

/// Why an item is not evidence.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EvidenceFailure {
    /// The item is not the shape evidence has.
    #[error("malformed evidence item: {0}")]
    Malformed(std::borrow::Cow<'static, str>),
    /// The item is about another principal.
    #[error("the item is about another principal")]
    OtherPrincipal,
    /// The chain the caller holds is shorter than the item's height.
    #[error("the held chain has {have} commits but the item forks at {need}")]
    ChainTooShort {
        /// Commits the item needs.
        need: u64,
        /// Commits held.
        have: usize,
    },
    /// A commit of the held chain fails replay.
    #[error("held commit {commit} fails replay: {source}")]
    Replay {
        /// The commit's position.
        commit: usize,
        /// The core's refusal.
        source: cyphr::Error,
    },
    /// A held or served commit is not the shape a coz commit has.
    #[error("commit {commit} is malformed: {what}")]
    BadCommit {
        /// The commit's position (the item's height for a rival).
        commit: usize,
        /// What is wrong with it.
        what: &'static str,
    },
    /// The genesis the caller supplied does not derive the principal the
    /// item is about, so replaying from it proves nothing about that
    /// principal.
    #[error("the supplied genesis does not derive the principal")]
    GenesisMismatch,
    /// The held chain's root at the item's height is not the item's `pre`.
    #[error("the held chain's root at the fork is not the item's pre")]
    PreMismatch,
    /// A served commit does not verify from the state at `pre`.
    #[error("commit {which} does not verify at pre: {source}")]
    CommitRefused {
        /// `a` or `b`.
        which: &'static str,
        /// The core's refusal.
        source: cyphr::Error,
    },
    /// The two commits do not conflict.
    #[error("the two do not conflict: {0}")]
    NotConflicting(&'static str),
}

/// The kind tag of the one item shape evidence has.
const FORK_KIND: &str = "principal-fork";

/// An evidence item, as it travels (`principal-fork`) and as it is read,
/// not yet verified: two distinct commits both claimed to extend one state
/// of the principal.
///
/// One type for both directions: servers and verifiers that write an item
/// serialize this, and every reader decodes it with [`Self::parse`] or
/// `Deserialize`, so the writers cannot drift from the reader. Unknown
/// members are ignored, as everywhere on the wire.
#[derive(Debug, Clone)]
pub struct EvidenceItem {
    /// The principal's id.
    pub pg: PrincipalGenesis,
    /// The two commits and the position they contest.
    pub rivalry: Rivalry,
    /// When the serving peer first stored each side (`a`, `b`), in Unix
    /// seconds; absent from a writer that does not know them. Not a claim
    /// the verification rests on.
    pub seen: Option<[i64; 2]>,
}

/// Two commits that both extend the principal's state at one position.
#[derive(Debug, Clone)]
pub enum Rivalry {
    /// Two genesis commits: nothing precedes them.
    AtGenesis {
        /// The first commit's bundle.
        a: CommitWire,
        /// The second commit's bundle.
        b: CommitWire,
    },
    /// Two commits at `height` over the Principal Root `pre`.
    After {
        /// The position both commits take.
        height: NonZeroU64,
        /// The Principal Root both extend: the root after commit
        /// `height - 1`.
        pre: TaggedDigest,
        /// The first commit's bundle.
        a: CommitWire,
        /// The second commit's bundle.
        b: CommitWire,
    },
}

impl Rivalry {
    /// The rivalry at `height` over `pre`: `pre` is absent exactly at
    /// height 0.
    ///
    /// # Errors
    ///
    /// [`EvidenceFailure::Malformed`] when `pre` disagrees with `height`.
    pub fn at(
        height: u64,
        pre: Option<TaggedDigest>,
        a: CommitWire,
        b: CommitWire,
    ) -> Result<Self, EvidenceFailure> {
        match (NonZeroU64::new(height), pre) {
            (None, None) => Ok(Self::AtGenesis { a, b }),
            (Some(height), Some(pre)) => Ok(Self::After { height, pre, a, b }),
            _ => Err(EvidenceFailure::Malformed(
                "pre is null exactly at height 0".into(),
            )),
        }
    }

    /// The position both commits take.
    #[must_use]
    pub fn height(&self) -> u64 {
        match self {
            Self::AtGenesis { .. } => 0,
            Self::After { height, .. } => height.get(),
        }
    }

    /// The Principal Root both extend; `None` at height 0.
    #[must_use]
    pub fn pre(&self) -> Option<&TaggedDigest> {
        match self {
            Self::AtGenesis { .. } => None,
            Self::After { pre, .. } => Some(pre),
        }
    }

    /// The two commits, in the order the item names them.
    #[must_use]
    pub fn sides(&self) -> [&CommitWire; 2] {
        match self {
            Self::AtGenesis { a, b } | Self::After { a, b, .. } => [a, b],
        }
    }
}

/// An item as it is written.
#[derive(serde::Serialize)]
struct EvidenceOut<'a> {
    kind: &'static str,
    pg: &'a PrincipalGenesis,
    height: u64,
    pre: Option<&'a TaggedDigest>,
    a: &'a CommitWire,
    b: &'a CommitWire,
    #[serde(skip_serializing_if = "Option::is_none")]
    a_seen: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    b_seen: Option<i64>,
}

/// An item as it is first read: the members, each side still raw so a side
/// that is no commit is refused with the core error its replay names.
#[derive(serde::Deserialize)]
struct EvidenceIn {
    kind: String,
    pg: PrincipalGenesis,
    height: u64,
    #[serde(default)]
    pre: Option<TaggedDigest>,
    #[serde(default)]
    a: Value,
    #[serde(default)]
    b: Value,
    #[serde(default)]
    a_seen: Option<i64>,
    #[serde(default)]
    b_seen: Option<i64>,
}

impl serde::Serialize for EvidenceItem {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let [a, b] = self.rivalry.sides();
        EvidenceOut {
            kind: FORK_KIND,
            pg: &self.pg,
            height: self.rivalry.height(),
            pre: self.rivalry.pre(),
            a,
            b,
            a_seen: self.seen.map(|[a, _]| a),
            b_seen: self.seen.map(|[_, b]| b),
        }
        .serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for EvidenceItem {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        Self::try_from(EvidenceIn::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

impl TryFrom<EvidenceIn> for EvidenceItem {
    type Error = EvidenceFailure;

    fn try_from(wire: EvidenceIn) -> Result<Self, EvidenceFailure> {
        if wire.kind != FORK_KIND {
            return Err(EvidenceFailure::Malformed("unknown kind".into()));
        }
        let seen = match (wire.a_seen, wire.b_seen) {
            (Some(a), Some(b)) => Some([a, b]),
            (None, None) => None,
            _ => {
                return Err(EvidenceFailure::Malformed(
                    "a_seen and b_seen are stated together".into(),
                ));
            },
        };
        // The pairing of `pre` with `height` is checked before the sides are
        // decoded: an item that cannot be one is not worth decoding.
        if (wire.height == 0) != wire.pre.is_none() {
            return Err(EvidenceFailure::Malformed(
                "pre is null exactly at height 0".into(),
            ));
        }
        Ok(Self {
            pg: wire.pg,
            rivalry: Rivalry::at(
                wire.height,
                wire.pre,
                commit_blobs(&wire.a, "a")?,
                commit_blobs(&wire.b, "b")?,
            )?,
            seen,
        })
    }
}

impl EvidenceItem {
    /// A `principal-fork` item with no first-seen times, as a verifier
    /// states what it proved; `None` when `pre` disagrees with `height`.
    #[must_use]
    pub fn fork(
        pg: PrincipalGenesis,
        height: u64,
        pre: Option<TaggedDigest>,
        a: CommitWire,
        b: CommitWire,
    ) -> Option<Self> {
        Some(Self {
            pg,
            rivalry: Rivalry::at(height, pre, a, b).ok()?,
            seen: None,
        })
    }

    /// Parse a served item. Never panics on any input (fuzzed:
    /// `fuzz_evidence`).
    ///
    /// # Errors
    ///
    /// [`EvidenceFailure::Malformed`] for anything that is not an item.
    pub fn parse(item: &Value) -> Result<Self, EvidenceFailure> {
        // The refusal names the member at fault and the type it wanted.
        let wire = serde_path_to_error::deserialize::<_, EvidenceIn>(item).map_err(|e| {
            EvidenceFailure::Malformed(format!("{}: {}", e.path(), e.inner()).into())
        })?;
        Self::try_from(wire)
    }
}

/// One side of an item, as a commit: a side that is no commit is refused
/// with the core error its replay named (`which` is `a` or `b`).
fn commit_blobs(commit: &Value, which: &'static str) -> Result<CommitWire, EvidenceFailure> {
    if !commit.get("txs").is_some_and(Value::is_array) {
        return Err(EvidenceFailure::Malformed("commit has no txs array".into()));
    }
    let bundle = WireBundle::deserialize(commit)
        .map_err(|_| EvidenceFailure::Malformed("commit is not a bundle of coz objects".into()))?;
    if !bundle.actions.is_empty() {
        return Err(EvidenceFailure::Malformed(
            "commit carries data actions".into(),
        ));
    }
    let count = bundle.cozies().count();
    if count == 0 || count > MAX_COMMIT_BLOBS {
        return Err(EvidenceFailure::Malformed(
            "commit blob count out of range".into(),
        ));
    }
    CommitWire::try_from(bundle).map_err(|e| {
        use cyphr::replay::WireError;
        match e.error {
            WireError::Shape(shape) => EvidenceFailure::CommitRefused {
                which,
                source: shape.into(),
            },
            WireError::Protocol(source) | WireError::Header(source) => {
                EvidenceFailure::CommitRefused { which, source }
            },
            WireError::Rider => EvidenceFailure::Malformed("commit carries data actions".into()),
            WireError::NotJson
            | WireError::MissingPay
            | WireError::BadSig
            | WireError::KeyFields
            | WireError::Key(_)
            | WireError::Misplaced
            | WireError::EmptyTransaction
            | WireError::EmptyBundle
            | WireError::StrayKeys
            | WireError::MissingKey
            | WireError::CzdMismatch
            | WireError::CadMismatch
            | WireError::StrayKey { .. }
            | WireError::DuplicateKeyEntry { .. } => {
                EvidenceFailure::Malformed("commit is not a bundle of coz objects".into())
            },
        }
    })
}

/// What a verified principal fork proves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkProof {
    /// The principal's bare genesis identifier, as the item named it.
    pub pg: PrincipalGenesis,
    /// The position both commits take.
    pub height: u64,
    /// The Principal Root both extend; `None` at height 0.
    pub pre: Option<TaggedDigest>,
    /// The ids of the two commits, in the order the item named them.
    pub commits: [TaggedDigest; 2],
    /// The Principal Root each of the two commits reaches, in the same
    /// order.
    pub prs: [TaggedDigest; 2],
}

/// Replay `entries` onto `base` (a principal at its genesis state) and
/// return the result. The core verifies every signature, arrow and state
/// transition; nothing the entries say is trusted beyond that.
///
/// # Errors
///
/// [`EvidenceFailure::BadCommit`] or [`EvidenceFailure::Replay`] naming
/// the first commit that fails.
pub async fn replay_chain(
    mut base: Principal<MemoryStorage>,
    entries: &[PatchEntry],
) -> Result<Principal<MemoryStorage>, EvidenceFailure> {
    for (index, entry) in entries.iter().enumerate() {
        let bundle = entry
            .bundle
            .as_ref()
            .map_err(|_| EvidenceFailure::BadCommit {
                commit: index,
                what: "entry is undecodable",
            })?;
        replay_commit(&mut base, index, bundle).await?;
    }
    Ok(base)
}

/// Verify a `principal-fork` item against the chain the caller holds.
///
/// `pg` is the principal asked about (bare); `base` is that principal at
/// its genesis state and `entries` its commits as fetched (any peer's
/// `/patch`; they are replayed, not trusted). The check:
///
/// 1. the item names `pg`, and `base` derives it: its own PR names `pg` (a principal named by its
///    genesis key), or the genesis commit opens with `base`'s genesis key and, replayed from
///    `base`, establishes a PG naming `pg` (SPEC 5.1). At `height` 0 the genesis commits are the
///    two served rivals, and each must establish a PG naming `pg`;
/// 2. replaying the first `height` held commits reaches the item's `pre`;
/// 3. each of the two served commits, replayed from a copy of that state, verifies, so each is
///    signed by a key active at `pre`;
/// 4. they are different commits.
///
/// # Errors
///
/// An [`EvidenceFailure`] naming the first check that refused.
pub async fn verify_principal_fork(
    item: &Value,
    pg: &PrincipalGenesis,
    base: Principal<MemoryStorage>,
    entries: &[PatchEntry],
) -> Result<ForkProof, EvidenceFailure> {
    verify_item_reusing(&EvidenceItem::parse(item)?, pg, &base, entries, &mut None).await
}

/// [`verify_principal_fork`] over a prefix state the caller keeps: `state`
/// holds the replay of the first `height` commits, keyed by that height,
/// once an earlier call built it, so a second item at the same position
/// costs no second replay. Leave it `None` on the first call; it is filled
/// when the replay succeeds. A state of another height is rebuilt, never
/// trusted; the caller still keeps one `(base, entries)` per state.
pub(crate) async fn verify_item_reusing(
    item: &EvidenceItem,
    pg: &PrincipalGenesis,
    base: &Principal<MemoryStorage>,
    entries: &[PatchEntry],
    state: &mut Option<(u64, Principal<MemoryStorage>)>,
) -> Result<ForkProof, EvidenceFailure> {
    let item_pg = item.pg.clone();
    let height = item.rivalry.height();
    let pre = item.rivalry.pre().cloned();
    let [a, b] = item.rivalry.sides();
    if item_pg != *pg {
        return Err(EvidenceFailure::OtherPrincipal);
    }
    let prefix = usize::try_from(height)
        .ok()
        .and_then(|h| entries.get(..h))
        .ok_or(EvidenceFailure::ChainTooShort {
            need: height,
            have: entries.len(),
        })?;
    // The replay is only evidence about `pg` if it starts from the genesis
    // `pg` names. A principal is its genesis key (SPEC 5.1): one that names
    // itself by that key's PR derives `pg` from `base` alone; one named by
    // its PG derives it through its genesis commit, which must open with
    // `base`'s genesis key (a foreign genesis is refused here, not as a
    // replay failure) and establish that PG.
    let named_by_key = base.implicit_pg().is_ok_and(|g| g == *pg);
    let genesis_commit = match prefix.first() {
        Some(first) => Some(
            first
                .bundle
                .as_ref()
                .map_err(|_| EvidenceFailure::BadCommit {
                    commit: 0,
                    what: "undecodable blobs",
                })?,
        ),
        None => None,
    };
    if !named_by_key {
        let opened = match genesis_commit {
            Some(blobs) => opens_with(blobs, base.genesis_key()),
            None => opens_with(a, base.genesis_key()) && opens_with(b, base.genesis_key()),
        };
        if !opened {
            return Err(EvidenceFailure::GenesisMismatch);
        }
    }
    let state = match state {
        Some((built_at, built)) if *built_at == height => built,
        slot => {
            let from = base
                .fork()
                .await
                .map_err(|source| EvidenceFailure::Replay { commit: 0, source })?;
            &mut slot.insert((height, replay_chain(from, prefix).await?)).1
        },
    };
    if genesis_commit.is_some() && !named_by_key && !pg_names(state, pg) {
        return Err(EvidenceFailure::GenesisMismatch);
    }
    if pre.is_some() && tagged_pr(state).ok() != pre {
        return Err(EvidenceFailure::PreMismatch);
    }
    if a == b {
        return Err(EvidenceFailure::NotConflicting(
            "the two commits are identical",
        ));
    }
    let at = prefix.len();
    let branch = async |which,
                        blobs: &CommitWire|
           -> Result<
        (Principal<MemoryStorage>, (TaggedDigest, TaggedDigest)),
        EvidenceFailure,
    > {
        let mut copy = state
            .fork()
            .await
            .map_err(|source| EvidenceFailure::Replay { commit: at, source })?;
        let replayed = match replay_commit(&mut copy, at, blobs).await {
            Ok(replayed) => replayed,
            Err(EvidenceFailure::Replay { source, .. }) => {
                return Err(EvidenceFailure::CommitRefused { which, source });
            },
            Err(other) => return Err(other),
        };
        Ok((copy, formed(&replayed, at)?))
    };
    let (ca, cb) = (branch("a", a).await?, branch("b", b).await?);
    if prefix.is_empty() && !(pg_names(&ca.0, pg) && pg_names(&cb.0, pg)) {
        return Err(EvidenceFailure::GenesisMismatch);
    }
    let ((ida, pra), (idb, prb)) = (ca.1, cb.1);
    if ida == idb {
        return Err(EvidenceFailure::NotConflicting(
            "the two commits have one id",
        ));
    }
    Ok(ForkProof {
        pg: item_pg,
        height,
        pre,
        commits: [ida, idb],
        prs: [pra, prb],
    })
}

/// A commit proved to extend a rival branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    /// Its position.
    pub height: u64,
    /// Its bundle.
    pub bundle: CommitWire,
    /// Its commit id.
    pub id: TaggedDigest,
    /// The id of the commit it extends: a fork's rival, or an extension.
    pub parent: TaggedDigest,
    /// The Principal Root of the commit it extends.
    pub pre: TaggedDigest,
    /// The Principal Root it reaches.
    pub pr: TaggedDigest,
}

/// What a holder's chain proves of a set of served `principal-fork` items.
#[derive(Debug, Default)]
pub struct ItemSet {
    /// Each fork at a position of the chain, with its rival's bundle (the
    /// item's commit that is not the chain's).
    pub forks: Vec<(ForkProof, CommitWire)>,
    /// Each commit that extends a rival branch, in position order.
    pub extensions: Vec<Extension>,
    /// Why each other item was refused.
    pub rejected: Vec<EvidenceFailure>,
}

/// Verify a peer's `principal-fork` items against a holder's chain
/// (`entries` replayed from `base`; `chain_ids` the chain's commit ids by
/// position).
///
/// An item whose `pre` is on the chain is a fork
/// ([`verify_principal_fork`]). One whose `pre` is off it is
/// tried as a commit extending a rival branch: each proved rival's state is
/// replayed once, items are taken in position order and matched by
/// (position below, `pre`) to the one branch tip they can extend, and the
/// item's commit that applies there becomes that branch's next tip. Each
/// item is verified at most once, from its parent's state, so the result
/// is the same for any order or repetition of the items, and an item whose
/// parent is not proved (a broken link, a `pre` from later in a branch) is
/// refused.
pub async fn verify_fork_items(
    items: &[&Value],
    pg: &PrincipalGenesis,
    base: &Principal<MemoryStorage>,
    entries: &[PatchEntry],
    chain_ids: &[Option<TaggedDigest>],
) -> ItemSet {
    let mut set = ItemSet::default();
    let fork_of = async |p: &Principal<MemoryStorage>, at: usize| {
        p.fork()
            .await
            .map_err(|source| EvidenceFailure::Replay { commit: at, source })
    };
    // Every item is checked by the one verifier fork location uses
    // ([`verify_item_reusing`]), over one prefix state, so items
    // at one position replay the prefix once.
    let mut prefix_state = None;
    let mut off_chain = Vec::new();
    for item in items {
        let item = match EvidenceItem::parse(item) {
            Ok(item) => item,
            Err(failure) => {
                set.rejected.push(failure);
                continue;
            },
        };
        let verified = async {
            let proof = verify_item_reusing(&item, pg, base, entries, &mut prefix_state).await?;
            // The rival is the commit `rival_id` names; its bundle is the
            // item side at that position, so bundle, id and PR agree.
            let at = rival_id(&proof, chain_ids)
                .and_then(|id| proof.commits.iter().position(|c| *c == id))
                .ok_or(EvidenceFailure::NotConflicting("no rival commit"))?;
            let rival = item.rivalry.sides()[at].clone();
            Ok::<_, EvidenceFailure>((proof, rival))
        }
        .await;
        match verified {
            Ok(fork) => {
                if !set.forks.iter().any(|(p, _)| p == &fork.0) {
                    set.forks.push(fork);
                }
            },
            Err(EvidenceFailure::PreMismatch) => off_chain.push(item),
            Err(failure) => set.rejected.push(failure),
        }
    }

    // Each branch tip, by the position a commit extending it takes and its
    // PR: its state and commit id.
    let mut tips: BTreeMap<(usize, TaggedDigest), (Principal<MemoryStorage>, TaggedDigest)> =
        BTreeMap::new();
    for (proof, rival) in &set.forks {
        let height = usize::try_from(proof.height).unwrap_or(usize::MAX);
        let Some(prefix) = entries.get(..height) else {
            continue;
        };
        let mut line = prefix.to_vec();
        line.push(PatchEntry {
            sequence: proof.height,
            bundle: Ok(rival.clone()),
        });
        let Ok(base) = fork_of(base, 0).await else {
            continue;
        };
        let Ok(state) = replay_chain(base, &line).await else {
            continue;
        };
        let (Ok(pr), Some(id)) = (tagged_pr(&state), rival_id(proof, chain_ids)) else {
            continue;
        };
        tips.insert((height.saturating_add(1), pr), (state, id));
    }

    let mut pending: Vec<(usize, TaggedDigest, EvidenceItem)> = Vec::new();
    for item in off_chain {
        let height = usize::try_from(item.rivalry.height()).unwrap_or(usize::MAX);
        // Off the chain at height 0 is impossible: a genesis item names no
        // `pre` to be off.
        match item.rivalry.pre().cloned() {
            Some(pre) => pending.push((height, pre, item)),
            None => set.rejected.push(EvidenceFailure::PreMismatch),
        }
    }
    pending.sort_by_key(|(height, ..)| *height);
    for (height, pre, item) in pending {
        let Some((state, parent)) = tips.get(&(height, pre.clone())) else {
            set.rejected.push(EvidenceFailure::PreMismatch);
            continue;
        };
        let parent = parent.clone();
        match extend(&item, state, height).await {
            Ok(applied) => {
                for (bundle, id, next) in applied {
                    let Ok(pr) = tagged_pr(&next) else {
                        continue;
                    };
                    if !set.extensions.iter().any(|e| e.id == id) {
                        set.extensions.push(Extension {
                            height: height as u64,
                            bundle,
                            id: id.clone(),
                            parent: parent.clone(),
                            pre: pre.clone(),
                            pr: pr.clone(),
                        });
                    }
                    tips.insert((height.saturating_add(1), pr), (next, id));
                }
            },
            Err(failure) => set.rejected.push(failure),
        }
    }
    set
}

impl ForkProof {
    /// The id and Principal Root of the proved fork's rival: its commit
    /// that is not the chain's.
    pub(crate) fn rival(
        &self,
        chain_ids: &[Option<TaggedDigest>],
    ) -> Option<(TaggedDigest, TaggedDigest)> {
        let id = rival_id(self, chain_ids)?;
        let at = self.commits.iter().position(|c| *c == id)?;
        Some((id, self.prs[at].clone()))
    }
}

/// The id of a proved fork's rival: its commit that is not the chain's.
fn rival_id(proof: &ForkProof, chain_ids: &[Option<TaggedDigest>]) -> Option<TaggedDigest> {
    let height = usize::try_from(proof.height).ok()?;
    let mine = chain_ids.get(height).cloned().flatten();
    proof
        .commits
        .iter()
        .find(|c| Some(*c) != mine.as_ref())
        .cloned()
}

/// Each of the item's commits that applies on `state` (the branch tip
/// below it), with its id and the state after it: both, when the serving
/// peer retained two extensions of one rival commit.
async fn extend(
    item: &EvidenceItem,
    state: &Principal<MemoryStorage>,
    height: usize,
) -> Result<Vec<(CommitWire, TaggedDigest, Principal<MemoryStorage>)>, EvidenceFailure> {
    let [a, b] = item.rivalry.sides();
    let mut applied = Vec::new();
    for blobs in [b, a] {
        let mut copy = state
            .fork()
            .await
            .map_err(|source| EvidenceFailure::Replay {
                commit: height,
                source,
            })?;
        let Ok(replayed) = replay_commit(&mut copy, height, blobs).await else {
            continue;
        };
        let (id, _) = formed(&replayed, height)?;
        applied.push((blobs.clone(), id, copy));
    }
    if applied.is_empty() {
        return Err(EvidenceFailure::BadCommit {
            commit: height,
            what: "neither commit extends the rival branch",
        });
    }
    Ok(applied)
}

/// Whether `principal` has a PG naming `pg` in any of its algorithms.
pub(crate) fn pg_names(principal: &Principal<MemoryStorage>, pg: &PrincipalGenesis) -> bool {
    use cyphr::StateDigest as _;
    principal
        .pg()
        .is_some_and(|g| g.as_multihash().matches(pg.as_multihash()))
}

/// Whether the commit `bundle` opens with a coz signed by `genesis_key` (a
/// genesis commit opens with its genesis key's own `key/create`, SPEC 5.1).
fn opens_with(bundle: &CommitWire, genesis_key: &str) -> bool {
    bundle
        .decoded()
        .genesis()
        .is_some_and(|g| g.opener.to_b64() == genesis_key)
}

/// The commit id and Principal Root a replayed bundle reached, from the
/// replay's own result: a bundle that formed no commit (action-only) binds
/// no `pre` and is no side of a fork nor an extension.
fn formed(replayed: &BundleId, at: usize) -> Result<(TaggedDigest, TaggedDigest), EvidenceFailure> {
    let tr = replayed.tr.as_ref().ok_or(EvidenceFailure::BadCommit {
        commit: at,
        what: "no commit formed",
    })?;
    let tagged = |m: &cyphr::MultihashDigest| {
        m.tagged_first()
            .map_err(|source| EvidenceFailure::Replay { commit: at, source })
    };
    Ok((tagged(&tr.0)?, tagged(replayed.pr.as_multihash())?))
}

/// The Principal Root of `principal`, in the first hash family it holds.
pub(crate) fn tagged_pr<S: cyphr::eml::Storage>(
    principal: &Principal<S>,
) -> Result<TaggedDigest, cyphr::Error> {
    principal.pr().as_multihash().tagged_first()
}

/// Replay one entry's bundle onto `principal` through the core's one
/// replay entry point, as [`PeerChain`](crate::PeerChain) does.
async fn replay_commit(
    principal: &mut Principal<MemoryStorage>,
    commit: usize,
    bundle: &CommitWire,
) -> Result<BundleId, EvidenceFailure> {
    crate::peer::replay_entry(principal, bundle)
        .await
        .map_err(|refusal| match refusal {
            crate::peer::EntryRefusal::Malformed(what) => {
                EvidenceFailure::BadCommit { commit, what }
            },
            crate::peer::EntryRefusal::Replay(source) => EvidenceFailure::Replay { commit, source },
        })
}
