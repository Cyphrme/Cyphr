//! Fork resolution (SPEC 15.5-15.8): the one rule every holder of a
//! principal's commits applies, as a pure function of the commits held.
//!
//! A storage engine, a verifier and a relying party each hold some set of
//! a principal's commits; this module is where they all read the same
//! answer from them.

use std::collections::{BTreeSet, HashMap, HashSet};

use coz::Thumbprint;

use crate::key::Key;
use crate::state::TaggedDigest;

/// A principal's consensus state (SPEC 15.5), as far as forks decide it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum Consensus {
    /// No unresolved fork.
    Active,
    /// An unresolved fork: nothing that leaves it standing is admitted.
    Error,
}

/// A principal's forks as the protocol reads them (SPEC 15.5-15.8), from
/// the commits a holder keeps: the one rule every holder applies, whether
/// it admits a commit or renders a verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    /// Error while the walk cannot choose between the branches at a fork.
    pub consensus: Consensus,
    /// The heads, sorted: the leaf the walk ends at while Active; in Error,
    /// the leaves at or above the contest the walk cannot pass, whatever
    /// their heights.
    pub heads: Vec<String>,
    /// Every position where two or more held commits share a `pre`, in
    /// position order.
    pub forks: Vec<Contest>,
    /// Where the branches part: `Some` exactly in Error.
    pub fork_point: Option<ForkPoint>,
}

/// Where the branches part: the first position the walk cannot choose a
/// commit at, and the Principal Root every branch shares there (SPEC
/// 15.7.1: commits over the same `pre`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ForkPoint {
    /// The commit position the branches first differ at; the common chain
    /// is the commits below it.
    pub height: u64,
    /// The common chain's Principal Root; `None` at position 0.
    pub pre: Option<TaggedDigest>,
}

/// Two or more held commits over one `pre`, and how the protocol reads
/// them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contest {
    /// The commit position they take.
    pub sequence: u64,
    /// The Principal Root they share; `None` at sequence 0.
    pub pre: Option<String>,
    /// Their commit ids, sorted.
    pub commits: Vec<String>,
    /// The commit the fork rule's walk follows here; `None` where the walk
    /// stops, or follows none of them.
    pub kept: Option<String>,
    /// The key that settled it: the first signer of the walked commit
    /// extending the kept one. `None` while the fork stands, or when no
    /// commit settled it (a revoke left the kept commit alone).
    pub by: Option<String>,
    /// For each commit here the walk passed over, the tips of its branch:
    /// the held leaves at or above it, sorted. Empty while the fork
    /// stands.
    pub abandoned: std::collections::BTreeMap<String, Vec<String>>,
}

/// The keys `commit` adds to the key set of the fork point beneath it.
/// A genesis commit has no such point: the keys it introduces are the
/// principal's own, so two genesis commits contest as any others do.
fn added_after_fork(commit: &Held) -> &[Thumbprint] {
    if commit.position == 0 {
        &[]
    } else {
        &commit.authorship.introduced
    }
}

/// Whether a proof of possession by `signer` for the commit with Principal
/// Root `asserted.pr` can select a branch at any contest it passes: no held
/// commit on the asserted line, from the lowest contest's child up to the
/// asserted commit, introduces `signer` (Rule F). A line that passes no
/// contest, or names no held commit, has nothing to select, and speaks.
///
/// The one test [`assessment`] applies to a proof and a holder applies to
/// a proof offered to it, so a proof that cannot speak now is refused
/// before it is kept: further held commits only add contests, so it never
/// speaks later.
#[must_use]
pub fn pop_speaks(held: &[Held], asserted: &Asserted) -> bool {
    let mut count: HashMap<(u64, Option<&TaggedDigest>), HashSet<&TaggedDigest>> = HashMap::new();
    for h in held {
        count.entry(h.slot()).or_default().insert(&h.id);
    }
    let by_pr: HashMap<(u64, &TaggedDigest), &Held> =
        held.iter().map(|h| (h.pr_slot(), h)).collect();
    held.iter().filter(|h| h.pr == asserted.pr).all(|at| {
        let mut line: Vec<&Thumbprint> = Vec::new();
        let mut at_lowest_contest = true;
        let mut cur = Some(at);
        while let Some(c) = cur {
            line.extend(added_after_fork(c));
            if count.get(&c.slot()).is_some_and(|ids| ids.len() > 1) {
                at_lowest_contest = !line.contains(&&asserted.signer);
            }
            cur = c.parent_slot().and_then(|slot| by_pr.get(&slot).copied());
        }
        at_lowest_contest
    })
}

/// What a holder finds of a proof's signer at the root the proof names, as
/// [`judge_pop`] asks for it.
#[derive(Debug, Clone)]
pub enum SignerAt {
    /// The root names no commit this holder keeps.
    NotHeld,
    /// The signer's key, active in the state at that root.
    Key(crate::Key),
    /// The root's line is at hand and the signer is no key active there.
    NotAKey,
    /// The root names a commit this holder keeps but whose line it cannot
    /// read keys from.
    Unplaced,
}

/// A resync proof of possession, judged once when it arrives.
#[derive(Debug, Clone)]
pub enum Judged {
    /// Verified, and it can select a branch ([`pop_speaks`]): keep it,
    /// identified by its `(root, signer)`.
    Speaks(Box<crate::resync::VerifiedResync>),
    /// Verified, or naming nothing held, and it can select nothing. It
    /// never speaks later, since more held commits only add contests: drop
    /// it.
    Silent,
    /// Malformed, or its signer is no key at its root, or its signature
    /// fails: fixed bytes against a fixed key can never verify. Drop it.
    Refuted,
    /// It names a held commit whose line the holder cannot read keys from:
    /// the holder cannot tell it from a proof that decides, so it fails
    /// closed until the line is at hand.
    Unplaced,
}

/// The one judgement of a proof of possession (SPEC 15.8 item 2) every
/// holder applies, over the commits it `held`. `key_at` reads the key of the
/// signer `tmb` active in the state at the root the proof names, from
/// whatever the holder keeps; nothing else of the signer is the holder's
/// to check. `held` is what [`pop_speaks`] reads, and may start above a
/// root the holder keeps on an uncontested chain below it.
///
/// A proof is identified by what it can decide, `(root, signer)`: the
/// outcome depends on those and the held commits, never on the proof's
/// `now`, on other proofs, or on when it arrived.
pub fn judge_pop(
    pop: crate::resync::ParsedResync,
    held: &[Held],
    key_at: impl FnOnce(&TaggedDigest, &coz::Thumbprint) -> SignerAt,
) -> Judged {
    let key = match key_at(pop.id(), pop.tmb()) {
        // A proof naming nothing held selects nothing, as the walk reads it.
        SignerAt::NotHeld => return Judged::Silent,
        SignerAt::Key(key) => key,
        SignerAt::NotAKey => return Judged::Refuted,
        SignerAt::Unplaced => return Judged::Unplaced,
    };
    let Ok(verified) = pop.verify(&key) else {
        return Judged::Refuted;
    };
    if pop_speaks(held, &verified.asserted()) {
        Judged::Speaks(Box::new(verified))
    } else {
        Judged::Silent
    }
}

/// Why a fork-rule input was refused: a value no commit can have.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ForkInputError {
    /// A commit has at least one signer: the closing `commit/create` is
    /// signed.
    #[error("a commit has no signer")]
    NoSigners,
    /// Only position 0 has no parent commit.
    #[error("a commit at position {position} has no parent")]
    GenesisAbovePositionZero {
        /// The commit's position.
        position: u64,
    },
    /// Position 0 has no parent commit.
    #[error("a commit at position 0 has a parent")]
    ParentAtPositionZero,
}

/// The commit a commit sits on.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Parent {
    /// No commit: position 0.
    Genesis,
    /// The Principal Root the commit was verified against.
    After(TaggedDigest),
}

/// How the signers of a commit were authorized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Via {
    /// By the principal's own keys.
    Direct,
    /// Through an embedded principal. Such a commit never extends a branch
    /// at a fork: an embedded principal's key is no key of the fork point,
    /// and which member signed is not read here (fail closed).
    Embedded,
}

impl Via {
    /// How the signers of a commit were authorized, from each coz's signer
    /// and the key it introduces, in signed order: [`Via::Embedded`] when
    /// some coz's signer is no direct key (`is_direct`), is introduced by no
    /// earlier coz of the commit, yet an embedded principal `state` follows
    /// has held it ([`PrincipalState::embedded_key_ever_held`]). Which
    /// member signed is not read.
    ///
    /// `is_direct` answers for the state the commit was judged against, its
    /// pre-state: a key the principal adds directly in a later commit, or on
    /// another branch, is no direct key there. Every holder asks through
    /// here, each supplying the pre-state's keys from what it has, so the
    /// fork rule reads such a commit alike everywhere.
    #[must_use]
    pub fn of<'a>(
        state: &crate::PrincipalState,
        cozies: impl IntoIterator<Item = (&'a Thumbprint, Option<&'a Thumbprint>)>,
        is_direct: impl Fn(&Thumbprint) -> bool,
    ) -> Self {
        let cozies: Vec<_> = cozies.into_iter().collect();
        let embedded = cozies.iter().enumerate().any(|(i, (tmb, _))| {
            // A key an earlier coz introduces is the commit's own by the
            // time it signs; one introduced only after it signs was
            // authorized through the embedded principal, so it counts.
            !is_direct(tmb)
                && !cozies[..i].iter().any(|(_, k)| *k == Some(*tmb))
                && state.embedded_key_ever_held(tmb).is_some()
        });
        if embedded {
            Self::Embedded
        } else {
            Self::Direct
        }
    }
}

/// Who signed a commit and how: what the fork rule reads of a commit's
/// cozies. Built from the commit itself ([`Self::of_bundle`],
/// [`Self::of_commit`]); [`Self::from_parts`] reads what a holder stored of
/// one and refuses what no commit has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorship {
    signers: Vec<Thumbprint>,
    introduced: Vec<Thumbprint>,
    via: Via,
}

impl Authorship {
    /// An authorship read back from a holder's stored fields.
    ///
    /// # Errors
    ///
    /// [`ForkInputError::NoSigners`] for no signers.
    pub fn from_parts(
        signers: Vec<Thumbprint>,
        introduced: Vec<Thumbprint>,
        via: Via,
    ) -> Result<Self, ForkInputError> {
        if signers.is_empty() {
            return Err(ForkInputError::NoSigners);
        }
        Ok(Self {
            signers,
            introduced,
            via,
        })
    }

    /// The authorship of the commit `bundle` forms, judged against
    /// `pre_state`, the state the commit was verified against. `direct`
    /// answers whether a key is one of the principal's own in that state
    /// ([`Via::of`] is the one rule of `via`).
    ///
    /// # Errors
    ///
    /// [`ForkInputError::NoSigners`] for a bundle with no coz.
    pub fn of_bundle(
        bundle: &crate::replay::CommitBundle,
        pre_state: &crate::PrincipalState,
        direct: impl Fn(&Thumbprint) -> bool,
    ) -> Result<Self, ForkInputError> {
        let signers = bundle.cozies().map(|c| c.header().tmb.clone()).collect();
        let introduced = bundle.introduced_keys().map(|k| k.tmb().clone()).collect();
        let cozies = bundle
            .cozies()
            .map(|c| (&c.header().tmb, bundle.introduced_key(c).map(Key::tmb)));
        let via = Via::of(pre_state, cozies, direct);
        Self::from_parts(signers, introduced, via)
    }

    /// The authorship of a commit a principal holds, read from its verified
    /// cozies rather than a bundle: what a holder with no bundle (a resumed
    /// record) asks. `position` is the commit's, the one `direct` is read
    /// at ([`key_before`]).
    ///
    /// # Errors
    ///
    /// [`ForkInputError::NoSigners`] for a commit with no coz.
    pub fn of_commit(
        commit: &crate::commit::Commit,
        pre_state: &crate::PrincipalState,
        position: u64,
    ) -> Result<Self, ForkInputError> {
        let signers = commit
            .iter_all_cozies()
            .map(|c| c.signer().clone())
            .collect();
        let introduced = commit
            .iter_all_cozies()
            .filter_map(|c| c.new_key())
            .map(|k| k.tmb().clone())
            .collect();
        let direct = |tmb: &Thumbprint| key_before(pre_state, position, tmb);
        let cozies = commit
            .iter_all_cozies()
            .map(|c| (c.signer(), c.new_key().map(Key::tmb)));
        let via = Via::of(pre_state, cozies, direct);
        Self::from_parts(signers, introduced, via)
    }

    /// The thumbprints that signed the commit's cozies, in coz order: who
    /// settled a fork ([`Contest::by`]). Never empty.
    #[must_use]
    pub fn signers(&self) -> &[Thumbprint] {
        &self.signers
    }

    /// The keys the commit's own transactions introduce: what
    /// [`assessment`] reads to tell a key active at a fork point from one
    /// added after it (Rule F).
    #[must_use]
    pub fn introduced(&self) -> &[Thumbprint] {
        &self.introduced
    }

    /// How the signers were authorized.
    #[must_use]
    pub fn via(&self) -> Via {
        self.via
    }
}

/// A commit a holder keeps, canonical or retained, as [`assessment`] reads
/// it: the protocol data the fork rule needs and nothing of how it is
/// stored.
#[derive(Debug, Clone)]
pub struct Held {
    position: u64,
    id: TaggedDigest,
    parent: Parent,
    pr: TaggedDigest,
    authorship: Authorship,
}

/// A held `resync/create` proof of possession as [`assessment`] reads it:
/// the Principal Root it names and the key that signed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asserted {
    /// The Principal Root of the held commit the proof names.
    pub pr: TaggedDigest,
    /// The key that signed the proof.
    pub signer: Thumbprint,
}

impl std::hash::Hash for Asserted {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.pr.hash(state);
        self.signer.as_bytes().hash(state);
    }
}

/// Proofs order by the strings they print as, the order they are listed in.
impl Ord for Asserted {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.pr
            .cmp(&other.pr)
            .then_with(|| self.signer.to_b64().cmp(&other.signer.to_b64()))
    }
}

impl PartialOrd for Asserted {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Held {
    /// A commit at `position` with commit id `id` and Principal Root `pr`.
    ///
    /// # Errors
    ///
    /// [`ForkInputError::GenesisAbovePositionZero`] for a commit above
    /// position 0 with no parent, [`ForkInputError::ParentAtPositionZero`]
    /// for one at position 0 with a parent.
    pub fn new(
        position: u64,
        id: TaggedDigest,
        parent: Parent,
        pr: TaggedDigest,
        authorship: Authorship,
    ) -> Result<Self, ForkInputError> {
        match (&parent, position) {
            (Parent::Genesis, 0) | (Parent::After(_), 1..) => Ok(Self {
                position,
                id,
                parent,
                pr,
                authorship,
            }),
            (Parent::Genesis, position) => {
                Err(ForkInputError::GenesisAbovePositionZero { position })
            },
            (Parent::After(_), 0) => Err(ForkInputError::ParentAtPositionZero),
        }
    }

    /// The commit's position.
    #[must_use]
    pub fn position(&self) -> u64 {
        self.position
    }

    /// The commit id.
    #[must_use]
    pub fn id(&self) -> &TaggedDigest {
        &self.id
    }

    /// The commit this one sits on.
    #[must_use]
    pub fn parent(&self) -> &Parent {
        &self.parent
    }

    /// The commit's own Principal Root.
    #[must_use]
    pub fn pr(&self) -> &TaggedDigest {
        &self.pr
    }

    /// Who signed the commit and how.
    #[must_use]
    pub fn authorship(&self) -> &Authorship {
        &self.authorship
    }

    /// The Principal Root this commit was verified against: `None` at
    /// position 0.
    #[must_use]
    pub fn pre(&self) -> Option<&TaggedDigest> {
        match &self.parent {
            Parent::Genesis => None,
            Parent::After(pre) => Some(pre),
        }
    }

    /// The `(position, pre)` slot this commit occupies: commits sharing
    /// one are rivals (SPEC 15.7.1).
    fn slot(&self) -> (u64, Option<&TaggedDigest>) {
        (self.position, self.pre())
    }

    /// The `(position, Principal Root)` of the commit this one sits on,
    /// `None` for a commit with no `pre` or at position 0. Every parent
    /// lookup in this module derives from it.
    fn parent_slot(&self) -> Option<(u64, &TaggedDigest)> {
        Some((self.position.checked_sub(1)?, self.pre()?))
    }

    /// The `(position, pre)` slot of this commit's children, `None` at the
    /// last representable position. It is [`Self::parent_slot`] read from
    /// the other side.
    fn child_slot(&self) -> Option<(u64, Option<&TaggedDigest>)> {
        Some((self.position.checked_add(1)?, Some(&self.pr)))
    }

    /// The `(position, Principal Root)` this commit is looked up by as
    /// somebody's parent.
    fn pr_slot(&self) -> (u64, &TaggedDigest) {
        (self.position, &self.pr)
    }

    /// Whether this commit directly extends `parent`: it sits one position
    /// above and names `parent`'s Principal Root as its `pre`. A commit
    /// with no `pre` extends nothing. The one parent-link test.
    #[must_use]
    pub fn extends(&self, parent: &Held) -> bool {
        self.parent_slot() == Some(parent.pr_slot())
    }
}

/// The held commit `child` extends. Where several qualify, the one with
/// the smallest id by its canonical string form, so the answer does not
/// depend on the order of `held` (as [`assessment`]'s does not).
#[must_use]
pub fn parent_of<'a>(held: &'a [Held], child: &Held) -> Option<&'a Held> {
    held.iter()
        .filter(|p| child.extends(p))
        .min_by(|a, b| a.id.cmp(&b.id))
}

/// Whether `tmb` was a key of the principal in the state a commit at
/// `sequence` was judged against: active after the commit below it, read
/// from `state`'s key history. `false` at position 0, which has no state
/// below it. `state` must hold the line the commit sits on up to there.
#[must_use]
pub fn key_before(state: &crate::PrincipalState, sequence: u64, tmb: &coz::Thumbprint) -> bool {
    sequence
        .checked_sub(1)
        .is_some_and(|below| state.key_active_at_position(tmb, below))
}

/// The smallest index below both lengths at which two chains of commit
/// ids (from `Bundle::commit_id`, under one algorithm) differ. `None`
/// when one is a prefix of the other, equal chains included.
#[must_use]
pub fn first_divergence(ours: &[TaggedDigest], theirs: &[TaggedDigest]) -> Option<usize> {
    ours.iter().zip(theirs).position(|(a, b)| a != b)
}

/// The forks of a principal as the protocol reads them (SPEC 15.5-15.8).
///
/// A child of a contest (two or more held commits over one `pre`) is
/// *extended* when a held commit names its Principal Root as `pre`. The
/// walk starts from a virtual root whose children are the held commits
/// with no held parent (the genesis commits of a whole record) and, at a
/// contest, follows the one child that is extended. Where none is, or
/// more than one is, the principal is in Error and the walk stops: a fork
/// is an error until the principal resolves it, and it resolves it by
/// extending one branch and not the other (SPEC 15.8; the spec author on
/// #203: "An invalid fork is resolved when the principal unambiguously
/// selects one branch"). Two extended branches are both out of
/// compliance whatever their heights, and no later commit leaves that
/// state. Contests off the walked line do not count.
///
/// While Active the head is the leaf the walk ends at. In Error the heads
/// are the leaves at or above the children of the contest the walk cannot
/// pass, sorted: each is a tip the principal can assert to resolve.
///
/// Only a key in the key set at a contest's fork point speaks for the
/// principal there (Rule F; SPEC 15.8: "Keys that were only added in the
/// abandoned branch are not part of KR"). An extending commit counts as
/// the extension of a child only when none of its signers is a key the
/// child commit introduces and none was authorized through an embedded
/// principal; a proof of possession selects a child only
/// when it speaks ([`pop_speaks`]). Such an act contests and selects
/// nothing, and the commit stays held. A key a branch deletes and adds
/// back does not speak there, which fails closed.
///
/// `asserted` is the held `resync/create` proofs of possession, each the
/// Principal Root of the held commit it names and its signer (SPEC 15.8
/// item 2). At a
/// contest, the children whose subtree holds an asserted commit decide
/// it: one is followed whatever is extended elsewhere, so a later
/// extension of the abandoned branch does not re-open the fork; more
/// than one is Error for good, since no commit or proof leaves it; none
/// is rule E as above. Assertions at or below the fork point, or naming
/// nothing held, select no child and change nothing. The heads in Error
/// stay every leaf at or above the stopping contest's children, asserted
/// or not.
///
/// Every held commit counts: each was admitted when it arrived, a revoke
/// only gates what arrives after it, and a held message is never judged
/// again (SPEC 14.12: "Cyphr does not use reversion"; the spec author on
/// #203: "Retrospection isn't supported"). A signature from a key's
/// active period stands after the key is deleted or replaced too (SPEC
/// 6.2). A key deleted in a commit is state of that branch only; a key
/// revoked, naked or inside a commit, is the node's: it stops what the key
/// dates at or after the receipt, on every branch (SPEC 6.4).
///
/// A pure function of the held commits, so a live engine and one rebuilt
/// from the blobs answer alike (I1): whether a candidate commit would
/// leave Error is this function over the held commits plus the candidate,
/// and a verifier holding the same commits reaches the same verdict,
/// heads and selections as a peer. Held order and duplicates change
/// nothing.
pub fn assessment(held: &[Held], asserted: &[Asserted]) -> Assessment {
    use std::collections::BTreeMap;

    // The distinct held commits over each (position, pre).
    type Over<'a> = (u64, Option<&'a TaggedDigest>);
    let mut over: BTreeMap<Over<'_>, BTreeMap<&TaggedDigest, &Held>> = BTreeMap::new();
    for h in held {
        over.entry(h.slot()).or_default().entry(&h.id).or_insert(h);
    }
    let children_in = |slot: Option<(u64, Option<&TaggedDigest>)>| -> Vec<&Held> {
        slot.and_then(|slot| over.get(&slot))
            .map(|c| c.values().copied().collect())
            .unwrap_or_default()
    };
    let children_of = |c: &Held| children_in(c.child_slot());
    // Rule F: a child is extended by a commit none of whose signers the
    // child itself introduced.
    let extended = |c: &Held| {
        children_of(c).iter().any(|d| {
            d.authorship.via != Via::Embedded
                && d.authorship
                    .signers
                    .iter()
                    .all(|k| !added_after_fork(c).contains(k))
        })
    };

    // The held commits whose subtree holds a proof of possession that
    // speaks ([`pop_speaks`]): each asserted commit and its held
    // ancestors. Asserted PRs naming nothing held select nothing.
    let by_pr: HashMap<(u64, &TaggedDigest), &Held> =
        held.iter().map(|h| (h.pr_slot(), h)).collect();
    let mut asserts: HashSet<&TaggedDigest> = HashSet::new();
    for h in held {
        let speaks = asserted.iter().any(|a| a.pr == h.pr && pop_speaks(held, a));
        if !speaks {
            continue;
        }
        let mut cur = Some(h);
        while let Some(c) = cur {
            if !asserts.insert(&c.id) {
                break;
            }
            cur = c.parent_slot().and_then(|slot| by_pr.get(&slot).copied());
        }
    }

    // The children of the virtual root: the held commits no held commit
    // precedes, at the lowest position that has one. A whole record has
    // only genesis commits there; the engine's window starts at one
    // canonical commit.
    let held_prs: HashSet<(u64, &TaggedDigest)> = held.iter().map(Held::pr_slot).collect();
    let root_at = held
        .iter()
        .filter(|h| h.parent_slot().is_none_or(|slot| !held_prs.contains(&slot)))
        .min_by_key(|h| h.position);
    let mut at: Option<&Held> = None;
    let mut children: Vec<&Held> = root_at
        .map(|r| children_in(Some(r.slot())))
        .unwrap_or_default();
    let mut walked: HashSet<&TaggedDigest> = HashSet::new();
    let mut stopped: Option<(u64, Option<TaggedDigest>, Vec<&Held>)> = None;
    while !children.is_empty() {
        let next = match children.as_slice() {
            [only] => Some(*only),
            many => {
                let pick = |keep: &dyn Fn(&Held) -> bool| -> Vec<&Held> {
                    many.iter().copied().filter(|c| keep(c)).collect()
                };
                // A PoP decides the contest: one asserted child is
                // followed whatever is extended elsewhere, more than one
                // is Error for good, none leaves the choice to rule E.
                match pick(&|c| asserts.contains(&c.id))[..] {
                    [only] => Some(only),
                    [] => match pick(&|c| extended(c))[..] {
                        [only] => Some(only),
                        _ => None,
                    },
                    _ => None,
                }
            },
        };
        let Some(next) = next else {
            let first = children[0];
            stopped = Some((first.position, first.pre().cloned(), children));
            break;
        };
        walked.insert(&next.id);
        at = Some(next);
        children = children_of(next);
    }

    // The held leaves at or above `start`, each once.
    let leaves_above = |start: Vec<&Held>| -> BTreeSet<TaggedDigest> {
        let mut leaves: BTreeSet<TaggedDigest> = BTreeSet::new();
        let mut seen: HashSet<&TaggedDigest> = HashSet::new();
        let mut frontier = start;
        while let Some(c) = frontier.pop() {
            if !seen.insert(&c.id) {
                continue;
            }
            let below = children_of(c);
            if below.is_empty() {
                leaves.insert(c.id.clone());
            }
            frontier.extend(below);
        }
        leaves
    };

    let forks = over
        .iter()
        .filter(|(_, c)| c.len() > 1)
        .map(|(&(sequence, pre), commits)| {
            let kept = commits.values().copied().find(|h| walked.contains(&h.id));
            let abandoned = kept
                .map(|k| {
                    commits
                        .values()
                        .filter(|h| h.id != k.id)
                        .map(|h| {
                            let tips = leaves_above(vec![*h]);
                            (
                                h.id.to_string(),
                                tips.iter().map(ToString::to_string).collect(),
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            Contest {
                sequence,
                pre: pre.map(ToString::to_string),
                commits: commits.keys().map(|id| id.to_string()).collect(),
                kept: kept.map(|k| k.id.to_string()),
                by: kept.and_then(|k| settled_by_extension(held, k, &walked)),
                abandoned,
            }
        })
        .collect();

    let Some((height, pre, rivals)) = stopped else {
        return Assessment {
            consensus: Consensus::Active,
            heads: at.map(|h| h.id.to_string()).into_iter().collect(),
            forks,
            fork_point: None,
        };
    };
    Assessment {
        consensus: Consensus::Error,
        heads: leaves_above(rivals)
            .iter()
            .map(ToString::to_string)
            .collect(),
        forks,
        fork_point: Some(ForkPoint { height, pre }),
    }
}

/// The key that settled a fork by extending `kept`: the first signer of
/// the walked commit whose `pre` is `kept`'s PR.
fn settled_by_extension(
    held: &[Held],
    kept: &Held,
    walked: &HashSet<&TaggedDigest>,
) -> Option<String> {
    held.iter()
        .find(|c| walked.contains(&c.id) && c.extends(kept))
        .and_then(|c| c.authorship.signers.first().map(Thumbprint::to_b64))
}

/// The lowest position [`assessment`] must read to answer as it does over
/// every held commit: one below the lowest commit held off the main chain
/// (`lowest_retained`), and the chain's head position `last` alone when
/// none is. The chain below it has one commit at each position and no
/// rival beside or above it, so it holds no head, no fork and no point
/// where two lines part.
#[must_use]
pub fn assessed_from(lowest_retained: Option<u64>, last: u64) -> u64 {
    lowest_retained.map_or(last, |low| low.saturating_sub(1).min(last))
}
