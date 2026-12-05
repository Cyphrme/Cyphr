//! Fork resolution (SPEC 15.5-15.8): the one rule every holder of a
//! principal's commits applies, as a pure function of the commits held.
//!
//! A storage engine, a verifier and a relying party each hold some set of
//! a principal's commits; this module is where they all read the same
//! answer from them.

use std::collections::{BTreeSet, HashMap, HashSet};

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
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ForkPoint {
    /// The commit position the branches first differ at; the common chain
    /// is the commits below it.
    pub height: u64,
    /// The common chain's Principal Root; `None` at position 0.
    pub pre: Option<String>,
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
fn added_after_fork(commit: &Held) -> &[String] {
    if commit.sequence == 0 {
        &[]
    } else {
        &commit.introduced
    }
}

/// Whether a proof of possession by `signer` for the commit with Principal
/// Root `asserted_pr` can select a branch at any contest it passes: no held
/// commit on the asserted line, from the lowest contest's child up to the
/// asserted commit, introduces `signer` (Rule F). A line that passes no
/// contest, or names no held commit, has nothing to select, and speaks.
///
/// The one test [`assessment`] applies to a proof and a holder applies to
/// a proof offered to it, so a proof that cannot speak now is refused
/// before it is kept: further held commits only add contests, so it never
/// speaks later.
#[must_use]
pub fn pop_speaks(held: &[Held], asserted_pr: &str, signer: &str) -> bool {
    let mut count: HashMap<(u64, Option<&str>), HashSet<&str>> = HashMap::new();
    for h in held {
        count.entry(h.slot()).or_default().insert(h.id.as_str());
    }
    let by_pr: HashMap<(u64, &str), &Held> = held.iter().map(|h| (h.pr_slot(), h)).collect();
    held.iter().filter(|h| h.pr == asserted_pr).all(|asserted| {
        let mut line: HashSet<&str> = HashSet::new();
        let mut at_lowest_contest = true;
        let mut cur = Some(asserted);
        while let Some(c) = cur {
            line.extend(added_after_fork(c).iter().map(String::as_str));
            if count.get(&c.slot()).is_some_and(|ids| ids.len() > 1) {
                at_lowest_contest = !line.contains(signer);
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judged {
    /// Verified, and it can select a branch ([`pop_speaks`]): keep it,
    /// identified by its `(root, signer)`.
    Speaks(Asserted),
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
    pop: &serde_json::Value,
    held: &[Held],
    key_at: impl FnOnce(&str, &coz::Thumbprint) -> SignerAt,
) -> Judged {
    let Ok(resync) = crate::resync::parse_resync(pop) else {
        return Judged::Refuted;
    };
    let key = match key_at(&resync.id, &resync.tmb) {
        // A proof naming nothing held selects nothing, as the walk reads it.
        SignerAt::NotHeld => return Judged::Silent,
        SignerAt::Key(key) => key,
        SignerAt::NotAKey => return Judged::Refuted,
        SignerAt::Unplaced => return Judged::Unplaced,
    };
    if crate::resync::verify_resync(pop, &key).is_err() {
        return Judged::Refuted;
    }
    let signer = resync.tmb.to_b64();
    if pop_speaks(held, &resync.id, &signer) {
        Judged::Speaks((resync.id, signer))
    } else {
        Judged::Silent
    }
}

/// A commit a holder keeps, canonical or retained, as [`assessment`] reads
/// it: the protocol data the fork rule needs and nothing of how it is
/// stored.
#[derive(Debug, Clone)]
pub struct Held {
    /// The commit's position.
    pub sequence: u64,
    /// The commit id.
    pub id: String,
    /// The Principal Root the commit was verified against; `None` at
    /// sequence 0.
    pub pre: Option<String>,
    /// The commit's own Principal Root.
    pub pr: String,
    /// The thumbprints that signed the commit's cozies, in coz order: who
    /// settled a fork ([`Contest::by`]).
    pub signed: Vec<String>,
    /// The thumbprints of the keys the commit's own transactions
    /// introduce, in the same base64url form: what [`assessment`] reads to
    /// tell a key active at a fork point from one added after it (Rule F).
    pub introduced: Vec<String>,
    /// Whether a signer of the commit was authorized through an embedded
    /// principal. Such a commit never extends a branch at a fork: an
    /// embedded principal's key is no key of the fork point, and which
    /// member signed is not read here (fail closed).
    pub via_embedded: bool,
}

/// A held `resync/create` proof of possession as [`assessment`] reads it:
/// the Principal Root it names and the thumbprint that signed it.
pub type Asserted = (String, String);

impl Held {
    /// The `(position, pre)` slot this commit occupies: commits sharing
    /// one are rivals (SPEC 15.7.1).
    fn slot(&self) -> (u64, Option<&str>) {
        (self.sequence, self.pre.as_deref())
    }

    /// The `(position, Principal Root)` of the commit this one sits on,
    /// `None` for a commit with no `pre` or at position 0. Every parent
    /// lookup in this module derives from it.
    fn parent_slot(&self) -> Option<(u64, &str)> {
        Some((self.sequence.checked_sub(1)?, self.pre.as_deref()?))
    }

    /// The `(position, pre)` slot of this commit's children, `None` at the
    /// last representable position. It is [`Self::parent_slot`] read from
    /// the other side.
    fn child_slot(&self) -> Option<(u64, Option<&str>)> {
        Some((self.sequence.checked_add(1)?, Some(self.pr.as_str())))
    }

    /// The `(position, Principal Root)` this commit is looked up by as
    /// somebody's parent.
    fn pr_slot(&self) -> (u64, &str) {
        (self.sequence, self.pr.as_str())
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
/// the smallest `id`, so the answer does not depend on the order of
/// `held` (as [`assessment`]'s does not).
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
    type Over<'a> = (u64, Option<&'a str>);
    let mut over: BTreeMap<Over<'_>, BTreeMap<&str, &Held>> = BTreeMap::new();
    for h in held {
        over.entry(h.slot())
            .or_default()
            .entry(h.id.as_str())
            .or_insert(h);
    }
    let children_in = |slot: Option<(u64, Option<&str>)>| -> Vec<&Held> {
        slot.and_then(|slot| over.get(&slot))
            .map(|c| c.values().copied().collect())
            .unwrap_or_default()
    };
    let children_of = |c: &Held| children_in(c.child_slot());
    // Rule F: a child is extended by a commit none of whose signers the
    // child itself introduced.
    let extended = |c: &Held| {
        children_of(c)
            .iter()
            .any(|d| !d.via_embedded && d.signed.iter().all(|k| !added_after_fork(c).contains(k)))
    };

    // The held commits whose subtree holds a proof of possession that
    // speaks ([`pop_speaks`]): each asserted commit and its held
    // ancestors. Asserted PRs naming nothing held select nothing.
    let by_pr: HashMap<(u64, &str), &Held> = held.iter().map(|h| (h.pr_slot(), h)).collect();
    let mut asserts: HashSet<&str> = HashSet::new();
    for h in held {
        let speaks = asserted
            .iter()
            .any(|(pr, signer)| *pr == h.pr && pop_speaks(held, pr, signer));
        if !speaks {
            continue;
        }
        let mut cur = Some(h);
        while let Some(c) = cur {
            if !asserts.insert(c.id.as_str()) {
                break;
            }
            cur = c.parent_slot().and_then(|slot| by_pr.get(&slot).copied());
        }
    }

    // The children of the virtual root: the held commits no held commit
    // precedes, at the lowest position that has one. A whole record has
    // only genesis commits there; the engine's window starts at one
    // canonical commit.
    let held_prs: HashSet<(u64, &str)> = held.iter().map(Held::pr_slot).collect();
    let root_at = held
        .iter()
        .filter(|h| h.parent_slot().is_none_or(|slot| !held_prs.contains(&slot)))
        .min_by_key(|h| h.sequence);
    let mut at: Option<&Held> = None;
    let mut children: Vec<&Held> = root_at
        .map(|r| children_in(Some(r.slot())))
        .unwrap_or_default();
    let mut walked: HashSet<&str> = HashSet::new();
    let mut stopped: Option<(u64, Option<String>, Vec<&Held>)> = None;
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
                match pick(&|c| asserts.contains(c.id.as_str()))[..] {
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
            stopped = Some((first.sequence, first.pre.clone(), children));
            break;
        };
        walked.insert(next.id.as_str());
        at = Some(next);
        children = children_of(next);
    }

    // The held leaves at or above `start`, each once.
    let leaves_above = |start: Vec<&Held>| -> BTreeSet<String> {
        let mut leaves: BTreeSet<String> = BTreeSet::new();
        let mut seen: HashSet<&str> = HashSet::new();
        let mut frontier = start;
        while let Some(c) = frontier.pop() {
            if !seen.insert(c.id.as_str()) {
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
            let kept = commits
                .values()
                .copied()
                .find(|h| walked.contains(h.id.as_str()));
            let abandoned = kept
                .map(|k| {
                    commits
                        .values()
                        .filter(|h| h.id != k.id)
                        .map(|h| {
                            let tips = leaves_above(vec![*h]);
                            (h.id.clone(), tips.into_iter().collect())
                        })
                        .collect()
                })
                .unwrap_or_default();
            Contest {
                sequence,
                pre: pre.map(str::to_owned),
                commits: commits.keys().map(|id| (*id).to_owned()).collect(),
                kept: kept.map(|k| k.id.clone()),
                by: kept.and_then(|k| settled_by_extension(held, k, &walked)),
                abandoned,
            }
        })
        .collect();

    let Some((height, pre, rivals)) = stopped else {
        return Assessment {
            consensus: Consensus::Active,
            heads: at.map(|h| h.id.clone()).into_iter().collect(),
            forks,
            fork_point: None,
        };
    };
    Assessment {
        consensus: Consensus::Error,
        heads: leaves_above(rivals).into_iter().collect(),
        forks,
        fork_point: Some(ForkPoint { height, pre }),
    }
}

/// The key that settled a fork by extending `kept`: the first signer of
/// the walked commit whose `pre` is `kept`'s PR.
fn settled_by_extension(held: &[Held], kept: &Held, walked: &HashSet<&str>) -> Option<String> {
    held.iter()
        .find(|c| walked.contains(c.id.as_str()) && c.extends(kept))
        .and_then(|c| c.signed.first().cloned())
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
