//! The fork rule (SPEC 15.7-15.8) as a pure function of the held commits:
//! a contest's child is *extended* when a held commit names its PR as
//! `pre`; the walk from genesis (a contest like any other, between two
//! genesis commits) follows the only extended child, and no extended
//! child, or more than one, is Error. The heads in Error are the leaves at
//! or above the children of the contest the walk cannot pass. Two extended branches are
//! Error at any heights, and no further commit on either leaves it.
//!
//! The reference below is rule E written the plain way, over a generated
//! tree of held commits; `cyphr::fork::assessment` must agree with it.

use cyphr::fork::{Authorship, Consensus, Held, Parent, Via, assessment};
use cyphr::state::TaggedDigest;
use proptest::prelude::*;
use test_fixtures::fork::{digest, held, reauthored, tmb};

/// The spelling of the id a label stands for.
fn name(label: &str) -> String {
    digest(label).to_string()
}

/// Spellings in the order the fork rule lists them.
fn listed(labels: &[String]) -> Vec<String> {
    let mut out: Vec<String> = labels.iter().map(|l| name(l)).collect();
    out.sort();
    out
}

/// A tree of held commits: nodes `0..roots` are genesis commits (position
/// 0, no `pre`); node `roots + i`'s parent is `parents[i]`, always an
/// earlier node.
#[derive(Debug, Clone)]
struct Tree {
    roots: usize,
    parents: Vec<usize>,
}

impl Tree {
    fn held(&self) -> Vec<Held> {
        let mut seqs = vec![0u64; self.roots];
        let mut out: Vec<Held> = (0..self.roots).map(|i| held_of(i, 0, None)).collect();
        for (i, &p) in self.parents.iter().enumerate() {
            let n = self.roots + i;
            seqs.push(seqs[p] + 1);
            out.push(held_of(n, seqs[n], Some(p)));
        }
        out
    }
}

fn held_of(i: usize, sequence: u64, parent: Option<usize>) -> Held {
    held(
        sequence,
        &format!("c{i}"),
        parent.map(|p| format!("p{p}")).as_deref(),
        &format!("p{i}"),
        vec![tmb(&format!("k{i}"))],
        vec![],
        Via::Direct,
    )
}

/// An arbitrary tree of one or two genesis commits and up to `max` more.
fn tree(max: usize) -> impl Strategy<Value = Tree> {
    (1usize..=2, 0..=max)
        .prop_flat_map(|(roots, n)| {
            (
                Just(roots),
                (0..n).map(|i| 0..roots + i).collect::<Vec<_>>(),
            )
        })
        .prop_map(|(roots, parents)| Tree { roots, parents })
}

/// What the reference reads: the verdict, the one head while Active, and in
/// Error the fork point (height, `pre`) and the heads.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Active {
        head: String,
    },
    Error {
        height: u64,
        pre: Option<String>,
        heads: Vec<String>,
    },
}

/// Rule E, written the plain way: walk from a virtual root whose children
/// are the genesis commits; the heads in Error are the leaves at or above
/// the children of the contest the walk cannot pass.
fn reference(held: &[Held]) -> Verdict {
    let kids = |pr: Option<&TaggedDigest>| -> Vec<&Held> {
        held.iter().filter(|c| c.pre() == pr).collect()
    };
    let extended = |c: &Held| held.iter().any(|d| d.pre() == Some(c.pr()));
    let mut at: Option<&Held> = None;
    loop {
        let children = kids(at.map(Held::pr));
        match children.len() {
            0 => {
                return Verdict::Active {
                    head: at.expect("a commit is held").id().to_string(),
                };
            },
            1 => at = Some(children[0]),
            _ => {
                let ext: Vec<&&Held> = children.iter().filter(|c| extended(c)).collect();
                if let [only] = ext.as_slice() {
                    at = Some(**only);
                } else {
                    let mut leaves = Vec::new();
                    let mut frontier = children.clone();
                    while let Some(c) = frontier.pop() {
                        let below = kids(Some(c.pr()));
                        if below.is_empty() {
                            leaves.push(c.id().to_string());
                        }
                        frontier.extend(below);
                    }
                    leaves.sort();
                    leaves.dedup();
                    return Verdict::Error {
                        height: at.map_or(0, |a| a.position() + 1),
                        pre: at.map(|a| a.pr().to_string()),
                        heads: leaves,
                    };
                }
            },
        }
    }
}

impl Verdict {
    /// The fork point of an Error verdict, `None` for Active.
    fn pre_and_height(&self) -> Option<(u64, Option<String>)> {
        match self {
            Verdict::Error { height, pre, .. } => Some((*height, pre.clone())),
            Verdict::Active { .. } => None,
        }
    }
}

fn read(held: &[Held]) -> Verdict {
    let a = assessment(held, &[]);
    match a.consensus {
        Consensus::Active => {
            assert_eq!(a.heads.len(), 1, "Active has one head");
            Verdict::Active {
                head: a.heads[0].to_string(),
            }
        },
        Consensus::Error => {
            let fp = a.fork_point.expect("Error has a fork point");
            Verdict::Error {
                height: fp.height,
                pre: fp.pre.map(|p| p.to_string()),
                heads: a.heads.iter().map(ToString::to_string).collect(),
            }
        },
    }
}

fn is_error(held: &[Held]) -> bool {
    assessment(held, &[]).consensus == Consensus::Error
}

/// Add a commit numbered `i` over the held commit whose PR is `p{parent}`.
fn push(v: &mut Vec<Held>, i: usize, parent: usize) {
    let pre = digest(&format!("p{parent}"));
    let sequence = v
        .iter()
        .find(|h| *h.pr() == pre)
        .expect("parent held")
        .position()
        + 1;
    v.push(held_of(i, sequence, Some(parent)));
}

/// A fork after a chain of `common` commits (genesis included): the left
/// branch is `left` commits numbered 1000.., the right `right` numbered
/// 2000... Returns the held set and each branch's tip number.
fn fork(common: usize, left: usize, right: usize) -> (Vec<Held>, usize, usize) {
    let mut v = vec![held_of(0, 0, None)];
    for i in 1..common {
        push(&mut v, i, i - 1);
    }
    let mut tips = [common - 1, common - 1];
    for (side, (start, len)) in [(1000, left), (2000, right)].into_iter().enumerate() {
        for k in 0..len {
            push(&mut v, start + k, tips[side]);
            tips[side] = start + k;
        }
    }
    (v, tips[0], tips[1])
}

/// Add commit `i` over the held commit numbered `parent`.
fn extend(v: &mut Vec<Held>, parent: usize, i: usize) -> usize {
    push(v, i, parent);
    i
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    /// Catches any verdict, head or fork point that departs from rule E
    /// over arbitrary trees (tallest-wins departs wherever both sides of a
    /// contest are extended to different heights).
    #[test]
    fn the_verdict_is_rule_e(t in tree(14)) {
        let held = t.held();
        prop_assert_eq!(read(&held), reference(&held));
    }

    /// Catches tallest-wins: two extended branches are Error at any
    /// heights; and a head list that drops the shorter branch's tip (the
    /// heads are the leaves above the fork point, of unequal heights).
    // @docket: sc-l2814 :: scripts/docket-run sc-l2814
    #[test]
    fn both_extended_is_error_at_any_heights(
        common in 1usize..4, left in 2usize..6, right in 2usize..6,
    ) {
        let (held, l, r) = fork(common, left, right);
        prop_assert!(is_error(&held), "heights {left} vs {right}");
        let tips = listed(&[format!("c{l}"), format!("c{r}")]);
        prop_assert_eq!(
            assessment(&held, &[]).heads.iter().map(ToString::to_string).collect::<Vec<_>>(),
            tips, "both branch tips are heads");
    }

    /// Catches a rule that skips position 0: two genesis commits are a
    /// contest like any other. Neither extended is Error at {0, no pre};
    /// one extended is selected; both is Error, at any heights.
    #[test]
    fn two_genesis_commits_are_a_contest(left in 0usize..4, right in 0usize..4) {
        let mut v = vec![held_of(0, 0, None), held_of(1, 0, None)];
        let (mut l, mut r) = (0, 1);
        for k in 0..left { l = extend(&mut v, l, 100 + k); }
        for k in 0..right { r = extend(&mut v, r, 200 + k); }
        let got = read(&v);
        match (left, right) {
            (0, 0) => prop_assert_eq!(got, Verdict::Error {
                height: 0, pre: None, heads: listed(&["c0".to_owned(), "c1".to_owned()]),
            }),
            (_, 0) => prop_assert_eq!(got, Verdict::Active { head: name(&format!("c{l}")) }),
            (0, _) => prop_assert_eq!(got, Verdict::Active { head: name(&format!("c{r}")) }),
            _ => prop_assert!(matches!(got, Verdict::Error { height: 0, pre: None, .. }), "{got:?}"),
        }
    }

    /// Catches an exit by out-building: from a both-extended fork, any
    /// further commits that verify leave it Error.
    // @docket: sc-l2814 :: scripts/docket-run sc-l2814
    #[test]
    fn building_on_a_both_extended_fork_never_leaves_error(
        left in 2usize..4, right in 2usize..4,
        adds in proptest::collection::vec(any::<bool>(), 1..8),
    ) {
        let (mut held, mut l, mut r) = fork(2, left, right);
        for (n, on_left) in adds.into_iter().enumerate() {
            if on_left {
                l = extend(&mut held, l, 5000 + n);
            } else {
                r = extend(&mut held, r, 5000 + n);
            }
            prop_assert!(is_error(&held), "after {n} adds");
        }
    }

    /// Catches "abandoned for good": one extended branch selects, and one
    /// extension of the abandoned branch re-opens the fork, whatever the
    /// heights.
    // @docket: sc-l2814 :: scripts/docket-run sc-l2814
    #[test]
    fn one_extended_selects_and_the_other_extended_reopens(left in 2usize..6) {
        let (mut held, _, _) = fork(2, left, 1);
        prop_assert_eq!(read(&held), Verdict::Active { head: name(&format!("c{}", 1000 + left - 1)) });
        extend(&mut held, 2000, 5000);
        prop_assert!(is_error(&held), "re-opened");
    }

    /// Catches a rule that never lets a commit resolve: with neither
    /// branch extended it is Error, and one commit on either leaves it.
    #[test]
    fn one_commit_on_an_unextended_tie_resolves(pick_left in any::<bool>(), common in 1usize..4) {
        let (mut held, l, r) = fork(common, 1, 1);
        prop_assert!(is_error(&held));
        let new = extend(&mut held, if pick_left { l } else { r }, 5000);
        prop_assert_eq!(read(&held), Verdict::Active { head: name(&format!("c{new}")) });
    }

    /// Catches order dependence: the verdict is invariant under
    /// permutation and duplication of what is held.
    #[test]
    fn the_verdict_ignores_order_and_duplicates(
        t in tree(12), seed in any::<u64>(), dup in 0usize..4,
    ) {
        let held = t.held();
        let mut shuffled = held.clone();
        for k in 0..dup { shuffled.push(held[k % held.len()].clone()); }
        // deterministic shuffle
        let mut s = seed | 1;
        for i in (1..shuffled.len()).rev() {
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            shuffled.swap(i, (s % (i as u64 + 1)) as usize);
        }
        let (a, b) = (assessment(&held, &[]), assessment(&shuffled, &[]));
        prop_assert_eq!(a.consensus, b.consensus);
        prop_assert_eq!(a.heads, b.heads);
        prop_assert_eq!(a.fork_point, b.fork_point);
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Rule F (SPEC 15.8): a commit with a signer that the child itself
    /// introduced never extends that child, whoever else signed it; one
    /// signed by none of them does. Catches an extension counted for a
    /// child through its own key (a fork "won" by a key the child added),
    /// and, by the second half, a rule that refuses every extension.
    #[test]
    fn a_child_is_not_extended_by_its_own_new_key(
        common in 1usize..4,
        introduced in 1usize..4,
        tainted in 0usize..3,
        others in proptest::collection::vec(0usize..3, 0..3),
    ) {
        let (mut held, l, _) = fork(common, 1, 1);
        let tie = read(&held);
        prop_assert!(matches!(tie, Verdict::Error { .. }), "premise: an unextended tie");
        let new: Vec<_> = (0..introduced).map(|i| tmb(&format!("new{i}"))).collect();
        // The child, authored as one that introduced `new`; the extension,
        // authored by `signers`.
        let author = |held: &mut Vec<Held>, id: &str, signers: Vec<_>, introduced: Vec<_>| {
            let at = held.iter().position(|h| *h.id() == digest(id)).expect("held");
            held[at] = reauthored(&held[at], signers, introduced, Via::Direct);
        };
        let child = format!("c{l}");
        author(&mut held, &child, vec![tmb("k")], new.clone());

        // Signed by one of the child's new keys, and any others.
        let ext = extend(&mut held, l, 5000);
        let ext_id = format!("c{ext}");
        let mut signed: Vec<_> = others.iter().map(|o| tmb(&format!("old{o}"))).collect();
        signed.push(new[tainted % introduced].clone());
        author(&mut held, &ext_id, signed, vec![]);
        prop_assert_eq!(read(&held).pre_and_height(), tie.pre_and_height());

        // The same commit signed by keys the child did not introduce does.
        let clean: Vec<_> = others.iter().map(|o| tmb(&format!("old{o}"))).collect();
        author(&mut held, &ext_id, if clean.is_empty() { vec![tmb("old0")] } else { clean }, vec![]);
        prop_assert_eq!(read(&held), Verdict::Active { head: name(&ext_id) });
    }
}

fn held_with_pr(position: u64, id: &str, pre: Option<&str>, pr: &str) -> Held {
    held(position, id, pre, pr, vec![tmb("k")], vec![], Via::Direct)
}

/// A commit over digests the test names by their spelling.
fn commit_of(position: u64, id: &str, pre: Option<&str>, pr: &str) -> Held {
    let digest = |s: &str| s.parse::<TaggedDigest>().expect("a labelled digest");
    Held::new(
        position,
        digest(id),
        pre.map_or(Parent::Genesis, |p| Parent::After(digest(p))),
        digest(pr),
        Authorship::from_parts(vec![tmb("k")], vec![], Via::Direct).expect("a signer"),
    )
    .expect("a commit")
}

/// Ids order by their canonical `ALG:b64ut` string, not by the digest
/// value they decode to: `0` sorts before `A` as text, after it as a
/// base64url digit. Pins the `parent_of` tie-break, the order of a
/// contest's commits and of the heads, and the served `ForkPoint` JSON,
/// so typing the ids cannot reorder what a response or a gossip peer
/// reads. Catches an ordering by decoded bytes.
#[test]
fn ids_order_by_their_canonical_string_and_the_fork_point_serializes_unchanged() {
    let zeros = "A".repeat(42);
    let (low, high) = (format!("SHA-256:0{zeros}"), format!("SHA-256:A{zeros}"));
    let (shared, other) = (format!("SHA-256:B{zeros}"), format!("SHA-256:C{zeros}"));

    // Two held commits at position 0 sharing a PR: the smaller id is the
    // parent a child over that PR names.
    let held = [
        commit_of(0, &high, None, &shared),
        commit_of(0, &low, None, &shared),
        commit_of(1, &other, Some(&shared), &other),
    ];
    assert_eq!(
        cyphr::fork::parent_of(&held, &held[2]).map(|h| h.id().to_string()),
        Some(low.clone())
    );

    // Two siblings over one `pre`: the contest and the heads list them by
    // string, and the fork point reads as it always has.
    let a = assessment(
        &[
            commit_of(0, &high, None, &shared),
            commit_of(0, &low, None, &other),
        ],
        &[],
    );
    assert_eq!(
        a.heads.iter().map(ToString::to_string).collect::<Vec<_>>(),
        [low.clone(), high.clone()]
    );
    assert_eq!(
        a.forks[0]
            .commits
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [low, high]
    );
    assert_eq!(
        serde_json::to_value(a.fork_point.expect("a tie is Error")).expect("serializes"),
        serde_json::json!({"height": 0, "pre": null}),
    );
}

/// If two genesis commits could share a Principal Root (a hash collision;
/// honest signing never produces one, see the storage tests), a commit at
/// position 1 names the PR of both, so both count as extended: Error, with
/// no extra rule. Catches a rule that reads the shared PR as one chain.
#[test]
fn a_shared_genesis_pr_is_both_extended() {
    let held = [
        held_with_pr(0, "c0", None, "shared"),
        held_with_pr(0, "c1", None, "shared"),
        held_with_pr(1, "c2", Some("shared"), "p2"),
    ];
    assert!(is_error(&held), "{:?}", assessment(&held, &[]));
    assert_eq!(
        assessment(&held, &[]).fork_point.map(|f| (f.height, f.pre)),
        Some((0, None))
    );
}
