//! One parent-link rule: `Held::extends(&parent)` is the `pre` and
//! `sequence + 1` test every storage, client and CLI copy hand-writes
//! (`.pre.as_deref()` plus `checked_sub(1)`).
//!
//! Property over generated trees of held commits (unique ids and PRs): a
//! commit extends exactly the commit its tree names as its parent, and no
//! other. Metamorphic: moving the child's `sequence` by anything but one,
//! or changing its `pre`, severs the link. A genesis commit (no parent) extends
//! nothing, and a commit above position 0 with no parent cannot be built.
//!
//! `parent_of` and `first_divergence` are covered in `fork_walk.rs`.

use cyphr::fork::{Held, Via};
use proptest::prelude::*;
use test_fixtures::fork::tmb;

/// Commit `i` at `sequence` over `parent`; ids and PRs are unique per `i`.
fn held(i: usize, sequence: u64, parent: Option<usize>) -> Held {
    held_over(i, sequence, parent.map(|p| format!("p{p}")).as_deref())
}

/// Commit `i` at `sequence` over the root labelled `pre`.
fn held_over(i: usize, sequence: u64, pre: Option<&str>) -> Held {
    test_fixtures::fork::held(
        sequence,
        &format!("c{i}"),
        pre,
        &format!("p{i}"),
        vec![tmb(&format!("k{i}"))],
        vec![],
        Via::Direct,
    )
}

/// `n` commits: node 0 is genesis, node `i`'s parent is `parents[i - 1]`
/// (an earlier node); each sits one above its parent.
fn tree() -> impl Strategy<Value = Vec<(Held, Option<usize>)>> {
    (1usize..12)
        .prop_flat_map(|n| (1..n).map(|i| 0..i).collect::<Vec<_>>())
        .prop_map(|parents| {
            let mut seq = vec![0u64];
            let mut out = vec![(held(0, 0, None), None)];
            for (i, &p) in parents.iter().enumerate() {
                let n = i + 1;
                seq.push(seq[p] + 1);
                out.push((held(n, seq[n], Some(p)), Some(p)));
            }
            out
        })
}

proptest! {
    #[test]
    fn a_commit_extends_exactly_its_tree_parent(nodes in tree()) {
        for (i, (child, parent)) in nodes.iter().enumerate() {
            for (j, (other, _)) in nodes.iter().enumerate() {
                prop_assert_eq!(
                    child.extends(other),
                    *parent == Some(j),
                    "node {} over node {}", i, j
                );
            }
        }
    }

    #[test]
    fn a_wrong_position_or_pre_severs_the_link(nodes in tree(), skew in 0u64..5, other in "[a-z]{3}") {
        for (i, (child, parent)) in nodes.iter().enumerate() {
            let Some(p) = *parent else { continue };
            let parent = &nodes[p].0;
            let moved = held(i, child.position() + 2 + skew, Some(p));
            prop_assert!(!moved.extends(parent));
            let renamed = held_over(i, child.position(), Some(&format!("x{other}")));
            prop_assert!(!renamed.extends(parent));
        }
    }
}
