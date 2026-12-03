//! `PeerChain::follow` over a chain whose data actions ride beside its
//! commits. A server serves a data action either as an action-only entry
//! among the commits or in the patch's `actions` member; an honest peer
//! that later grows its chain must keep following, and a genuinely rival
//! or rewritten history must still be a `Fork`.

mod common;

use common::*;
use cyphr_net::{PeerChain, PeerFailure};
use proptest::prelude::*;
use serde_json::{Value, json};

const T: i64 = 1_700_000_000;

/// One honest history: its commits and actions in the order the peer made
/// them.
struct History {
    peer_pg: cyphr::PrincipalGenesis,
    genesis: Vec<String>,
    /// `true` for a commit, `false` for an action, in making order.
    order: Vec<bool>,
    commits: Vec<Vec<String>>,
    actions: Vec<String>,
    /// The PR of the peer's own chain after each commit.
    pr: String,
}

/// Build the history `order` describes on a fresh chain of `g`.
async fn history(g: &Kp, order: &[bool]) -> History {
    let mut peer = Chain::new(g).await;
    let (mut commits, mut actions) = (Vec::new(), Vec::new());
    for (i, is_commit) in order.iter().enumerate() {
        let now = T + 100 + 10 * i64::try_from(i).expect("small");
        if *is_commit {
            commits.push(peer.commit(&kp(), now).await);
        } else {
            actions.push(peer.action("cyphr.me/app/post/create", now).await);
        }
    }
    History {
        peer_pg: peer.pg(),
        genesis: peer.genesis_commit.clone(),
        order: order.to_vec(),
        commits,
        actions,
        pr: peer.principal.pr_tagged().expect("pr"),
    }
}

/// A patch body of the genesis commit, then `commits`, with every action
/// in the `actions` member.
fn payload_form(h: &History, commits: &[Vec<String>]) -> Vec<u8> {
    let mut all = vec![h.genesis.clone()];
    all.extend_from_slice(commits);
    let mut body: Value = serde_json::from_slice(&patch_body(&all)).expect("patch json");
    body["payload"]["actions"] = h.actions.iter().map(|a| json!({ "blobs": [a] })).collect();
    serde_json::to_vec(&body).expect("json")
}

/// A patch body with each action as an action-only entry, in making order.
fn entry_form(h: &History) -> Vec<u8> {
    let (mut commits, mut actions) = (h.commits.iter(), h.actions.iter());
    let mut all = vec![h.genesis.clone()];
    for is_commit in &h.order {
        if *is_commit {
            all.push(commits.next().expect("a commit").clone());
        } else {
            all.push(vec![actions.next().expect("an action").clone()]);
        }
    }
    patch_body(&all)
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
}

/// Orders of `k` commits and `j` actions in every placement proptest picks.
fn orders() -> impl Strategy<Value = Vec<bool>> {
    (1usize..=4, 0usize..=3).prop_flat_map(|(k, j)| {
        let mut v = vec![true; k];
        v.extend(vec![false; j]);
        Just(v).prop_shuffle()
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// An honest peer's history, whatever the placement of its action-only
    /// bundles, follows; following again against the unchanged peer
    /// succeeds and leaves the held chain as it was; and the held height is
    /// the commit count plus genesis.
    ///
    /// Pin: green today (held and decoded order agree on an unchanged
    /// peer); red if `follow` reports a `Fork` on honest data after an
    /// action-only bundle.
    #[test]
    fn honest_action_placement_follows_and_refollows(order in orders()) {
        runtime().block_on(async {
            let g = kp();
            let h = history(&g, &order).await;
            let k = h.commits.len();
            let pipe = Pipe::new(payload_form(&h, &h.commits));
            let mut held = PeerChain::pin(&h.peer_pg, g.domain_key(T)).await;
            let first = held.follow(&pipe).await;
            prop_assert!(first.is_ok(), "first follow of {:?}: {:?}", order, first);
            let tip = held.held_tip().expect("tip");
            prop_assert_eq!(tip.commits, k + 1);
            prop_assert_eq!(&tip.pr, &h.pr);
            let second = held.follow(&pipe).await;
            prop_assert!(second.is_ok(), "second follow of {:?}: {:?}", order, second);
            prop_assert_eq!(held.held_tip().expect("tip"), tip);
            Ok::<(), TestCaseError>(())
        })?;
    }

    /// A peer that served some of its commits and the actions, then grew,
    /// is followed to its new tip: an action-only bundle held does not turn
    /// the next commit into a rival.
    ///
    /// Turns red if the held action is compared against the new commit at
    /// its entry position.
    #[test]
    #[ignore = "RED(follow-honest-actions-no-false-fork): follow numbers an action-only bundle by entry position and compares it against a commit"]
    fn a_peer_that_grows_after_serving_actions_is_followed(order in orders()) {
        runtime().block_on(async {
            let g = kp();
            let h = history(&g, &order).await;
            let k = h.commits.len();
            let pipe = Pipe::new(payload_form(&h, &h.commits[..1]));
            let mut held = PeerChain::pin(&h.peer_pg, g.domain_key(T)).await;
            // The actions were made at any point, so the early patch may be
            // judged only at its own commits: a refusal here is not the
            // property, the growth below is.
            let _ = held.follow(&pipe).await;
            pipe.serve(payload_form(&h, &h.commits));
            let grown = held.follow(&pipe).await;
            prop_assert!(grown.is_ok(), "growth of {:?}: {:?}", order, grown);
            let tip = held.held_tip().expect("tip");
            prop_assert_eq!(tip.commits, k + 1);
            prop_assert_eq!(&tip.pr, &h.pr);
            Ok::<(), TestCaseError>(())
        })?;
    }

    /// Serving the same actions as action-only entries among the commits
    /// (the other wire form) follows to the writer's own tip as well: the
    /// two forms agree on the outcome and the held height.
    ///
    /// Turns red if one wire form follows and the other does not.
    #[test]
    fn both_wire_forms_reach_the_same_tip(order in orders()) {
        runtime().block_on(async {
            let g = kp();
            let h = history(&g, &order).await;
            let k = h.commits.len();
            let mut tips = Vec::new();
            for body in [payload_form(&h, &h.commits), entry_form(&h)] {
                let pipe = Pipe::new(body);
                let mut held = PeerChain::pin(&h.peer_pg, g.domain_key(T)).await;
                let followed = held.follow(&pipe).await;
                prop_assert!(followed.is_ok(), "follow of {:?}: {:?}", order, followed);
                let tip = held.held_tip().expect("tip");
                prop_assert_eq!(&tip.pr, &h.pr);
                tips.push(tip.commits);
            }
            prop_assert_eq!(tips, vec![k + 1, k + 1]);
            Ok::<(), TestCaseError>(())
        })?;
    }
}

/// A rewritten action in the `actions` member is still a `Fork` after the
/// honest history was held, and the held chain is unchanged.
///
/// Pin: guards the fix, which must compare by commit position without
/// letting a rewritten action through.
#[tokio::test]
async fn a_rewritten_served_action_is_a_fork() {
    let g = kp();
    let h = history(&g, &[true, false]).await;
    let mut peer = Chain::new(&g).await;
    let _ = peer.commit(&kp(), T + 100).await;
    let rewrite = peer.action("cyphr.me/app/post/create", T + 999).await;
    let pipe = Pipe::new(payload_form(&h, &h.commits));
    let mut held = PeerChain::pin(&h.peer_pg, g.domain_key(T)).await;
    held.follow(&pipe).await.expect("honest history follows");
    let tip = held.held_tip().expect("tip");

    let mut body: Value = serde_json::from_slice(&payload_form(&h, &h.commits)).expect("json");
    body["payload"]["actions"] = json!([{ "blobs": [rewrite] }]);
    pipe.serve(serde_json::to_vec(&body).expect("json"));
    let forked = held.follow(&pipe).await;
    assert!(
        matches!(forked, Err(PeerFailure::Fork { .. })),
        "a rewritten action is a fork: {forked:?}"
    );
    assert_eq!(held.held_tip().expect("tip"), tip);
}
