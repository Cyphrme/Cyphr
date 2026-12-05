//! The pull step replays a principal's chain honouring embedded signers at
//! depth (SPEC 10.3, 10.5, 10.7). A embeds B, B embeds C, and a commit of A
//! is signed by `dan`, a key of C; the peer serves the three chains by
//! principal and answers `/tip?pr=` for each. A's local commit is built
//! against a stand-in B that holds `dan` directly and shares the real B's
//! genesis PR; the bytes do not record the path, so the verifier is the
//! judge. The retrieval tests read the peer's request log.

mod common;
#[path = "common/embedded.rs"]
mod embedded;
#[path = "common/gossip.rs"]
mod gossip;

use common::*;
use cyphr::{PrincipalGenesis, Tracking};
use cyphr_net::PeerStanding;
use embedded::*;

/// A (`alice`) whose commit by `dan` of C goes through B (`bob`, with C
/// embedded by `named`: C's PR or its PG).
struct World {
    alice: Kp,
    a_pg: PrincipalGenesis,
    a_line: Line,
    b: B,
    c: (cyphr::Principal, Line, PrincipalGenesis),
}

async fn world(by_pg: bool, dan_commits: usize) -> World {
    let (alice, bob, carol, eve, dan) = (kp(), kp(), kp(), kp(), kp());
    let c = genesis_over(&eve, &[&dan]).await;
    let named = if by_pg {
        c.2.to_string()
    } else {
        c.1.prs[0].clone()
    };
    let mut b = b_of(&bob, &carol).await;
    step(
        &mut b.principal,
        &mut b.line,
        &bob,
        "AT/KT/nonce/create",
        &named,
        None,
        T0 + 2,
    )
    .await
    .expect("B embeds C");
    // The stand-in holds `dan` where the real B holds C.
    let mut stand_in = b_of(&bob, &carol).await;
    add_key(
        &mut stand_in.principal,
        &mut stand_in.line,
        &bob,
        &dan,
        T0 + 2,
    )
    .await
    .expect("stand-in holds dan");
    let member = stand_in.genesis_pr();
    assert_eq!(member, b.genesis_pr(), "one genesis PR for both");
    let (mut a, mut a_line, a_pg) = a_embedding(&alice, &member).await;
    a.reveal_embedded(&member, Tracking::Pin(Box::new(stand_in.pin(T0 + 15))))
        .expect("reveal B");
    for i in 0..dan_commits {
        let new = kp();
        add_key(
            &mut a,
            &mut a_line,
            &dan,
            &new,
            T0 + 20 + i64::try_from(i).expect("small"),
        )
        .await
        .expect("dan signs for A against the stand-in");
    }
    World {
        alice,
        a_pg,
        a_line,
        b,
        c,
    }
}

impl World {
    fn peer(&self) -> Peer {
        Peer::serving(&[
            (&self.a_pg, &self.a_line),
            (&self.b.pg, &self.b.line),
            (&self.c.2, &self.c.1),
        ])
    }
}

fn holds_all(record: &cyphr_net::Record, line: &Line) -> bool {
    record
        .tip()
        .is_some_and(|t| t.commits == line.entries.len())
}

/// Claim (SPEC 10.3, 10.5): a commit of A signed by a key of C replays
/// through B, with C located by the PR B committed and anchored by it: the
/// record holds A at its tip. Control: when B names C by PG alone, with no
/// anchor, C authorizes nothing, the commit is refused, and no `pg=`
/// request for C went out.
///
/// Turns red at the first assertion: the pull step resolves one level, so
/// `dan` is an unknown key and the peer `Failed`s at the commit.
#[tokio::test]
#[ignore = "RED(embedding-is-transitive): the pull step resolves one level, so a key of C is an \
            unknown key on A"]
async fn a_commit_signed_through_two_hops_replays() {
    let w = world(false, 1).await;
    let peers = [w.peer()];
    let (record, report) = pull_a(&peers, &w.a_pg, &w.alice).await;
    let standing = &report.peers[0].standing;
    assert!(
        !matches!(standing, PeerStanding::Failed(_)),
        "the peer must not fail: {standing:?}"
    );
    assert!(
        holds_all(&record, &w.a_line),
        "the record holds A at its tip"
    );

    let unanchored = world(true, 1).await;
    let peers = [unanchored.peer()];
    let (record, report) = pull_a(&peers, &unanchored.a_pg, &unanchored.alice).await;
    assert!(
        matches!(
            replay_failures(&report).as_slice(),
            [(2, cyphr::Error::UnknownKey)]
        ),
        "a PG-only member at depth authorizes nothing: {:?}",
        report.peers[0].standing
    );
    assert!(!holds_all(&record, &unanchored.a_line));
    assert!(
        !peers[0].was_asked_for(&unanchored.c.2),
        "C's chain was requested with no anchor: {:?}",
        peers[0].seen()
    );
}

/// The requests that named principal `member` by PG or by one of its PRs.
fn asks_for(peer: &Peer, pg: &PrincipalGenesis, prs: &[String]) -> usize {
    peer.seen()
        .iter()
        .filter(|t| {
            t.contains(&format!("pg={pg}"))
                || prs.iter().any(|p| t.starts_with(&format!("/tip?pr={p}")))
        })
        .count()
}

/// Claim (retrieval budget, once per round): B is located and pulled once
/// per peer per round, however many commits of A pass through it: 2 and 8
/// commits by `carol` cost the same requests for B.
///
/// Pin: green today, closed by the per-instance memo of located members.
/// Turns red if B is re-pulled per replayed commit.
#[tokio::test]
async fn a_member_is_pulled_once_however_many_commits_pass_through_it() {
    let mut counts = Vec::new();
    for commits in [2usize, 8] {
        let (alice, bob, carol) = (kp(), kp(), kp());
        let b = b_of(&bob, &carol).await;
        let member = b.genesis_pr();
        let (mut a, mut a_line, a_pg) = a_embedding(&alice, &member).await;
        a.reveal_embedded(&member, Tracking::Pin(Box::new(b.pin(T0 + 15))))
            .expect("reveal B");
        for i in 0..commits {
            let new = kp();
            add_key(
                &mut a,
                &mut a_line,
                &carol,
                &new,
                T0 + 20 + i64::try_from(i).expect("small"),
            )
            .await
            .expect("carol signs for A");
        }
        let peers = [Peer::serving(&[(&a_pg, &a_line), (&b.pg, &b.line)])];
        let (record, _) = pull_a(&peers, &a_pg, &alice).await;
        assert!(holds_all(&record, &a_line), "the control replays whole");
        counts.push(asks_for(&peers[0], &b.pg, &b.line.prs));
    }
    assert_eq!(counts[0], counts[1], "requests for B by 2 and 8 commits");
}

/// A embeds `members` principals one commit each, each a bare genesis; the
/// peer serves them all (or, with `impostors`, locates each member's PR at
/// another chain). Returns the number of requests that named a member
/// chain and whether the record kept A whole.
async fn width(members: usize, impostors: bool) -> (usize, bool, usize) {
    let alice = kp();
    let (mut a, mut a_line, a_pg) = genesis_over_alice(&alice).await;
    let mut served: Vec<(PrincipalGenesis, Line)> = Vec::new();
    let mut named: Vec<(String, PrincipalGenesis)> = Vec::new();
    for i in 0..members {
        let opener = kp();
        let (_, line, pg) = genesis_over(&opener, &[]).await;
        let pr = line.prs[0].clone();
        step(
            &mut a,
            &mut a_line,
            &alice,
            "AT/KT/nonce/create",
            &pr,
            None,
            T0 + 1 + i64::try_from(i).expect("small"),
        )
        .await
        .expect("A embeds a member");
        if impostors {
            let other = kp();
            let (_, fake, fake_pg) = genesis_over(&other, &[]).await;
            named.push((pr, fake_pg.clone()));
            served.push((fake_pg, fake));
        } else {
            served.push((pg, line));
        }
    }
    let mut lines: Vec<(&PrincipalGenesis, &Line)> = vec![(&a_pg, &a_line)];
    lines.extend(served.iter().map(|(pg, line)| (pg, line)));
    let mut peer = Peer::serving(&lines);
    for (pr, as_pg) in &named {
        peer = peer.locating(pr, as_pg);
    }
    let peers = [peer];
    let (record, _, located) = pull_a_located(&peers, &a_pg, &alice).await;
    let asked = peers[0]
        .seen()
        .iter()
        .filter(|t| t.contains("/patch?pg=") && !t.contains(&format!("pg={a_pg}")))
        .count();
    (
        asked,
        holds_all(&record, &a_line),
        located.iter().filter(|r| r.tip().is_some()).count(),
    )
}

async fn genesis_over_alice(alice: &Kp) -> (cyphr::Principal, Line, PrincipalGenesis) {
    genesis_over(alice, &[]).await
}

/// Claim (retrieval budget, bound independent of graph size): A embeds 32
/// and then 64 principals; the chain pulls for members are the same for
/// both, and A's own-key commits replay whole.
///
/// Pin: green today, closed by the located-member cap of one round. Turns
/// red if the number of member chains pulled grows with the members named.
#[tokio::test]
async fn member_pulls_do_not_grow_with_the_graph() {
    let (narrow, narrow_whole, _) = width(32, false).await;
    let (wide, wide_whole, _) = width(64, false).await;
    assert!(narrow_whole && wide_whole, "A's own commits replay whole");
    assert_eq!(narrow, wide, "member chain pulls at 32 and 64 members");
}

/// Claim (retrieval budget, a lying peer): a peer that locates 40 distinct
/// members at 40 impostor chains costs no more chain pulls than the same
/// graph with honest peers at 40, and no impostor chain is kept (each
/// fails the PR anchor).
///
/// Pin: green today, closed by the located-member cap and the PR anchor.
/// Turns red if impostor chains are pulled without bound or kept.
#[tokio::test]
async fn a_lying_peer_costs_a_bounded_number_of_pulls_and_keeps_nothing() {
    let (honest, ..) = width(40, false).await;
    let (lying, whole, kept) = width(40, true).await;
    assert!(whole, "A's own commits replay whole");
    assert!(lying <= honest, "impostor pulls {lying} against {honest}");
    assert_eq!(kept, 0, "no impostor chain is kept");
}

/// Claim (SPEC 6.5, 10.7, history replay): B removes `carol` after A's
/// commit by her was made, and A's pulled history still replays: the
/// commit is judged by B's key history at its own `now`.
///
/// Turns red because the pull step judges the commit against B's tip,
/// where `carol` is gone: the peer `Failed`s at the commit.
#[tokio::test]
#[ignore = "RED(history-replays-at-commit-now): the pulled commit's embedded signer is judged at \
            B's tip, where carol is gone"]
async fn a_later_removal_by_b_does_not_unreplay_a_commit() {
    let (alice, bob, carol, dave) = (kp(), kp(), kp(), kp());
    let mut b = b_of(&bob, &carol).await;
    let member = b.genesis_pr();
    let (mut a, mut a_line, a_pg) = a_embedding(&alice, &member).await;
    a.reveal_embedded(&member, Tracking::Pin(Box::new(b.pin(T0 + 15))))
        .expect("reveal B");
    add_key(&mut a, &mut a_line, &carol, &dave, T0 + 20)
        .await
        .expect("carol signs for A while B holds her");
    b.remove(&carol, &bob, T0 + 30).await;

    let peers = [Peer::serving(&[(&a_pg, &a_line), (&b.pg, &b.line)])];
    let (record, report) = pull_a(&peers, &a_pg, &alice).await;
    assert!(
        replay_failures(&report).is_empty(),
        "the earlier commit replays: {:?}",
        report.peers[0].standing
    );
    assert!(holds_all(&record, &a_line), "the record holds A at its tip");
}
