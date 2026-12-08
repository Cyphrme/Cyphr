//! A relying party reads a commit signed through an embedded principal as
//! the engine does: it never extends a branch at a fork (SPEC 15.8, Rule F,
//! fail closed). A holds `{alice}` and embeds B (keys `bob`, `carol`); a
//! rival to A's second commit contests it, and A's next commit is signed
//! by `carol` through B, or by `alice` herself.

mod common;
#[path = "common/embedded.rs"]
mod embedded;
#[path = "common/gossip.rs"]
mod gossip;

use common::*;
use cyphr::Tracking;
use cyphr::fork::{Authorship, Consensus, Held, Via, assessment};
use embedded::*;
use test_fixtures::fork::digest;

/// A rival of `over`'s commit at `position`, signed directly by `by`.
fn rival_of(position: u64, over: &Held, by: &Kp) -> Held {
    Held::new(
        position,
        digest("rival"),
        over.parent().clone(),
        digest("rival-pr"),
        Authorship::from_parts(vec![by.tmb.clone()], vec![], Via::Direct).expect("a signer"),
    )
    .expect("a commit")
}

/// The record's commits for A, then a rival to A's embedding commit that
/// nothing extends, read through the fork rule.
async fn verdict_with(extender_is_carol: bool) -> (bool, Consensus) {
    let (alice, bob, carol, dave) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let b = b_of(&bob, &carol).await;
    let member = b.genesis_pr();
    let (mut a, mut line, a_pg) = a_embedding(&alice, &member).await;
    a.reveal_embedded(&member, Tracking::Pin(Box::new(b.pin(T0 + 15))))
        .expect("reveal B");
    let by = if extender_is_carol { &carol } else { &alice };
    add_key(&mut a, &mut line, by, &dave, T0 + 20)
        .await
        .expect("the extension");

    let peers = [Peer::serving(&[(&a_pg, &line), (&b.pg, &b.line)])];
    let (record, ..) = pull_a_located(&peers, &a_pg, &alice).await;
    let mut held = record.commits_from(0);
    assert_eq!(held.len(), 3, "genesis, the embedding, the extension");
    let via = held[2].authorship().via() == cyphr::fork::Via::Embedded;
    let rival = rival_of(1, &held[1], &alice);
    held.push(rival);
    (via, assessment(&held, &[]).consensus)
}

/// Claim: a commit by an embedded key is marked and does not extend, so the
/// rival's contest with it stands in Error; one by A's own key extends, so
/// the rival is abandoned.
///
/// Turns red if the record leaves the mark unset: the embedded extension
/// then settles the contest and the relying party reads Active where the
/// engine reads Error.
#[tokio::test]
async fn an_embedded_signed_commit_does_not_extend_at_a_fork() {
    assert_eq!(verdict_with(true).await, (true, Consensus::Error));
    assert_eq!(verdict_with(false).await, (false, Consensus::Active));
}

/// The mark is read against the state a commit was judged against, not the
/// chain's tip: `carol` signs the third commit through B, and A adds her as
/// a direct key only afterwards. The engine judged that commit against a
/// state where she was no direct key, so it never extends; a relying party
/// reading `carol` at the tip would take her for A's own and let it extend.
async fn late_direct_verdict() -> (bool, Consensus) {
    let (alice, bob, carol, dave, frank) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let b = b_of(&bob, &carol).await;
    let member = b.genesis_pr();
    let (mut a, mut line, a_pg) = a_embedding(&alice, &member).await;
    a.reveal_embedded(&member, Tracking::Pin(Box::new(b.pin(T0 + 15))))
        .expect("reveal B");
    add_key(&mut a, &mut line, &alice, &frank, T0 + 10)
        .await
        .expect("A's own commit");
    add_key(&mut a, &mut line, &carol, &dave, T0 + 20)
        .await
        .expect("carol signs through B");
    add_key(&mut a, &mut line, &alice, &carol, T0 + 30)
        .await
        .expect("A adds carol directly, afterwards");

    let peers = [Peer::serving(&[(&a_pg, &line), (&b.pg, &b.line)])];
    let (record, ..) = pull_a_located(&peers, &a_pg, &alice).await;
    let mut held = record.commits_from(0);
    assert_eq!(held.len(), 5, "genesis, embedding, three commits");
    let via = held[3].authorship().via() == cyphr::fork::Via::Embedded;
    let rival = rival_of(2, &held[2], &alice);
    held.push(rival);
    (via, assessment(&held, &[]).consensus)
}

/// Turns red if the mark is read against the chain's tip state: `carol` is
/// then a direct key, the commit extends, and the contest is Active.
#[tokio::test]
async fn the_mark_is_read_against_the_commits_own_state() {
    assert_eq!(late_direct_verdict().await, (true, Consensus::Error));
}
