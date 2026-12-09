//! The pull step replays a principal's chain honouring embedded signers
//! (SPEC 10.3, 10.5, 10.7). Principal A embeds principal B (keys `bob` and
//! `carol`) in its Key Tree, and a commit of A is signed by `carol`. The
//! verifier starts from A's genesis key and the peers, and the peers serve
//! A's and B's chains by principal.

mod common;
#[path = "common/embedded.rs"]
mod embedded;
#[path = "common/gossip.rs"]
mod gossip;

use common::*;
use cyphr::Tracking;
use cyphr_net::PeerStanding;
use embedded::*;

/// Claim (SPEC 10.3): a commit signed by a key an embedded principal holds
/// replays through the pull step as it did at ingest: the peer is not
/// `Failed` and the record holds A at its tip.
///
/// Turns red if: the pull step replays with no view of the embedded
/// principal, so the `carol`-signed commit is `UnknownKey` and the peer
/// `Failed`s at that commit.
/// End-to-end scenario: yes (real chains, a signed front, the pull step).
#[tokio::test]
async fn a_commit_signed_by_an_embedded_key_replays() {
    let (alice, bob, carol, dave) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let b = b_of(&bob, &carol).await;
    let member = b.genesis_pr();
    let (mut a, mut a_line, a_pg) = a_embedding(&alice, &member).await;
    a.reveal_embedded(&member, Tracking::Pin(Box::new(b.pin(T0 + 15))))
        .expect("reveal B");
    add_key(&mut a, &mut a_line, &carol, &dave, T0 + 20)
        .await
        .expect("carol signs for A through the pinned tip");

    let peers = [Peer::serving(&[(&a_pg, &a_line), (&b.pg, &b.line)])];
    let (record, report) = pull_a(&peers, &a_pg, &alice).await;

    let standing = &report.peers[0].standing;
    assert!(
        !matches!(standing, PeerStanding::Failed(_)),
        "the peer must not fail: {standing:?}"
    );
    let tip = record.tip().expect("the record holds A");
    assert_eq!(tip.commits, a_line.entries.len());
    assert_eq!(tip.commit_id.to_string(), a_line.tip());
}

/// Claim (SPEC 10.3, 10.5): B removed `carol` before the `now` of A's
/// commit, so the commit is refused as a key B no longer authorizes
/// (`KeyRevoked`, the signer named by the core's refusal), never as an
/// unknown key and never as a transport fault. B's key history at the
/// commit's `now` decides.
///
/// Turns red if: the pull step has no view of B (`UnknownKey`), or judges
/// by B's state at the wrong time and accepts the commit.
/// End-to-end scenario: yes.
#[tokio::test]
async fn a_key_the_embedded_principal_removed_is_refused_as_revoked() {
    let (alice, bob, carol, dave) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let mut b = b_of(&bob, &carol).await;
    let member = b.genesis_pr();
    let (mut a, mut a_line, a_pg) = a_embedding(&alice, &member).await;
    // A's builder pinned B while `carol` was B's key; the verifier sees
    // B's chain with the removal dated before A's commit.
    a.reveal_embedded(&member, Tracking::Pin(Box::new(b.pin(T0 + 15))))
        .expect("reveal B");
    add_key(&mut a, &mut a_line, &carol, &dave, T0 + 20)
        .await
        .expect("carol signed for A while B held her");
    b.remove(&carol, &bob, T0 + 15).await;

    let peers = [Peer::serving(&[(&a_pg, &a_line), (&b.pg, &b.line)])];
    let (record, report) = pull_a(&peers, &a_pg, &alice).await;

    let failures = replay_failures(&report);
    assert!(
        matches!(failures.as_slice(), [(2, cyphr::Error::KeyRevoked)]),
        "the carol-signed commit (position 2) is refused as KeyRevoked: {:?}",
        report.peers[0].standing
    );
    assert!(
        record
            .tip()
            .is_none_or(|t| t.commits < a_line.entries.len()),
        "the refused commit is not held"
    );
}

/// Claim (SPEC 10.5, 11.1): B is in `Error` (two peers show a fork of B),
/// so the commit signed by B's key fails as `EmbeddedErrored`, while A's
/// own-key commit before it still replays (the refusal is at position 3).
///
/// Turns red if: the pull step has no view of B (`UnknownKey`), or B's
/// `Error` does not reach A's commit and it is accepted.
/// End-to-end scenario: yes (two peers serving rival chains of B).
#[tokio::test]
async fn a_forked_embedded_principal_refuses_its_signers() {
    let (alice, bob, carol, dave, eve, frank) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let b = b_of(&bob, &carol).await;
    let member = b.genesis_pr();
    let (mut a, mut a_line, a_pg) = a_embedding(&alice, &member).await;
    add_key(&mut a, &mut a_line, &alice, &frank, T0 + 2)
        .await
        .expect("A's own key commit");
    a.reveal_embedded(&member, Tracking::Pin(Box::new(b.pin(T0 + 15))))
        .expect("reveal B");
    add_key(&mut a, &mut a_line, &carol, &dave, T0 + 20)
        .await
        .expect("carol signed for A");

    // Two peers hold B's genesis and then two commits over one `pre`.
    let (mut left, mut right) = (b_of(&bob, &carol).await, b_of(&bob, &carol).await);
    assert_eq!(left.line.tip(), right.line.tip(), "one shared genesis");
    add_key(&mut left.principal, &mut left.line, &bob, &eve, T0 + 5)
        .await
        .expect("left branch");
    add_key(&mut right.principal, &mut right.line, &bob, &frank, T0 + 6)
        .await
        .expect("right branch");
    let peers = [
        Peer::serving(&[(&a_pg, &a_line), (&left.pg, &left.line)]),
        Peer::serving(&[(&a_pg, &a_line), (&right.pg, &right.line)]),
    ];
    let (record, report) = pull_a(&peers, &a_pg, &alice).await;

    let failures = replay_failures(&report);
    assert!(
        !failures.is_empty()
            && failures
                .iter()
                .all(|(at, why)| *at == 3 && matches!(why, cyphr::Error::EmbeddedErrored)),
        "the carol-signed commit (position 3) fails as EmbeddedErrored on every refusing peer: \
         {failures:?}"
    );
    assert!(
        record
            .tip()
            .is_none_or(|t| t.commits < a_line.entries.len()),
        "the refused commit is not held"
    );
}

/// Pin (SPEC 10.7 and the fail-closed rule for a PG-only member): A names
/// B by its PG only and the verifier holds no anchor for B, so the member
/// is unavailable, the `carol`-signed commit is refused (`UnknownKey`), and
/// the verifier asks where the member is but stops there: no request for
/// B's chain goes out. It turns red if a resolver pulls a chain it has no
/// anchor for, never asks, or lets the commit through.
#[tokio::test]
async fn a_pg_only_member_with_no_anchor_fails_closed_unrequested() {
    let (alice, bob, carol, dave) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let b = b_of(&bob, &carol).await;
    let member = b.pg.to_string();
    let (mut a, mut a_line, a_pg) = a_embedding(&alice, &member).await;
    a.reveal_embedded(&member, Tracking::Pin(Box::new(b.pin(T0 + 15))))
        .expect("reveal B");
    add_key(&mut a, &mut a_line, &carol, &dave, T0 + 20)
        .await
        .expect("carol signed for A");

    let peers = [Peer::serving(&[(&a_pg, &a_line), (&b.pg, &b.line)])];
    let (record, report) = pull_a(&peers, &a_pg, &alice).await;

    let failures = replay_failures(&report);
    assert!(
        matches!(failures.as_slice(), [(2, cyphr::Error::UnknownKey)]),
        "an unanchored member authorizes nothing: {:?}",
        report.peers[0].standing
    );
    assert!(
        !peers[0].was_asked_for(&b.pg),
        "B's chain was requested with no anchor: {:?}",
        peers[0].seen()
    );
    assert!(
        peers[0].was_located(&member),
        "the member was never located: {:?}",
        peers[0].seen()
    );
    assert!(
        record
            .tip()
            .is_none_or(|t| t.commits < a_line.entries.len()),
        "the refused commit is not held"
    );
}

/// Pin (SPEC 10.3, opener confusion): A embeds B by a committed PR, and
/// the peer serves another opener's chain over the same key set, which
/// derives B's PG too. That chain is not B (it names no PR A committed),
/// so A's commit signed by `carol` is refused (`UnknownKey`). It turns red
/// if a resolver adopts a chain by its PG alone.
#[tokio::test]
async fn another_openers_chain_under_the_same_pg_is_not_the_member() {
    let (alice, bob, carol, dave) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let b = b_of(&bob, &carol).await;
    let (_, impostor, impostor_pg) = genesis_over(&carol, &[&bob]).await;
    assert_eq!(impostor_pg, b.pg, "one key set, one PG");
    assert_ne!(impostor.tip(), b.line.tip(), "but a different chain");
    let member = b.genesis_pr();
    let (mut a, mut a_line, a_pg) = a_embedding(&alice, &member).await;
    a.reveal_embedded(&member, Tracking::Pin(Box::new(b.pin(T0 + 15))))
        .expect("reveal B");
    add_key(&mut a, &mut a_line, &carol, &dave, T0 + 20)
        .await
        .expect("carol signed for A");

    let peers = [Peer::serving(&[
        (&a_pg, &a_line),
        (&impostor_pg, &impostor),
    ])];
    let (record, report) = pull_a(&peers, &a_pg, &alice).await;

    let failures = replay_failures(&report);
    assert!(
        matches!(failures.as_slice(), [(2, cyphr::Error::UnknownKey)]),
        "the other opener's chain must not authorize carol: {:?}",
        report.peers[0].standing
    );
    assert!(
        record
            .tip()
            .is_none_or(|t| t.commits < a_line.entries.len()),
        "the refused commit is not held"
    );
}

/// Pin (SPEC 10.5, acceptance wins): a commit signed by a key A itself
/// holds replays whatever B shows: unavailable, forked, or having removed
/// that same key. Embedding never withdraws an own-key grant. It turns red
/// if B's refusal reaches a key A's own key set accepts.
#[tokio::test]
async fn an_own_key_commit_replays_whatever_the_embedded_principal_shows() {
    let (alice, bob, carol, dave, eve, frank) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let b = b_of(&bob, &carol).await;
    let member = b.genesis_pr();
    // `carol` is A's own key too: alice adds it, then it signs for A.
    let (mut a, mut a_line, a_pg) = a_embedding(&alice, &member).await;
    add_key(&mut a, &mut a_line, &alice, &carol, T0 + 2)
        .await
        .expect("A adds carol");
    add_key(&mut a, &mut a_line, &carol, &dave, T0 + 20)
        .await
        .expect("carol signs for A");

    let mut removed = b_of(&bob, &carol).await;
    removed.remove(&carol, &bob, T0 + 15).await;
    let (mut left, mut right) = (b_of(&bob, &carol).await, b_of(&bob, &carol).await);
    add_key(&mut left.principal, &mut left.line, &bob, &eve, T0 + 5)
        .await
        .expect("left branch");
    add_key(&mut right.principal, &mut right.line, &bob, &frank, T0 + 6)
        .await
        .expect("right branch");

    let unavailable = [Peer::serving(&[(&a_pg, &a_line)])];
    let revoked = [Peer::serving(&[
        (&a_pg, &a_line),
        (&removed.pg, &removed.line),
    ])];
    let forked = [
        Peer::serving(&[(&a_pg, &a_line), (&left.pg, &left.line)]),
        Peer::serving(&[(&a_pg, &a_line), (&right.pg, &right.line)]),
    ];
    for (what, peers) in [
        ("unavailable", &unavailable[..]),
        ("revoked", &revoked[..]),
        ("forked", &forked[..]),
    ] {
        let (record, report) = pull_a(peers, &a_pg, &alice).await;
        let failed: Vec<_> = report
            .peers
            .iter()
            .filter(|o| matches!(o.standing, PeerStanding::Failed(_)))
            .map(|o| format!("{:?}", o.standing))
            .collect();
        assert!(failed.is_empty(), "B {what}: a peer failed: {failed:?}");
        assert_eq!(
            record.tip().expect("held").commits,
            a_line.entries.len(),
            "B {what}: A's own-key commit is held"
        );
    }
}

/// Claim (SPEC 10.3, 10.7): the verifier locates an embedded principal by
/// asking the peers where B's committed PR is, but a peer's answer only
/// decides what to fetch: a peer that locates the PR at another chain (an
/// opener's rival under B's PG, or A's own chain) authorizes nothing, so
/// the `carol`-signed commit is refused (`UnknownKey`) and the locate was
/// asked.
///
/// Turns red if: the verifier never asks where the PR is (no
/// `/tip?pr=` request), or adopts the chain a peer points at without
/// checking that it held the PR, and accepts the commit.
/// End-to-end scenario: yes.
#[tokio::test]
async fn a_peer_that_locates_the_pr_at_another_chain_authorizes_nothing() {
    let (alice, bob, carol, dave) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let b = b_of(&bob, &carol).await;
    let (_, impostor, impostor_pg) = genesis_over(&carol, &[&bob]).await;
    assert_eq!(impostor_pg, b.pg, "one key set, one PG");
    let member = b.genesis_pr();
    let (mut a, mut a_line, a_pg) = a_embedding(&alice, &member).await;
    a.reveal_embedded(&member, Tracking::Pin(Box::new(b.pin(T0 + 15))))
        .expect("reveal B");
    add_key(&mut a, &mut a_line, &carol, &dave, T0 + 20)
        .await
        .expect("carol signed for A");

    // One peer points the PR at the rival under B's PG, one at A itself.
    let at_rival = Peer::serving(&[(&a_pg, &a_line), (&impostor_pg, &impostor)])
        .locating(&member, &impostor_pg);
    let at_a = Peer::serving(&[(&a_pg, &a_line), (&b.pg, &b.line)]).locating(&member, &a_pg);
    for (what, peer) in [("rival", at_rival), ("A itself", at_a)] {
        let peers = [peer];
        let (record, report) = pull_a(&peers, &a_pg, &alice).await;
        assert!(
            peers[0].was_located(&member),
            "located at {what}: no peer was asked where the PR is: {:?}",
            peers[0].seen()
        );
        let failures = replay_failures(&report);
        assert!(
            matches!(failures.as_slice(), [(2, cyphr::Error::UnknownKey)]),
            "located at {what}: {:?}",
            report.peers[0].standing
        );
        assert!(
            record
                .tip()
                .is_none_or(|t| t.commits < a_line.entries.len()),
            "located at {what}: the refused commit is not held"
        );
    }
}

/// Pin for the anchor check itself (the held-PR anchor, not the core's
/// `names` filter that also yields `UnknownKey`): when a peer locates B's
/// PR at a chain that never held it, the record the source opened for that
/// member holds nothing of the rival, so no chain a lie chose is kept as
/// B. It turns red if the anchor stops refusing a chain that lacks the PR.
#[tokio::test]
async fn a_chain_that_never_held_the_pr_is_not_kept_as_the_member() {
    let (alice, bob, carol, dave) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let b = b_of(&bob, &carol).await;
    let (_, impostor, impostor_pg) = genesis_over(&carol, &[&bob]).await;
    assert_eq!(impostor_pg, b.pg, "one key set, one PG");
    let member = b.genesis_pr();
    let (mut a, mut a_line, a_pg) = a_embedding(&alice, &member).await;
    a.reveal_embedded(&member, Tracking::Pin(Box::new(b.pin(T0 + 15))))
        .expect("reveal B");
    add_key(&mut a, &mut a_line, &carol, &dave, T0 + 20)
        .await
        .expect("carol signed for A");

    let peers = [
        Peer::serving(&[(&a_pg, &a_line), (&impostor_pg, &impostor)])
            .locating(&member, &impostor_pg),
    ];
    let (_, _, located) = pull_a_located(&peers, &a_pg, &alice).await;

    assert!(
        peers[0].was_located(&member),
        "the member was never located: {:?}",
        peers[0].seen()
    );
    let kept: Vec<_> = located
        .iter()
        .filter(|record| record.tip().is_some())
        .map(|record| (record.principal_id().to_string(), record.tip()))
        .collect();
    assert!(
        kept.is_empty(),
        "a rival chain was kept as the member: {kept:?}"
    );
}

/// Claim (SPEC 10.3, 10.7): a member that is a PG names no one chain, so
/// whichever of the PG's digest variants A spells it by, no chain is kept
/// as that member. B's key set mixes algorithms, so its PG has two
/// variants; A embeds the one that is not printed first, a peer locates it
/// at the canonical PG, and another opener's chain over the same key set
/// is served there. Nothing is authorized (the `carol`-signed commit is
/// refused, `UnknownKey`) and the record opened for the member holds no
/// chain, because a PG is no PR the chain held.
///
/// A request for that chain may still go out: the located answer carries
/// one printed variant, so the verifier cannot tell the member is a PG
/// without a signed PG marker the protocol does not have. A wasted request
/// is not acceptance, so it is not asserted against.
///
/// Turns red if: the anchor accepts a chain by its PG, so the rival under
/// the same PG is kept as the member.
/// End-to-end scenario: yes.
#[tokio::test]
async fn a_pg_member_in_another_variant_keeps_no_chain() {
    let (alice, dave) = (Kp::generate(), Kp::generate());
    let bob = Kp::generate_alg(coz::Alg::Ed25519);
    let carol = Kp::generate_alg(coz::Alg::ES256);
    let b = b_of(&bob, &carol).await;
    let (_, impostor, impostor_pg) = genesis_over(&carol, &[&bob]).await;
    assert_eq!(impostor_pg, b.pg, "one key set, one PG");
    assert_ne!(impostor.tip(), b.line.tip(), "but another opener's chain");

    use cyphr::StateDigest;
    let variants = b.pg.as_multihash().variants();
    assert!(variants.len() >= 2, "a mixed key set has one PG per hash");
    let (alg, digest) = variants.iter().nth(1).expect("a second variant");
    let member = format!(
        "{alg}:{}",
        <coz::base64ct::Base64UrlUnpadded as coz::base64ct::Encoding>::encode_string(digest)
    );
    assert_ne!(member, b.pg.to_string(), "not the printed spelling");

    let (mut a, mut a_line, a_pg) = a_embedding(&alice, &member).await;
    a.reveal_embedded(&member, Tracking::Pin(Box::new(b.pin(T0 + 15))))
        .expect("reveal B by that variant");
    add_key(&mut a, &mut a_line, &carol, &dave, T0 + 20)
        .await
        .expect("carol signed for A");

    let peers = [Peer::serving(&[(&a_pg, &a_line), (&b.pg, &impostor)]).locating(&member, &b.pg)];
    let (record, report, located) = pull_a_located(&peers, &a_pg, &alice).await;

    let failures = replay_failures(&report);
    assert!(
        matches!(failures.as_slice(), [(2, cyphr::Error::UnknownKey)]),
        "a PG-only member authorizes nothing: {:?}",
        report.peers[0].standing
    );
    assert!(
        record
            .tip()
            .is_none_or(|t| t.commits < a_line.entries.len()),
        "the refused commit is not held"
    );
    let kept: Vec<_> = located
        .iter()
        .filter(|record| record.tip().is_some())
        .map(|record| (record.principal_id().to_string(), record.tip()))
        .collect();
    assert!(
        kept.is_empty(),
        "a rival chain was kept as a PG-only member: {kept:?}"
    );
}
