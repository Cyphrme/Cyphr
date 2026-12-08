//! A naked revoke stops a live statement at the verifier's clock, never at
//! the date the signer wrote on it (SPEC 6.4: "further use of the revoked
//! key must be rejected"; 15.9 backdating). Two statements are live: a
//! peer's signed head, and a resync proof.
//!
//! A resync proof first received after the node noted a revoke of its
//! signer is refused whatever its date; a proof it accepted before stands
//! (no retrospection). SPEC 13: a resync proof confirms current possession
//! and "must not be used for after-the-fact authentication".
//!
//! The resync cases assume the record keeps the proofs it
//! accepted, so `Record::asserted` is the one place they are judged and
//! remembered; where the memory lives is the implementer's, but a record
//! must answer the same for a proof it accepted earlier.

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use common::{Chain, Kp, Pipe, naked_revoke, sign_as, subject};
use cyphr_net::{Anchor, PeerChain, PeerFailure, Record, verify_patch_body};
use gossip::MemPins;
use serde_json::json;

const T0: i64 = 1_700_000_000;
/// The verifier's clock when it accepts the revoke: the cutoff.
const CUTOFF: i64 = T0 + 1_000;

/// The roots the proofs judged to speak assert.
fn roots(judged: &cyphr_net::Asserted) -> Vec<String> {
    judged
        .proofs
        .iter()
        .map(|proof| proof.asserted().pr.to_string())
        .collect()
}

fn clock() -> i64 {
    CUTOFF
}

fn tip_dated(signer: &Kp, now: i64) -> serde_json::Value {
    let (pg, _) = subject();
    let pay = json!({
        "alg": signer.alg.as_str(),
        "now": now,
        "tmb": signer.tmb.to_b64(),
        "typ": "cyphr-server/receipt/tip",
        "pg": pg.to_string(),
        "sequence": 1,
        "commit_id": common::digest(9),
        "roots": { "pr": common::digest(1), "sr": common::digest(2),
                   "ar": common::digest(3), "cr": common::digest(4) },
    });
    json!({
        "v": 1,
        "payload": {},
        "statement": { "kind": "signed", "coz": sign_as(signer, pay) },
    })
}

/// Claim: once a verified naked revoke of a peer's key is held, a
/// statement by it is refused whatever date it carries, before the cutoff
/// or after. Before the revoke is held the same statement verifies.
///
/// Turns red if a statement dated before the cutoff still verifies.
#[tokio::test]
async fn a_revoked_peer_key_signs_nothing_whatever_its_date() {
    let (g, k1) = (Kp::generate(), Kp::generate());
    let mut chain = Chain::new(&g).await;
    let add = chain.commit(&k1, T0 + 100).await;
    let pipe = Pipe::new(chain.patch(&[add]));
    let mut held = PeerChain::pin(&chain.pg(), g.key().with_first_seen(T0))
        .await
        .with_clock(clock);
    held.follow(&pipe).await.expect("follow");
    let (about, _) = subject();

    held.verify_tip(&tip_dated(&k1, T0 + 50), &about)
        .expect("control: before any revoke is held the statement verifies");
    held.observe_naked_revoke(&serde_json::to_vec(&naked_revoke(&k1, T0 + 10)).expect("json"))
        .expect("a self-signed revoke");

    for dated in [1, T0 + 50, CUTOFF - 1, CUTOFF, CUTOFF + 500] {
        let outcome = held.verify_tip(&tip_dated(&k1, dated), &about);
        assert!(
            matches!(outcome, Err(PeerFailure::KeyRevoked { .. })),
            "a statement dated {dated}: {outcome:?}"
        );
    }
}

/// A record over `g`, then `k1` and `k2` added, and the proofs a key may
/// sign: one naming the state with `k1`, one naming the state with `k2`.
struct Rig {
    record: Record,
    k1: Kp,
    pr_one: String,
    pr_two: String,
}

async fn rig() -> Rig {
    let (g, k1, k2) = (Kp::generate(), Kp::generate(), Kp::generate());
    let pg = g.pg();
    let mut chain = Chain::new(&g).await;
    let one = chain.commit(&k1, T0 + 100).await;
    let pr_one = chain.principal.pr_tagged().expect("pr");
    let two = chain.commit(&k2, T0 + 200).await;
    let pr_two = chain.principal.pr_tagged().expect("pr");
    let body = chain.patch(&[one, two]);
    let patch = verify_patch_body(&body, &pg, None).expect("the patch verifies");
    let record = Record::from_entries(
        &pg,
        Anchor::GenesisKey(g.key().with_first_seen(T0)),
        clock,
        &patch.entries,
        &patch.actions,
    )
    .await
    .expect("the chain replays");
    Rig {
        record,
        k1,
        pr_one,
        pr_two,
    }
}

fn proof(by: &Kp, naming: &str, now: i64) -> Box<serde_json::value::RawValue> {
    let signed = sign_as(
        by,
        json!({
            "alg": by.alg.as_str(),
            "id": naming,
            "now": now,
            "tmb": by.tmb.to_b64(),
            "typ": "cyphr.me/cyphr/resync/create",
        }),
    );
    serde_json::value::to_raw_value(&signed).expect("a raw proof")
}

/// Claim: a proof by a key the record already holds a revoke of is refused
/// whatever its date, including one dated before the cutoff and one dated
/// at Unix second 1: the signer picks the date, so the date decides
/// nothing.
///
/// Turns red if a backdated proof by a naked-revoked key verifies.
#[tokio::test]
async fn a_proof_received_after_a_revoke_is_refused_whatever_its_date() {
    let mut r = rig().await;
    let store = MemPins::default();
    r.record.note_revoked(&r.k1.tmb);
    for dated in [1, T0 + 150, CUTOFF - 1, CUTOFF, CUTOFF + 500] {
        let asserted = r
            .record
            .asserted(&[proof(&r.k1, &r.pr_one, dated)], &[], &[], &store)
            .await
            .expect("a healthy store judges");
        assert!(
            asserted.proofs.is_empty(),
            "a proof dated {dated} by a revoked key: {asserted:?}"
        );
    }
}

/// Claim: a proof accepted before the revoke stands afterwards, however
/// often it is presented again, and a proof first received after the
/// revoke is refused although the same key signed both before the cutoff.
/// No retrospection: the revoke ends what the key may newly assert.
///
/// Turns red if the later proof verifies, or the earlier one is
/// un-accepted by the revoke (the guard on the obvious implementation).
#[tokio::test]
async fn a_proof_accepted_before_the_revoke_stands() {
    let mut r = rig().await;
    let earlier = proof(&r.k1, &r.pr_one, T0 + 150);
    let later = proof(&r.k1, &r.pr_two, T0 + 160);
    let store = MemPins::default();
    let first = r
        .record
        .asserted(std::slice::from_ref(&earlier), &[], &[], &store)
        .await
        .expect("a healthy store judges");
    assert_eq!(roots(&first), vec![r.pr_one.clone()], "accepted before");

    r.record.note_revoked(&r.k1.tmb);
    let again = r
        .record
        .asserted(std::slice::from_ref(&earlier), &[], &[], &store)
        .await
        .expect("a healthy store judges");
    assert_eq!(roots(&again), vec![r.pr_one.clone()], "still stands");
    let new = r
        .record
        .asserted(&[earlier, later], &[], &[], &store)
        .await
        .expect("a healthy store judges");
    assert_eq!(
        roots(&new),
        vec![r.pr_one.clone()],
        "only the proof accepted earlier stands; {} is refused",
        r.pr_two
    );
}
