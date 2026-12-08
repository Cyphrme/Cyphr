//! A data action riding a commit bundle is no signer of the commit: a
//! rider signed by a key the fork child introduced must not disqualify the
//! honest child's extension under Rule F, or the attacker's child is kept
//! and the fork reads Active. The server is stricter than the emitter, so
//! the engine may equally refuse the rider outright; either way the
//! verdict stays Error with both children held.

mod common;

use common::*;
use coz::base64ct::{Base64UrlUnpadded, Encoding};

/// A data action signed by `by`, as the wire coz bytes of a rider.
fn action_coz(by: &Kp, now: i64) -> Vec<u8> {
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": by.alg, "now": now, "tmb": by.tmb.to_b64(), "typ": "cyphr.me/app/post/create",
    }))
    .expect("pay");
    let (sig, _) = coz::sign_json(&pay, &by.alg, &by.prv, &by.pubb).expect("sign");
    serde_json::to_vec(&serde_json::json!({
        "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay"),
        "sig": Base64UrlUnpadded::encode_string(&sig),
    }))
    .expect("coz")
}

/// Two children over commit 1, both extended; the honest child H
/// introduces `z`, and its extension carries a rider signed by `z` when
/// `riding`. Returns whether the honest pair was accepted, and the
/// engine's verdict (is Error).
async fn verdict(riding: bool) -> (bool, bool) {
    let rig = Rig::new(2).await;
    let e = rig.fed(1).await;
    let z = fresh_kp();
    let mut h = rig.states[1].fork().await.expect("fork");
    create_key(&mut h, &rig.golden, &z, NOW + 100).await;
    let h_root = last(&h);
    create_key(&mut h, &rig.golden, &fresh_kp(), NOW + 101).await;
    let mut h_ext = last(&h);
    if riding {
        h_ext.actions.push(action_coz(&z, NOW + 102));
    }
    let a = rig.line(1, 2, NOW + 200).await;
    let _ = rig.submit_pair(&e, &last(&a[0]), &last(&a[1])).await;
    // A rival kept as a fork participant answers `CommitMismatch`, so the
    // answer is no measure: what the engine holds is.
    let _ = rig.submit_pair(&e, &h_root, &h_ext).await;
    let accepted = e
        .holds_commit(&rig.id, &commit_id(&h))
        .await
        .expect("holds");
    (accepted, rig.verdict(&e).await.0)
}

/// Claim: the honest child's extension still counts when it carries a
/// rider by a key its child introduced, or the rider is refused outright.
/// Control: the plain pair is accepted and gives Error. Turns red if a rider's signer is read as a
/// signer of the commit and the attacker's child is kept (Active).
#[tokio::test]
async fn a_rider_cannot_disqualify_the_honest_extension() {
    assert_eq!(verdict(false).await, (true, true), "control: both extended");
    let (accepted, is_error) = verdict(true).await;
    assert!(
        !accepted || is_error,
        "an accepted rider left the fork Active on the attacker's child"
    );
}
