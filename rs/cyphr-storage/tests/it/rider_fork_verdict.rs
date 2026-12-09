//! A data action riding a commit bundle is no signer of the commit: a
//! rider signed by a key the fork child introduced must not disqualify the
//! honest child's extension under Rule F, or the attacker's child is kept
//! and the fork reads Active. The server is stricter than the emitter, so
//! the engine may equally refuse the rider outright; either way the
//! verdict stays Error with both children held.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_storage::engine::EngineError;

use crate::common::*;

/// A data action signed by `by`, as the wire coz bytes of a rider.
fn action_coz(by: &Kp, now: i64) -> Vec<u8> {
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": by.alg, "now": now, "tmb": by.tmb.to_b64(), "typ": "cyphr.me/app/post/create",
    }))
    .expect("pay");
    let (sig, _) = test_fixtures::sign_unchecked(&by.alg, by.prv(), &pay).expect("sign");
    serde_json::to_vec(&serde_json::json!({
        "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay"),
        "sig": Base64UrlUnpadded::encode_string(&sig),
    }))
    .expect("coz")
}

/// Two children over commit 1, both extended; the honest child H
/// introduces `z`, and its extension carries a rider signed by `z` when
/// `riding`. Returns what the engine answered the honest pair, whether it
/// holds the honest commit, and its verdict (is Error).
async fn verdict(riding: bool) -> (Result<(), EngineError>, bool, bool) {
    let rig = Rig::new(2).await;
    let e = rig.fed(1).await;
    let z = Kp::generate();
    let mut h = rig.states[1].fork().await.expect("fork");
    create_key(&mut h, &rig.golden, &z, NOW + 100).await;
    let h_root = last(&h);
    create_key(&mut h, &rig.golden, &Kp::generate(), NOW + 101).await;
    let mut h_ext = last(&h);
    if riding {
        h_ext.actions.push(action_coz(&z, NOW + 102));
    }
    let a = rig.line(1, 2, NOW + 200).await;
    let _ = rig.submit_pair(&e, &last(&a[0]), &last(&a[1])).await;
    // A rival kept as a fork participant answers `CommitMismatch`, so the
    // answer is no measure of the plain pair: what the engine holds is.
    let answer = rig.submit_pair(&e, &h_root, &h_ext).await.map(|_| ());
    let accepted = e
        .holds_commit(&rig.id, &commit_id(&h))
        .await
        .expect("holds");
    (answer, accepted, rig.verdict(&e).await.0)
}

/// Claim: a rider on the honest child's extension, signed by a key its
/// child introduced, is refused as a rider, and the engine then holds none
/// of the honest pair, so no rider's signer can disqualify the honest
/// extension. Control: the plain pair is held and gives Error. Turns red
/// if a rider is admitted (the attacker's child could then be kept), or
/// refused for another reason.
#[tokio::test]
async fn a_rider_cannot_disqualify_the_honest_extension() {
    let (_, accepted, is_error) = verdict(false).await;
    assert_eq!((accepted, is_error), (true, true), "control: both extended");
    let (answer, accepted, _) = verdict(true).await;
    assert!(
        matches!(&answer, Err(EngineError::MalformedBlob(why)) if why.contains("rider")),
        "the rider is refused as one: {answer:?}"
    );
    assert!(!accepted, "nothing of the honest pair is held");
}
