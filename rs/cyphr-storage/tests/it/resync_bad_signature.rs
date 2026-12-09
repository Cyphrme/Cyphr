//! A resync PoP whose signature does not verify under its claimed held
//! key is refused wherever its tip lies, and stores nothing. Pin for the
//! `cyphr::resync::ParsedResync::verify` call in `submit_resync`: with it removed
//! a held key's damaged PoP is accepted, because the early check verifies
//! only a key the principal never held.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::replay::WireBundle;
use cyphr_storage::blob::BlobStore;
use cyphr_storage::engine::EngineError;

use crate::common::*;

/// A PoP by `signer` over `tip`; `damage` changes one signature character.
fn pop(signer: &Kp, tip: &cyphr::Principal, now: i64, damage: bool) -> serde_json::Value {
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": signer.alg, "id": tip.pr_tagged().expect("pr"), "now": now,
        "tmb": signer.tmb.to_b64(), "typ": "cyphr.me/cyphr/resync/create"
    }))
    .expect("pay");
    let (sig, _) = test_fixtures::sign_unchecked(&signer.alg, signer.prv(), &pay).expect("sign");
    let mut sig = Base64UrlUnpadded::encode_string(&sig);
    if damage {
        // The first character carries six full bits of the signature.
        let first = if sig.starts_with('A') { "B" } else { "A" };
        sig.replace_range(0..1, first);
    }
    serde_json::json!({
        "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay"),
        "sig": sig,
    })
}

#[derive(Debug, Clone, Copy)]
enum Tip {
    /// The chain's tip.
    Chain,
    /// A retained rival's tip.
    Rival,
    /// The end of a carried line.
    Carried,
}

/// The fork both of whose branches are extended: the first line `l` is the
/// chain, `r` is retained, and `u` is a third line the PoP may carry.
async fn case(tip: Tip, damage: bool) -> (Result<(), EngineError>, usize, usize) {
    let rig = Rig::new(3).await;
    let l = rig.line(2, 2, NOW + 100).await;
    let r = rig.line(2, 2, NOW + 200).await;
    let u = rig.line(2, 2, NOW + 300).await;
    let e = rig.fed(2).await;
    for p in &l {
        rig.submit(&e, &last(p)).await.expect("first line extends");
    }
    for p in &r {
        let _ = rig.submit(&e, &last(p)).await;
    }
    assert!(rig.verdict(&e).await.0, "premise: both extended is Error");
    let (asserted, line): (&cyphr::Principal, Vec<WireBundle>) = match tip {
        Tip::Chain => (&l[1], vec![]),
        Tip::Rival => (&r[1], vec![]),
        Tip::Carried => (&u[1], u.iter().map(last).collect()),
    };
    // keys[1] is active on every line over the state after commit 2.
    let p = pop(&rig.keys[1], asserted, NOW + 900, damage);
    let before = e.blob_store().iter().await.expect("iter").count();
    let got = e.submit_resync_json(&rig.id, &p, &line).await.map(|_| ());
    let after = e.blob_store().iter().await.expect("iter").count();
    (got, before, after)
}

/// A held key's PoP with a damaged signature is `InvalidSignature` at a tip
/// on the chain, on a retained rival and at the end of a carried line, and
/// stores nothing; the undamaged PoP is accepted at each.
#[tokio::test]
async fn a_held_keys_damaged_pop_is_refused_at_every_tip() {
    for tip in [Tip::Chain, Tip::Rival, Tip::Carried] {
        let (ok, ..) = case(tip, false).await;
        assert!(ok.is_ok(), "{tip:?}: the undamaged PoP is accepted: {ok:?}");
        let (bad, before, after) = case(tip, true).await;
        assert!(
            matches!(
                bad,
                Err(EngineError::Protocol(cyphr::Error::InvalidSignature))
            ),
            "{tip:?}: a damaged signature is refused, got {bad:?}"
        );
        assert_eq!(before, after, "{tip:?}: a refusal stores nothing");
    }
}
