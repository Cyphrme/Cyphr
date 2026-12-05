//! A rival bundle is verified the way a canonical one is: by the core's
//! one signature rule, against the principal's state at the rival's fork
//! point. A rival whose signature is valid under a key the principal held,
//! but whose `pay.alg` names another algorithm than that key's, is refused
//! as a canonical commit would be (`cyphr::parsed_coz::verify_signed`).
//!
//! Observable at fb0ef78d where the engine's own signer check
//! (`authenticated_signers`, which verifies the signature under the held
//! key and reads nothing of `pay.alg`) decides the answer: once a principal
//! is in Error, a bundle it authenticates is answered `Errored` before the
//! core's refusal is reached. A healthy principal's forged rival is refused
//! by the replay anyway (a control below), so the signer check never shows
//! there.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::replay::WireBundle;
use cyphr_storage::engine::EngineError;

mod common;

use common::*;

/// `bundle` with its last coz (the commit coz) restated under `alg` and
/// re-signed by `signer`: the signature is valid under the signer's key,
/// the `pay.alg` is not that key's algorithm.
fn with_pay_alg(bundle: &WireBundle, signer: &Kp, alg: &str) -> WireBundle {
    let mut forged = bundle.clone();
    let last = forged
        .txs
        .last_mut()
        .and_then(|tx| tx.last_mut())
        .expect("a commit coz");
    let mut coz: serde_json::Value = serde_json::from_slice(last).expect("coz json");
    coz["pay"]["alg"] = serde_json::Value::String(alg.to_owned());
    let pay = serde_json::to_vec(&coz["pay"]).expect("pay");
    let (sig, _cad) = coz::sign_json(&pay, &signer.alg, &signer.prv, &signer.pubb).expect("sign");
    coz["sig"] = serde_json::Value::String(Base64UrlUnpadded::encode_string(&sig));
    *last = serde_json::to_vec(&coz).expect("coz bytes");
    forged
}

/// An Error principal: the canonical chain `C0..C2` and one retained
/// rival over `C1`.
async fn in_error() -> (Rig, Engine) {
    let rig = Rig::new(3).await;
    let e = rig.fed(2).await;
    let rival = rig.line(1, 1, NOW + 100).await;
    let kept = rig.submit(&e, &last(&rival[0])).await;
    assert!(
        matches!(
            kept,
            Err(EngineError::Protocol(cyphr::Error::CommitMismatch))
        ),
        "a rival over an earlier state is held as a fork participant: {kept:?}"
    );
    assert!(e.is_errored(&rig.id).await.expect("assess"));
    (rig, e)
}

/// For every algorithm that is not the signer key's, a rival restated under
/// it and re-signed is refused for what it is, `AlgMismatch`, by a
/// principal in Error as by a healthy one. Red: in Error the engine's own
/// check authenticates the signature and answers `Errored`.
#[tokio::test]
async fn a_rival_whose_pay_alg_is_not_its_keys_is_refused_for_it() {
    let (rig, e) = in_error().await;
    let rival = rig.line(1, 1, NOW + 200).await;
    for alg in ["ES256", "ES384", "ES512", "Ed25519"] {
        if alg == rig.golden.alg {
            continue;
        }
        let forged = with_pay_alg(&last(&rival[0]), &rig.golden, alg);
        let outcome = rig.submit(&e, &forged).await;
        assert!(
            matches!(
                outcome,
                Err(EngineError::Protocol(cyphr::Error::AlgMismatch))
            ),
            "pay.alg {alg} for a {} key: {outcome:?}",
            rig.golden.alg,
        );
    }
}

/// Control: the same forgery against a healthy principal is refused for
/// what it is. Green at fb0ef78d, because the replay checks the alg; it
/// pins that the refusal above is the replay's answer, not a new one.
#[tokio::test]
async fn a_healthy_principal_refuses_the_same_forgery_for_it() {
    let rig = Rig::new(3).await;
    let e = rig.fed(2).await;
    let rival = rig.line(1, 1, NOW + 100).await;
    let other = if rig.golden.alg == "ES384" {
        "ES256"
    } else {
        "ES384"
    };
    let forged = with_pay_alg(&last(&rival[0]), &rig.golden, other);
    let outcome = rig.submit(&e, &forged).await;
    assert!(
        matches!(
            outcome,
            Err(EngineError::Protocol(cyphr::Error::AlgMismatch))
        ),
        "{outcome:?}"
    );
    assert_eq!(e.list_branches(&rig.id).await.expect("branches").len(), 1);
}
