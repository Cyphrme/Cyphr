//! SPEC 7.6: replaying a data action the principal already holds is
//! ignored and changes no state. That must hold when the action's signer
//! was retired by a commit dated the same second (a signature dated exactly
//! at a removal is judged after it by the key timeline, forge #213), because every client that
//! pushes or saves resubmits the actions it holds after its commits.

use cyphr::Principal;
use serde_json::json;
use test_fixtures::kit::{Kp, b64};

const T: i64 = 1_700_000_000;

fn sign(k: &Kp, mut pay: serde_json::Value) -> (Vec<u8>, Vec<u8>, coz::Czd) {
    pay.as_object_mut().expect("pay object").sort_keys();
    let v = serde_json::to_vec(&pay).expect("pay bytes");
    let alg = &k.alg;
    let (sig, cad) = test_fixtures::sign_unchecked(alg, k.prv(), &v).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, alg).expect("czd");
    (v, sig, czd)
}

#[tokio::test]
async fn held_action_resubmitted_after_same_second_replace_is_ignored() {
    let g = Kp::generate_alg(coz::Alg::Ed25519);
    let k2 = Kp::generate_alg(coz::Alg::Ed25519);

    let mut p = Principal::implicit(g.key()).await.expect("genesis");
    p.commit_genesis(&g.signer(), &[], 1, "cyphr.me")
        .await
        .expect("genesis commit");

    // An action by g at T + 5 is held.
    let (apay, asig, aczd) = sign(
        &g,
        json!({"alg": g.alg.as_str(), "now": T + 5, "tmb": b64(g.tmb.as_bytes()),
               "typ": "cyphr.me/data/x"}),
    );
    p.verify_and_record_action(&apay, &asig, aczd.clone())
        .await
        .expect("first inclusion");

    // g replaces itself by k2 in a commit dated the same second.
    let (rpay, rsig, rczd) = sign(
        &g,
        json!({"alg": g.alg.as_str(), "id": b64(k2.tmb.as_bytes()), "now": T + 5,
               "tmb": b64(g.tmb.as_bytes()), "typ": "cyphr.me/cyphr/key/replace"}),
    );
    let mut scope = p.begin_commit();
    scope
        .verify_and_apply(&rpay, &rsig, rczd, Some(k2.key()))
        .expect("replace applies");
    scope
        .finalize_with_software(&k2.signer(), T + 5, "cyphr.me")
        .await
        .expect("finalize");

    p.verify_and_record_action(&apay, &asig, aczd)
        .await
        .expect("a held action is ignored when presented again (SPEC 7.6)");
}
