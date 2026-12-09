//! SPEC 11.2: a frozen principal refuses key mutations and data actions until thawed.

use cyphr::Principal;
use serde_json::json;
use test_fixtures::kit::Kp;

use crate::support::{
    T, commit_one, key_create_pay, key_delete_pay, revoke_pay, sign, snapshot, two_key_principal,
};

// ============================================================================
// SPEC 2.3.2 / 11.2: a frozen principal rejects mutations
// ============================================================================
fn lifecycle_pay(signer: &Kp, p: &Principal, suffix: &str, now: i64) -> serde_json::Value {
    json!({"alg": signer.alg, "id": p.pr_tagged().expect("pr"), "now": now,
           "tmb": signer.tmb.to_b64(), "typ": format!("cyphr.me/cyphr/{suffix}")})
}

/// Backs SPEC 2.3.2 ("a frozen principal rejects mutations") and 11.2
/// ("Frozen ... No mutations until unfrozen"). Scenario: a two-key principal
/// signs `freeze/create`; then each key mutation (`key/create`, `key/delete`,
/// a self-`key/revoke`) is attempted by an active key. Control: after
/// `freeze/delete` the same `key/create` is accepted, so the rejections are
/// the freeze, not a general refusal. Turns red if any mutation changes the
/// principal while it is frozen. End to end: yes.
// @docket: rv-lifecycle-gate :: scripts/docket-run rv-lifecycle-gate
#[tokio::test]
async fn s11_2_frozen_principal_rejects_key_mutations() {
    let frozen = async || {
        let (mut p, a, b) = two_key_principal().await;
        let f = sign(&a, lifecycle_pay(&a, &p, "freeze/create", T));
        commit_one(&mut p, &a, f, None, T + 1)
            .await
            .expect("premise: freeze/create applies");
        assert!(p.is_frozen(), "premise: principal is frozen");
        (p, a, b)
    };

    let mut accepted = vec![];
    let (mut p, a, _) = frozen().await;
    let k3 = Kp::generate();
    if commit_one(
        &mut p,
        &a,
        sign(&a, key_create_pay(&a, &k3.tmb, T + 2)),
        Some(k3.key()),
        T + 3,
    )
    .await
    .is_ok()
    {
        accepted.push("key/create");
    }
    let (mut p, a, b) = frozen().await;
    if commit_one(
        &mut p,
        &a,
        sign(&a, key_delete_pay(&a, &b.tmb, T + 2)),
        None,
        T + 3,
    )
    .await
    .is_ok()
    {
        accepted.push("key/delete");
    }
    let (mut p, a, _) = frozen().await;
    let k4 = Kp::generate();
    if commit_one(
        &mut p,
        &a,
        sign(
            &a,
            json!({"alg": a.alg, "id": k4.tmb.to_b64(), "now": T + 2, "tmb": a.tmb.to_b64(),
                   "typ": "cyphr.me/cyphr/key/replace"}),
        ),
        Some(k4.key()),
        T + 3,
    )
    .await
    .is_ok()
    {
        accepted.push("key/replace");
    }
    let (mut p, _, b) = frozen().await;
    if commit_one(
        &mut p,
        &b,
        sign(&b, revoke_pay(&b, T + 2, json!(T + 2))),
        None,
        T + 3,
    )
    .await
    .is_ok()
    {
        accepted.push("key/revoke");
    }
    assert!(
        accepted.is_empty(),
        "a frozen principal accepted and finalized: {accepted:?}"
    );

    let (mut p, a, _) = frozen().await;
    let thaw = sign(&a, lifecycle_pay(&a, &p, "freeze/delete", T + 2));
    commit_one(&mut p, &a, thaw, None, T + 3)
        .await
        .expect("control: freeze/delete thaws");
    let k3 = Kp::generate();
    commit_one(
        &mut p,
        &a,
        sign(&a, key_create_pay(&a, &k3.tmb, T + 4)),
        Some(k3.key()),
        T + 5,
    )
    .await
    .expect("control: key/create is accepted once thawed");
}

/// Backs the freeze scope ruled from SPEC 2.3.2 ("a frozen principal
/// rejects mutations"), 11 ("No mutations until unfrozen"), 4.1 (a
/// transaction "results in a mutation of PT") and 14.9: a frozen principal
/// cannot change at all except by being unfrozen. Scenario: a two-key
/// principal records a data action (control: accepted while active),
/// freezes, then a data action signed by an active key is attempted; it
/// must be refused and leave every observable counter untouched. Then
/// `freeze/delete` is accepted, the principal is no longer frozen, and the
/// same action shape is accepted again, so the refusal is the freeze and not
/// a blanket ban. Turns red if a data action is recorded while frozen, or
/// if thawing does not restore the principal. End to end: yes.
#[tokio::test]
async fn frozen_principal_rejects_data_actions_until_thawed() {
    let action = |k: &Kp, now: i64| {
        sign(
            k,
            json!({"alg": k.alg, "msg": "hello", "now": now, "tmb": k.tmb.to_b64(),
                   "typ": "cyphr.me/comment/create"}),
        )
    };
    let record = async |p: &mut Principal, k: &Kp, now: i64| {
        let (pay, sig, czd) = action(k, now);
        p.verify_and_record_action(&pay, &sig, czd)
            .await
            .map(|_| ())
    };

    let (mut p, a, _) = two_key_principal().await;
    record(&mut p, &a, T)
        .await
        .expect("control: an active principal records an action");
    let f = sign(&a, lifecycle_pay(&a, &p, "freeze/create", T + 1));
    commit_one(&mut p, &a, f, None, T + 2)
        .await
        .expect("premise: freeze/create applies");
    assert!(p.is_frozen(), "premise: principal is frozen");

    let before = snapshot(&p);
    let r = record(&mut p, &a, T + 3).await;
    assert!(
        matches!(r, Err(cyphr::error::Error::Frozen)),
        "a frozen principal must refuse an action with Frozen: {r:?}"
    );
    assert_eq!(before, snapshot(&p), "a refused action changed state");

    let thaw = sign(&a, lifecycle_pay(&a, &p, "freeze/delete", T + 4));
    commit_one(&mut p, &a, thaw, None, T + 5)
        .await
        .expect("freeze/delete is accepted while frozen");
    assert!(!p.is_frozen(), "freeze/delete must unfreeze the principal");
    record(&mut p, &a, T + 6)
        .await
        .expect("control: the thawed principal records actions again");
}
