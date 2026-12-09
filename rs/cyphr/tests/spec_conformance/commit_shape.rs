//! SPEC 4.6: the commit coz closes its `txs`; typ and arrow rules; revoked keys are not re-added.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::{Error, Principal};
use serde_json::json;
use test_fixtures::kit::Kp;

use crate::support::{
    T, commit_one, genesis_of, key_create_pay, sign, snapshot, two_key_principal,
};

// ============================================================================
// SPEC 4.6.2 (line 592): the commit transaction must be last
// ============================================================================
/// Backs SPEC 4.6.2: "Commit transaction must be last." Scenario: a commit
/// whose `commit/create` coz is first and a `key/create` follows it. Turns
/// red if the finalizer is accepted anywhere but last. End to end: yes
/// (verify, apply, finalize through the public scope).
// @docket: sc-l592 :: scripts/docket-run sc-l592
// @docket: rv-intra-commit-shape :: scripts/docket-run rv-intra-commit-shape
#[tokio::test]
async fn s4_6_commit_coz_must_be_last_in_txs() {
    let (g, k2) = (Kp::generate(), Kp::generate());
    let mut p = genesis_of(
        Principal::implicit(g.key()).await.expect("genesis"),
        &g,
        &[],
    )
    .await;
    let before = snapshot(&p);
    let arrow = format!("SHA-512:{}", Base64UrlUnpadded::encode_string(&[7u8; 64]));
    let finalizer = sign(
        &g,
        json!({"alg": g.alg, "arrow": arrow, "now": T, "tmb": g.tmb.to_b64(),
               "typ": "cyphr.me/cyphr/commit/create"}),
    );
    let mut scope = p.begin_commit();
    let (pay, sig, czd) = finalizer;
    scope
        .verify_and_apply(&pay, &sig, czd, None)
        .expect("finalizer coz applies");
    let (pay, sig, czd) = sign(&g, key_create_pay(&g, &k2.tmb, T));
    scope
        .verify_and_apply(&pay, &sig, czd, Some(k2.key()))
        .expect("key/create applies");
    let r = scope.finalize().await.map(|_| ());
    assert!(
        matches!(r, Err(Error::CommitNotLast)),
        "a commit with its finalizer first was not rejected as CommitNotLast: {r:?}"
    );
    assert_eq!(before, snapshot(&p), "a rejected commit changed state");
}

// ============================================================================
// Finality, transaction typs, revoked keys
// ============================================================================
/// Backs SPEC 4.3: a commit "is finalized with a commit
/// transaction, `commit/create`, with the field `arrow`". Scenario: a
/// `key/create` that carries an `arrow` field must not be accepted as a
/// finalizer; before the fix the core treated any coz with an `arrow` as
/// the commit transaction. Turns red if `arrow` on a non-`commit/create`
/// typ is accepted. End to end: yes (public verify path).
#[tokio::test]
async fn an_arrow_on_a_non_commit_create_coz_is_refused() {
    let (mut p, a, _) = two_key_principal().await;
    let k3 = Kp::generate();
    let before = snapshot(&p);
    let arrow = format!("SHA-512:{}", Base64UrlUnpadded::encode_string(&[7u8; 64]));
    let mut pay = key_create_pay(&a, &k3.tmb, T);
    pay["arrow"] = json!(arrow);
    let (pay, sig, czd) = sign(&a, pay);
    let mut scope = p.begin_commit();
    let r = scope.verify_and_apply(&pay, &sig, czd, Some(k3.key()));
    assert!(
        matches!(r, Err(Error::MalformedPayload)),
        "a key/create carrying `arrow` was accepted: {r:?}"
    );
    drop(scope);
    assert_eq!(before, snapshot(&p), "a refused coz changed state");
}

/// Backs SPEC 7.6 / 4.1: a transaction is applied through a
/// commit, a data action is recorded as an action; the two never mix.
/// Scenario: recording a signed `key/create` as a data action must be
/// refused, and the same coz must still apply as a transaction (before the
/// fix it was recorded as an action, and the real transaction then failed
/// as COZ_REUSE). End to end: yes (public action and commit APIs).
#[tokio::test]
async fn a_transaction_typ_is_not_a_data_action() {
    let (mut p, a, _) = two_key_principal().await;
    let k3 = Kp::generate();
    let before = snapshot(&p);
    let (pay, sig, czd) = sign(&a, key_create_pay(&a, &k3.tmb, T));
    let r = p.verify_and_record_action(&pay, &sig, czd.clone()).await;
    assert!(
        matches!(r, Err(Error::MalformedPayload)),
        "a key/create was recorded as a data action: {r:?}"
    );
    assert_eq!(before, snapshot(&p), "a refused action changed state");
    commit_one(&mut p, &a, (pay, sig, czd), Some(k3.key()), T + 1)
        .await
        .expect("the key/create still applies as a transaction");
    assert!(p.is_key_active(&k3.tmb));
}

/// Backs SPEC 6.4: "a revoked key is never trusted again".
/// Scenario: a `Key` already marked revoked, offered through `key/create`,
/// must be refused with `KeyRevoked`; before the fix it entered the key
/// set, its algorithm left the active set, and the roots diverged. End to
/// end: yes (public commit API).
#[tokio::test]
async fn a_key_create_refuses_an_already_revoked_key() {
    let (mut p, a, _) = two_key_principal().await;
    let k3 = Kp::generate();
    let before = snapshot(&p);
    let revoked = k3
        .key()
        .with_revocation(cyphr::key::Revocation { rvk: T, by: None });
    let r = commit_one(
        &mut p,
        &a,
        sign(&a, key_create_pay(&a, &k3.tmb, T)),
        Some(revoked),
        T + 1,
    )
    .await;
    assert!(
        matches!(r, Err(Error::KeyRevoked)),
        "a pre-revoked key was added through key/create: {r:?}"
    );
    assert_eq!(before, snapshot(&p), "a refused key/create changed state");
}

/// Backs SPEC 6.4 as above, for `key/replace`: it reaches the
/// same key-set insert as `key/create`, and before the fix a pre-revoked
/// key swapped in for the signer. End to end: yes (public commit API).
#[tokio::test]
async fn a_key_replace_refuses_an_already_revoked_key() {
    let (mut p, a, _) = two_key_principal().await;
    let k3 = Kp::generate();
    let before = snapshot(&p);
    let revoked = k3
        .key()
        .with_revocation(cyphr::key::Revocation { rvk: T, by: None });
    let mut pay = key_create_pay(&a, &k3.tmb, T);
    pay["typ"] = json!("cyphr.me/cyphr/key/replace");
    let r = commit_one(&mut p, &a, sign(&a, pay), Some(revoked), T + 1).await;
    assert!(
        matches!(r, Err(Error::KeyRevoked)),
        "a pre-revoked key was swapped in through key/replace: {r:?}"
    );
    assert_eq!(before, snapshot(&p), "a refused key/replace changed state");
}
