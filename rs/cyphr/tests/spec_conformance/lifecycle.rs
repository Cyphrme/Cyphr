//! SPEC 2.3.2, 7.7, 11.2, 19.5, 4.1: the principal genesis is stable and failed commits leave
//! nothing.

use cyphr::{Error, Key, Principal};
use serde_json::json;
use test_fixtures::kit::Kp;

use crate::support::{
    Signed, T, commit_one, commit_one_closed_by, genesis_of, key_create_pay, key_delete_pay,
    revoke_pay, sign, snapshot, two_key_principal,
};

// ============================================================================
// SPEC 2.3.2 (line 240): Principal Genesis is immutable
// ============================================================================
/// Backs SPEC 2.3.2: "No operation can change a PG." Scenario: a two-key
/// genesis establishes its PG, a second `principal/create` (the only
/// writer of the PG) is refused with `DuplicatePrincipal`, then it runs every key operation
/// (create, replace, delete of a genesis key, revoke); its PG is compared after each. Turns red if
/// any operation changes the recorded PG. End to end: yes.
// @docket: sc-l240 :: scripts/docket-run sc-l240
// @docket: rv-genesis-immutable :: scripts/docket-run rv-genesis-immutable
#[tokio::test]
async fn s2_3_2_no_operation_changes_the_principal_genesis() {
    let (a, b) = (Kp::generate(), Kp::generate());
    let mut p = Principal::implicit(a.key()).await.expect("genesis");
    let mut scope = p.begin_commit();
    scope
        .create_genesis_keys(&a.signer(), &[b.key()], T, "cyphr.me")
        .await
        .expect("genesis key/creates");
    let establish = json!({"alg": a.alg, "id": scope.genesis_id().await.expect("id"), "now": T,
                           "tmb": a.tmb.to_b64(), "typ": "cyphr.me/cyphr/principal/create"});
    let (pay, sig, czd) = sign(&a, establish);
    scope
        .verify_and_apply(&pay, &sig, czd, None)
        .expect("principal/create establishes PG");
    scope
        .finalize_with_software(&a.signer(), T, "cyphr.me")
        .await
        .expect("genesis commit");
    let pg = format!("{:?}", p.pg());
    assert_ne!(pg, "None", "premise: principal/create records a PG");
    let again = json!({"alg": a.alg, "id": p.pr_tagged().expect("pr"), "now": T,
                       "tmb": a.tmb.to_b64(), "typ": "cyphr.me/cyphr/principal/create"});
    let before = snapshot(&p);
    let r = commit_one(&mut p, &a, sign(&a, again), None, T).await;
    assert!(
        matches!(r, Err(Error::DuplicatePrincipal)),
        "a second principal/create must be refused (PG is write-once): {r:?}"
    );
    assert_eq!(
        format!("{:?}", p.pg()),
        pg,
        "a refused second principal/create changed the PG"
    );
    assert_eq!(before, snapshot(&p));
    let (k3, k4) = (Kp::generate(), Kp::generate());
    // Each step is closed by a key still active after it.
    let steps: Vec<(&str, Signed, Option<Key>, &Kp)> = vec![
        (
            "key/create",
            sign(&a, key_create_pay(&a, &k3.tmb, T)),
            Some(k3.key()),
            &a,
        ),
        (
            "key/replace",
            sign(
                &a,
                json!({"alg": a.alg, "id": k4.tmb.to_b64(), "now": T, "tmb": a.tmb.to_b64(),
                       "typ": "cyphr.me/cyphr/key/replace"}),
            ),
            Some(k4.key()),
            &k4,
        ),
        (
            "key/delete",
            sign(&k4, key_delete_pay(&k4, &b.tmb, T)),
            None,
            &k4,
        ),
        (
            "key/revoke",
            sign(&k3, revoke_pay(&k3, T, json!(1))),
            None,
            &k4,
        ),
    ];
    for (label, coz, sidecar, closer) in steps {
        commit_one_closed_by(&mut p, closer, coz, sidecar, T)
            .await
            .unwrap_or_else(|e| panic!("{label}: {e:?}"));
        assert_eq!(format!("{:?}", p.pg()), pg, "{label} changed the PG");
    }
}

// ============================================================================
// SPEC 7.7 (line 1300): a principal is created only by principal/create
// ============================================================================
/// Backs SPEC 7.7 Example 2: "A principal may only be created using
/// `principal/create`. A `principal/fork/create` does not create a
/// principal." Scenario: a validly signed `principal/fork/create` applied to
/// an existing principal is rejected and changes nothing. Turns red if the
/// fork typ is accepted as a creation or any other state change. End to end:
/// yes.
// @docket: sc-l1287 :: scripts/docket-run sc-l1287
// @docket: sc-l1300 :: scripts/docket-run sc-l1300
#[tokio::test]
async fn s7_7_fork_create_does_not_create_a_principal() {
    let (mut p, a, _b) = two_key_principal().await;
    let before = snapshot(&p);
    let pay = json!({"alg": a.alg, "fork_pr": p.pr_tagged().expect("pr"), "now": T,
                     "tmb": a.tmb.to_b64(), "typ": "cyphr.me/cyphr/principal/fork/create"});
    let r = commit_one(&mut p, &a, sign(&a, pay), None, T).await;
    assert!(
        matches!(r, Err(cyphr::Error::MalformedPayload)),
        "principal/fork/create was applied: {r:?}"
    );
    assert_eq!(before, snapshot(&p));
}

// ============================================================================
// SPEC 11.2 (line 1869): a Dead principal accepts nothing
// ============================================================================
/// Backs SPEC 11.2: "Dead: No transactions or actions possible at all." A
/// commit cannot revoke or delete the key that closes it, so Dead is reached
/// only through `pre_revoke_key` (a naked revoke ahead of any commit). Scenario: the only
/// key is revoked; the principal derives Dead; a `key/create` and a data
/// action by that key are both rejected and change nothing. Turns red if a
/// Dead principal still takes a transaction or action. End to end: yes.
// @docket: sc-l1869 :: scripts/docket-run sc-l1869
#[tokio::test]
async fn s11_2_dead_principal_accepts_no_transaction_or_action() {
    let (g, k2) = (Kp::generate(), Kp::generate());
    let mut p = genesis_of(
        Principal::implicit(g.key()).await.expect("genesis"),
        &g,
        &[],
    )
    .await;
    p.pre_revoke_key(&g.tmb, T).expect("revoke the only key");
    assert_eq!(p.lifecycle_state(), cyphr::lifecycle::LifecycleState::Dead);
    let before = snapshot(&p);
    let r = commit_one(
        &mut p,
        &g,
        sign(&g, key_create_pay(&g, &k2.tmb, T + 1)),
        Some(k2.key()),
        T + 2,
    )
    .await;
    assert!(
        matches!(r, Err(cyphr::Error::KeyRevoked)),
        "a dead principal took a key/create: {r:?}"
    );
    let (pay, sig, czd) = sign(
        &g,
        json!({"alg": g.alg, "now": T + 1, "tmb": g.tmb.to_b64(), "typ": "cyphr.me/data/x"}),
    );
    let r = p.verify_and_record_action(&pay, &sig, czd).await;
    assert!(
        matches!(r, Err(cyphr::Error::KeyRevoked)),
        "a dead principal took a data action: {r:?}"
    );
    assert_eq!(before, snapshot(&p));
}

// ============================================================================
// SPEC 19.5 (line 3353): rejected transactions apply no partial state
// ============================================================================
/// Backs SPEC 19.5: "Not apply partial state changes (atomic)." Scenario: a
/// commit applies one valid `key/create` and then a transaction that fails
/// (a `key/delete` of an unknown key); the scope is dropped. The principal
/// must show nothing of the first transaction, and a fresh commit must still
/// build. Turns red if any part of a failed commit leaks into the principal.
/// End to end: yes.
// @docket: sc-l3350 :: scripts/docket-run sc-l3350
// @docket: sc-l3353 :: scripts/docket-run sc-l3353
#[tokio::test]
async fn s19_5_failed_commit_leaves_no_partial_state() {
    let (mut p, a, _b) = two_key_principal().await;
    let (k3, ghost) = (Kp::generate(), Kp::generate());
    let before = snapshot(&p);
    {
        let mut scope = p.begin_commit();
        let (pay, sig, czd) = sign(&a, key_create_pay(&a, &k3.tmb, T));
        scope
            .verify_and_apply(&pay, &sig, czd, Some(k3.key()))
            .expect("first tx applies");
        let (pay, sig, czd) = sign(&a, key_delete_pay(&a, &ghost.tmb, T));
        let r = scope.verify_and_apply(&pay, &sig, czd, None);
        assert!(
            matches!(r, Err(cyphr::Error::UnknownKey)),
            "premise: deleting an unknown key fails: {r:?}"
        );
    }
    assert_eq!(before, snapshot(&p), "a failed commit leaked state");
    assert!(
        !p.is_key_active(&k3.tmb),
        "the first tx of a failed commit is active"
    );
    commit_one(
        &mut p,
        &a,
        sign(&a, key_create_pay(&a, &k3.tmb, T)),
        Some(k3.key()),
        T,
    )
    .await
    .expect("control: the same key/create commits afterwards");
}

// ============================================================================
// SPEC 4.1 (line 468): all cozies of a transaction share one typ
// ============================================================================
/// Backs SPEC 4.1: "All cozies for a particular transaction contain an
/// identical `typ`." Scenario: one transaction (an unnamed array of cozies)
/// holds a `key/create` coz and a `key/delete` coz, both validly signed by an
/// active key. Control: two `key/create` cozies in one transaction apply.
/// Turns red if a transaction of mixed `typ` is applied through `apply_tx`
/// (the only path that groups cozies). End to end: yes.
#[tokio::test]
async fn s4_1_transaction_cozies_must_share_one_typ() {
    let verified = |p: &Principal, coz: Signed, sidecar: Option<Key>, signer: &Kp| {
        let (pay, sig, czd) = coz;
        let key = p.get_key(&signer.tmb).expect("signer key").clone();
        cyphr::parsed_coz::verify_coz(&pay, &sig, &key, czd, sidecar).expect("verifies")
    };
    let (mut p, a, b) = two_key_principal().await;
    let (k3, k4) = (Kp::generate(), Kp::generate());
    let same = vec![
        verified(
            &p,
            sign(&a, key_create_pay(&a, &k3.tmb, T)),
            Some(k3.key()),
            &a,
        ),
        verified(
            &p,
            sign(&a, key_create_pay(&a, &k4.tmb, T)),
            Some(k4.key()),
            &a,
        ),
    ];
    p.begin_commit()
        .apply_tx(same)
        .expect("control: a same-typ transaction applies");

    let k5 = Kp::generate();
    let mixed = vec![
        verified(
            &p,
            sign(&a, key_create_pay(&a, &k5.tmb, T)),
            Some(k5.key()),
            &a,
        ),
        verified(&p, sign(&a, key_delete_pay(&a, &b.tmb, T)), None, &a),
    ];
    // Applying each coz alone must succeed, so a rejection below is the mix.
    let solo = vec![mixed[0].clone()];
    p.fork()
        .await
        .expect("fork")
        .begin_commit()
        .apply_tx(solo)
        .expect("premise: each coz is valid alone");
    let r = p.begin_commit().apply_tx(mixed);
    assert!(
        matches!(r, Err(Error::MixedTransactionTyp)),
        "a mixed-typ transaction must fail with MixedTransactionTyp: {r:?}"
    );
}
