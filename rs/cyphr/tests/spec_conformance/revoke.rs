//! SPEC 6.4: bounds of `rvk` and `now`, and who may revoke whom.

use serde_json::json;
use test_fixtures::kit::{Kp, wall_clock};

use crate::support::{
    MAX_SAFE, T, commit_one, commit_one_closed_by, revoke_pay, sign, snapshot, two_key_principal,
};

// ============================================================================
// SPEC 6.4 (lines 1067, 1069): rvk and now bounds
// ============================================================================
/// Apply `pay_for(b)` signed by `b` on a fresh two-key principal (the pay is
/// built from the principal's own key, so a rejection cannot be the
/// signer simply being unknown).
async fn revoke_outcome(pay_for: impl Fn(&Kp) -> serde_json::Value) -> cyphr::error::Result<()> {
    revoke_outcome_at(None, pay_for).await
}

/// [`revoke_outcome`] under an injected verifier clock, to reach `now`
/// values the system clock would refuse as future-dated.
async fn revoke_outcome_at(
    clock: Option<cyphr::principal::Clock>,
    pay_for: impl Fn(&Kp) -> serde_json::Value,
) -> cyphr::error::Result<()> {
    let (mut p, a, b) = two_key_principal().await;
    if let Some(clock) = clock {
        p.set_clock(clock);
    }
    let before = snapshot(&p);
    // `a` closes the commit: the revoke retires `b`.
    let r = commit_one_closed_by(&mut p, &a, sign(&b, pay_for(&b)), None, T + 1).await;
    if r.is_err() {
        assert_eq!(before, snapshot(&p), "a rejected revoke changed state");
    }
    r
}

/// Backs SPEC 6.4: "`rvk` and `now` must be a positive integer less than
/// 2^53 - 1 ... Revoke checks must error if `rvk` is not an integer or
/// larger than 2^53 - 1." Scenario: a self-revoke signed by an active key
/// carries each out-of-range `rvk` (zero, negative, 2^53, a fraction, a
/// string); every one must be rejected, while `rvk = 1` (the value the SPEC
/// calls suitable) is the control. Turns red if an out-of-range `rvk` revokes
/// the key. The boundary is pinned both ways: 2^53 - 1 is accepted (the Coz
/// reference implementations reject only above it) and 2^53 is rejected.
/// End to end: yes.
#[tokio::test]
async fn s6_4_revoke_rvk_must_be_a_positive_bounded_integer() {
    let cases = [
        ("zero", json!(0)),
        ("negative", json!(-1)),
        ("2^53", json!(9_007_199_254_740_992_i64)),
        ("fraction", json!(1.5)),
        ("string", json!("1")),
    ];
    let mut accepted = vec![];
    for (label, rvk) in cases {
        if revoke_outcome(|b| revoke_pay(b, T, rvk.clone()))
            .await
            .is_ok()
        {
            accepted.push(label);
        }
    }
    revoke_outcome(|b| revoke_pay(b, T, json!(1)))
        .await
        .expect("control: rvk = 1 is accepted");
    revoke_outcome(|b| revoke_pay(b, T, json!(MAX_SAFE)))
        .await
        .expect("control: rvk = 2^53 - 1 is in range (Coz references reject only above it)");
    assert!(
        accepted.is_empty(),
        "key/revoke accepted out-of-range rvk: {accepted:?}"
    );
}

/// Backs SPEC 6.4: "`rvk` and `now` must be a positive integer less than
/// 2^53 - 1." for `now`. Scenario: a self-revoke with a valid `rvk` and each
/// out-of-range `now` (zero, negative, 2^53) must be rejected; `now = T` is
/// the control. Turns red if an out-of-range `now` is accepted. End to end:
/// yes.
// @docket: rv-timestamp-range :: scripts/docket-run rv-timestamp-range
#[tokio::test]
async fn s6_4_revoke_now_must_be_a_positive_bounded_integer() {
    let mut accepted = vec![];
    for (label, now) in [
        ("zero", 0_i64),
        ("negative", -1),
        ("2^53", 9_007_199_254_740_992),
    ] {
        if revoke_outcome(|b| revoke_pay(b, now, json!(1)))
            .await
            .is_ok()
        {
            accepted.push(label);
        }
    }
    revoke_outcome(|b| revoke_pay(b, T, json!(1)))
        .await
        .expect("control: now = T is accepted");
    // The in-range control sits at the verifier clock, not at 2^53 - 1: the
    // future-timestamp bound (SPEC 15.9) refuses that value as a message from
    // the future, which the `now` bound tests pin separately.
    revoke_outcome(|b| revoke_pay(b, wall_clock(), json!(1)))
        .await
        .expect("control: now at the verifier clock is in range");
    assert!(
        accepted.is_empty(),
        "key/revoke accepted out-of-range now: {accepted:?}"
    );
}

// ============================================================================
// SPEC 6.4 (line 1059): the revoke must be signed by the revoked key itself
// ============================================================================
/// Backs SPEC 6.4: "the key signing a revoke message must be the key
/// itself." Scenario: active key `b` signs (1) a `key/revoke` that names key
/// `a` through `id`, and (2) a `key/revoke` whose `tmb` claims to be `a`.
/// Both must be rejected and `a` must stay active. Turns red if one key can
/// revoke another. End to end: yes.
// @docket: sc-l1059 :: scripts/docket-run sc-l1059
#[tokio::test]
async fn s6_4_one_key_cannot_revoke_another() {
    let (mut p, a, b) = two_key_principal().await;
    let before = snapshot(&p);

    let mut names_a = revoke_pay(&b, T, json!(T));
    names_a["id"] = json!(a.tmb.to_b64());
    let r1 = commit_one(&mut p, &b, sign(&b, names_a), None, T + 1).await;
    assert!(
        matches!(r1, Err(cyphr::Error::MalformedPayload)),
        "b revoked a through `id`: {r1:?}"
    );

    let claims_a = revoke_pay(&a, T, json!(T));
    let r2 = commit_one(&mut p, &b, sign(&b, claims_a), None, T + 1).await;
    assert!(
        matches!(r2, Err(cyphr::Error::InvalidSignature)),
        "b's signature was accepted as a's revoke: {r2:?}"
    );

    assert_eq!(
        before,
        snapshot(&p),
        "a rejected cross-key revoke changed state"
    );
    assert!(
        p.is_key_active(&a.tmb) && !p.is_key_revoked(&a.tmb),
        "a was revoked"
    );
}

/// Backs SPEC 6.4 for a revoke `now`: the range is inclusive at 2^53 - 1.
/// Scenario: under a clock past the range (so only the range binds), a
/// self-revoke at 2^53 - 1 is accepted and one at 2^53 is refused. Turns red
/// if the revoke range check rejects its own upper bound (or drops it). The
/// future-timestamp bound hides this from the system-clock tests above, so an
/// injected clock is the only way to reach it. End to end: yes.
#[tokio::test]
async fn s6_4_revoke_now_upper_bound_is_inclusive() {
    let runaway: cyphr::principal::Clock = || i64::MAX;
    revoke_outcome_at(Some(runaway), |b| revoke_pay(b, MAX_SAFE, json!(1)))
        .await
        .expect("a revoke at now = 2^53 - 1 is in range");
    let over = revoke_outcome_at(Some(runaway), |b| revoke_pay(b, MAX_SAFE + 1, json!(1))).await;
    assert!(
        matches!(over, Err(cyphr::Error::MalformedPayload)),
        "a revoke at now = 2^53 was accepted: {over:?}"
    );
}

/// Backs SPEC 19.1 (`KEY_REVOKED`: the signing key was revoked): two
/// distinct self-revokes by one key are both verified while it is active,
/// then applied in order. The second finds the key already revoked, so the
/// refusal is `KeyRevoked`, not `UnknownKey` (the key is on the revoked
/// record, not a stranger). Verifying first is what reaches `apply` with a
/// signer that has since been revoked; `verify_and_apply` stops earlier, at
/// signer resolution. Turns red while `revoke_key` looks the key up before
/// consulting `ever_revoked`.
#[tokio::test]
async fn s19_1_a_second_self_revoke_is_key_revoked() {
    let (mut p, _a, b) = two_key_principal().await;
    let mut scope = p.begin_commit();
    let (pay, sig, czd) = sign(&b, revoke_pay(&b, T, json!(T)));
    let first = scope.verify(&pay, &sig, czd, None).expect("first verifies");
    let (pay, sig, czd) = sign(&b, revoke_pay(&b, T + 1, json!(T + 1)));
    let second = scope
        .verify(&pay, &sig, czd, None)
        .expect("second verifies");
    scope.apply(first).expect("the first self-revoke applies");
    let r = scope.apply(second);
    assert!(
        matches!(r, Err(cyphr::error::Error::KeyRevoked)),
        "the second revoke of a revoked key: {r:?}"
    );
}
