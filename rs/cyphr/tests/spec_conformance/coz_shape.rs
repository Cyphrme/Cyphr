//! SPEC 2.2-2.3: the coz must carry its members, canonically, from an active key.

use cyphr::{Error, Principal};
use test_fixtures::kit::Kp;

use crate::support::{
    T, commit_one, genesis_of, key_create_pay, sign, snapshot, two_key_principal,
};

// ============================================================================
// SPEC 2.3.1 (line 226): all cozies must have alg, tmb, now, typ
// ============================================================================
/// Apply a `key/create` missing exactly `missing`; `Ok` means it was
/// accepted and finalized.
async fn create_missing_field(missing: &str) -> cyphr::error::Result<()> {
    let (g, k2) = (Kp::generate(), Kp::generate());
    let mut p = genesis_of(
        Principal::implicit(g.key()).await.expect("genesis"),
        &g,
        &[],
    )
    .await;
    let before = snapshot(&p);
    let mut pay = key_create_pay(&g, &k2.tmb, T);
    pay.as_object_mut().expect("object").remove(missing);
    let r = commit_one(&mut p, &g, sign(&g, pay), Some(k2.key()), T + 1).await;
    if r.is_err() {
        assert_eq!(
            before,
            snapshot(&p),
            "rejected coz (no {missing}) changed state"
        );
    }
    r
}

/// Backs SPEC 2.3.1: "All cozies must have the fields: `alg`, `tmb`, `now`,
/// `typ`". Scenario: a validly signed `key/create` omitting `tmb`, `now` or
/// `typ` is rejected and leaves the principal untouched; the complete coz is
/// the control that shows the rejections are about the missing field. Turns
/// red if a missing field is tolerated (a default substituted, or the field
/// never read). End to end: yes (sign, verify, apply, finalize).
// @docket: rv-coz-wellformed :: scripts/docket-run rv-coz-wellformed
#[tokio::test]
async fn s2_3_1_coz_missing_tmb_now_or_typ_is_rejected() {
    for missing in ["tmb", "now", "typ"] {
        assert!(
            create_missing_field(missing).await.is_err(),
            "a coz without `{missing}` was accepted and finalized"
        );
    }
    let (g, k2) = (Kp::generate(), Kp::generate());
    let mut p = genesis_of(
        Principal::implicit(g.key()).await.expect("genesis"),
        &g,
        &[],
    )
    .await;
    commit_one(
        &mut p,
        &g,
        sign(&g, key_create_pay(&g, &k2.tmb, T)),
        Some(k2.key()),
        T + 1,
    )
    .await
    .expect("control: the complete coz is accepted");
}

/// Backs SPEC 2.3.1 for `alg`. A coz with no `alg` lacks a required field,
/// so it is refused as `MalformedPayload`; `AlgMismatch` is kept for an
/// `alg` that is present and names another algorithm than the signing
/// key's. Turns red if a coz with no `alg` is accepted, or refused as a
/// mismatch. End to end: yes.
#[tokio::test]
async fn s2_3_1_coz_missing_alg_is_rejected() {
    let r = create_missing_field("alg").await;
    assert!(
        matches!(r, Err(cyphr::Error::MalformedPayload)),
        "a coz without `alg` must be MalformedPayload: {r:?}"
    );
}

// ============================================================================
// SPEC 2.3.2 (line 246): antecedent authorization gate
// ============================================================================
/// Backs SPEC 2.3.2: "Every authentication component required to apply an
/// action (keys, rules) must already be active before the transaction is
/// applied." Scenario: an outsider key that is not in the principal signs a
/// `key/create` adding itself; the coz carries a genuine signature, so the
/// only thing standing between it and the principal is the gate. Turns red
/// if a key that is not yet active can authorize its own admission. End to
/// end: yes.
// @docket: sc-l246 :: scripts/docket-run sc-l246
#[tokio::test]
async fn s2_3_2_inactive_key_cannot_authorize_its_own_admission() {
    let (mut p, a, _b) = two_key_principal().await;
    let outsider = Kp::generate();
    let before = snapshot(&p);
    let r = commit_one(
        &mut p,
        &outsider,
        sign(&outsider, key_create_pay(&outsider, &outsider.tmb, T)),
        Some(outsider.key()),
        T + 1,
    )
    .await;
    assert!(
        matches!(r, Err(Error::UnknownKey)),
        "an inactive key authorized itself: {r:?}"
    );
    assert_eq!(before, snapshot(&p), "a rejected admission changed state");
    assert!(!p.is_key_active(&outsider.tmb));
    commit_one(
        &mut p,
        &a,
        sign(&a, key_create_pay(&a, &outsider.tmb, T + 2)),
        Some(outsider.key()),
        T + 3,
    )
    .await
    .expect("control: an active key may admit the same key");
    assert!(p.is_key_active(&outsider.tmb));
}

// ============================================================================
// SPEC 2.2.13 (line 203): public keys must be revealed for verification
// ============================================================================
/// Backs SPEC 2.2.13: "Public keys must be revealed for verification". The
/// `pub` travels in an unsigned sidecar; a `key/create` whose new key is
/// never revealed has nothing to verify its later signatures against.
/// Scenario: `key/create` with no sidecar is rejected and the thumbprint
/// does not become active. Turns red if a key is admitted by thumbprint
/// alone. End to end: yes.
// @docket: sc-l203 :: scripts/docket-run sc-l203
// @docket: rv-key-material :: scripts/docket-run rv-key-material
#[tokio::test]
async fn s2_2_13_key_create_without_revealed_pub_is_rejected() {
    let (g, k2) = (Kp::generate(), Kp::generate());
    let mut p = genesis_of(
        Principal::implicit(g.key()).await.expect("genesis"),
        &g,
        &[],
    )
    .await;
    let before = snapshot(&p);
    let r = commit_one(
        &mut p,
        &g,
        sign(&g, key_create_pay(&g, &k2.tmb, T)),
        None,
        T + 1,
    )
    .await;
    assert!(
        r.is_err(),
        "key/create without a revealed pub was accepted: {r:?}"
    );
    assert_eq!(before, snapshot(&p));
    assert!(!p.is_key_active(&k2.tmb));
}
