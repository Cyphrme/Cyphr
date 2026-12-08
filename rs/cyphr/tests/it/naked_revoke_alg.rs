//! A naked revoke's `pay.alg` is the signing key's algorithm (SPEC 2.3.1:
//! "All cozies must have the fields: `alg` ..., `alg` is the algorithm of
//! the signing key"). `verify_naked_revoke` read the disclosed key's
//! algorithm and never `pay.alg`, so an envelope with no `alg`, or one
//! naming another algorithm, was accepted.
//!
//! Property: for a correctly signed revoke, accepted exactly when
//! `pay.alg` is present and equals the disclosed key's algorithm; absent
//! is `Malformed("pay has no alg")`, different is `KeyMismatch`.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::revoke::{ParsedRevoke, RevokeFailure, VerifiedRevoke, parse_naked_revoke};
use serde_json::{Value, json};
use test_fixtures::kit::{Kp, b64};

fn pool() -> test_fixtures::Pool {
    test_fixtures::Pool::load_default()
}

/// A naked revoke of `golden` signed by it; `alg` is the `pay.alg` it
/// carries (`None` leaves the field out). The signature covers that pay.
fn envelope(alg: Option<&str>) -> Value {
    let pool = pool();
    let golden = Kp::of(&pool, "golden");
    let mut pay = json!({
        "now": 1_700_000_000,
        "rvk": 1_700_000_000,
        "tmb": golden.tmb.to_b64(),
        "typ": "cyphr.me/cyphr/key/revoke",
    });
    if let Some(alg) = alg {
        pay["alg"] = json!(alg);
    }
    pay.as_object_mut().expect("object").sort_keys();
    let bytes = serde_json::to_vec(&pay).expect("pay");
    let prv = golden.prv();
    let public = &golden.pubb;
    let (sig, _) = coz::sign_json(&bytes, &golden.alg, prv, public).expect("sign");
    json!({
        "pay": pay,
        "sig": Base64UrlUnpadded::encode_string(&sig),
        "keys": [{"alg": golden.alg, "pub": b64(&golden.pubb)}],
    })
}

/// The one rule over an envelope: read the bytes, then verify.
fn verify_naked_revoke(envelope: &Value) -> Result<VerifiedRevoke, RevokeFailure> {
    parse_naked_revoke(&serde_json::to_vec(envelope).expect("envelope"))
        .and_then(ParsedRevoke::verify)
}

#[test]
fn a_matching_alg_is_accepted() {
    let alg = pool().get("golden").expect("golden").alg.clone();
    assert!(verify_naked_revoke(&envelope(Some(&alg))).is_ok());
}

#[test]
fn a_missing_alg_is_malformed() {
    assert_eq!(
        verify_naked_revoke(&envelope(None)),
        Err(RevokeFailure::Malformed("pay has no alg"))
    );
}

#[test]
fn a_different_alg_is_a_key_mismatch() {
    let golden_alg = pool().get("golden").expect("golden").alg.clone();
    for other in ["ES256", "ES384", "Ed25519"] {
        if other == golden_alg {
            continue;
        }
        assert_eq!(
            verify_naked_revoke(&envelope(Some(other))),
            Err(RevokeFailure::KeyMismatch),
            "pay.alg {other} over a {golden_alg} key"
        );
    }
}
