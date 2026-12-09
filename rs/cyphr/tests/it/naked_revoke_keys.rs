//! A naked revoke discloses its signer in `keys`, a required array of
//! exactly one key (SPEC 4.6.1: "If a plural is possibly valid, the plural
//! is always used"; `key` is prohibited).
//!
//! Property: over every correctly signed revoke, the envelope is accepted
//! exactly when `keys` is an array of one `{alg, pub}` and `key` is not
//! how the key is given. A singular `key`, no key field, an empty array,
//! two keys, or a non-array are each `Malformed`, and none is read as the
//! disclosed key.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::revoke::{ParsedRevoke, RevokeFailure, VerifiedRevoke, parse_naked_revoke};
use serde_json::{Value, json};
use test_fixtures::kit::{Kp, b64};

fn pool() -> test_fixtures::Pool {
    test_fixtures::Pool::load_default()
}

/// A signed naked revoke of `golden` and the key object that discloses it.
fn signed() -> (Value, Value) {
    let pool = pool();
    let golden = Kp::of(&pool, "golden");
    let mut pay = json!({
        "alg": golden.alg,
        "now": 1_700_000_000,
        "rvk": 1_700_000_000,
        "tmb": golden.tmb.to_b64(),
        "typ": "cyphr.me/cyphr/key/revoke",
    });
    pay.as_object_mut().expect("object").sort_keys();
    let bytes = serde_json::to_vec(&pay).expect("pay");
    let prv = golden.prv();
    let (sig, _) = test_fixtures::sign_unchecked(&golden.alg, prv, &bytes).expect("sign");
    (
        json!({"pay": pay, "sig": Base64UrlUnpadded::encode_string(&sig)}),
        json!({"alg": golden.alg, "pub": b64(&golden.pubb)}),
    )
}

fn with(field: &str, value: Value) -> Value {
    let (mut envelope, _) = signed();
    envelope[field] = value;
    envelope
}

/// The one rule over an envelope: read the bytes, then verify.
fn verify_naked_revoke(envelope: &Value) -> Result<VerifiedRevoke, RevokeFailure> {
    parse_naked_revoke(&serde_json::to_vec(envelope).expect("envelope"))
        .and_then(ParsedRevoke::verify)
}

fn assert_malformed(envelope: &Value, why: &str) {
    assert!(
        matches!(
            verify_naked_revoke(envelope),
            Err(RevokeFailure::Malformed(_))
        ),
        "{why}: {:?}",
        verify_naked_revoke(envelope)
    );
}

#[test]
fn one_key_in_keys_is_accepted() {
    let (_, key) = signed();
    assert!(verify_naked_revoke(&with("keys", json!([key]))).is_ok());
}

#[test]
fn the_prohibited_singular_key_is_not_read() {
    let (_, key) = signed();
    assert_malformed(&with("key", key), "singular `key`");
}

#[test]
fn keys_of_any_other_size_or_shape_is_malformed() {
    let (envelope, key) = signed();
    assert_malformed(&envelope, "no key field");
    assert_malformed(&with("keys", json!([])), "empty keys");
    assert_malformed(&with("keys", json!([key.clone(), key.clone()])), "two keys");
    assert_malformed(&with("keys", key), "keys as an object, not an array");
}

#[test]
fn a_singular_key_beside_keys_is_malformed() {
    let (_, key) = signed();
    let mut envelope = with("keys", json!([key.clone()]));
    envelope["key"] = key;
    assert_malformed(&envelope, "`key` is prohibited even beside a valid `keys`");
}

/// Claim: a verified revoke's evidence carries its coz in the stored coz
/// form, byte for byte: the evidence is `StoredCoz::to_wire` of that coz
/// with the disclosed key appended, so one signed coz has one writer and
/// one blob. The pay is sent spaced, so evidence that copied the received
/// bytes (or wrote them by a second hand-built path that drifts) is red.
///
/// Green at baseline: it guards the move of this writer onto the shared
/// one.
#[test]
fn evidence_is_the_stored_coz_form_with_the_key_appended() {
    let (envelope, key) = signed();
    let pay = serde_json::to_string_pretty(&envelope["pay"]).expect("spaced pay");
    let sig = envelope["sig"].as_str().expect("sig");
    let received = format!(
        r#"{{"pay":{pay},"sig":"{sig}","keys":[{key}]}}"#,
        key = serde_json::to_string_pretty(&key).expect("key")
    );
    let revoke = parse_naked_revoke(received.as_bytes())
        .and_then(ParsedRevoke::verify)
        .expect("a spaced, validly signed revoke verifies");

    let coz =
        cyphr::replay::StoredCoz::from_wire(format!(r#"{{"pay":{pay},"sig":"{sig}"}}"#).as_bytes())
            .expect("the coz alone");
    let mut want = coz.to_wire();
    assert_eq!(want.pop(), Some(b'}'));
    want.extend_from_slice(format!(r#","keys":[{key}]}}"#).as_bytes());
    assert_eq!(
        String::from_utf8_lossy(revoke.evidence()),
        String::from_utf8_lossy(&want)
    );
}

/// A signed naked revoke of `golden` whose pay is the standard one with
/// `edit` applied, and the envelope that discloses `golden`.
fn signed_with(edit: impl FnOnce(&mut serde_json::Map<String, Value>)) -> Value {
    let pool = pool();
    let golden = Kp::of(&pool, "golden");
    let mut pay = json!({
        "alg": golden.alg,
        "now": 1_700_000_000,
        "rvk": 1_700_000_000,
        "tmb": golden.tmb.to_b64(),
        "typ": "cyphr.me/cyphr/key/revoke",
    });
    edit(pay.as_object_mut().expect("object"));
    pay.as_object_mut().expect("object").sort_keys();
    let bytes = serde_json::to_vec(&pay).expect("pay");
    let (sig, _) = test_fixtures::sign_unchecked(&golden.alg, golden.prv(), &bytes).expect("sign");
    json!({
        "pay": pay,
        "sig": Base64UrlUnpadded::encode_string(&sig),
        "keys": [{"alg": golden.alg, "pub": b64(&golden.pubb)}],
    })
}

/// Backs SPEC 6.4 (`rvk` and `now` "must be a positive integer less than
/// 2^53 - 1"): a naked revoke is held to the range the chain's `key/revoke`
/// already enforces on `now`. Each signed revoke below carries a valid
/// `rvk` and a `now` of 0, -1 or 2^53 and must be refused as malformed (or a
/// bad `rvk`-range value), never verified. Controls: `now` at 1 and at
/// 2^53 - 1 verify, and an absent `now` still does (pinned elsewhere).
/// Turns red while `parse_naked_revoke` range-checks `rvk` alone.
#[test]
fn a_present_naked_revoke_now_is_range_checked() {
    for now in [1_i64, 9_007_199_254_740_991] {
        let r = verify_naked_revoke(&signed_with(|p| {
            p.insert("now".into(), json!(now));
        }));
        assert!(r.is_ok(), "control, now = {now}: {r:?}");
    }
    let r = verify_naked_revoke(&signed_with(|p| {
        p.remove("now");
    }));
    assert!(r.is_ok(), "control, absent now: {r:?}");

    for now in [0_i64, -1, 9_007_199_254_740_992] {
        let r = verify_naked_revoke(&signed_with(|p| {
            p.insert("now".into(), json!(now));
        }));
        assert!(
            matches!(r, Err(RevokeFailure::Malformed(_) | RevokeFailure::BadRvk)),
            "now = {now} must be refused as out of range: {r:?}"
        );
    }
}

/// Backs SPEC 6.4 (a revoke is signed by the key it revokes: `id`, which
/// names another key, is not a revoke member): a naked revoke carrying an
/// `id` member, validly signed by the revoked key, is `Malformed`, as the
/// chain's `key/revoke` refuses it. Turns red while `parse_naked_revoke`
/// ignores `id`.
#[test]
fn a_naked_revoke_naming_an_id_is_malformed() {
    let pool = pool();
    let other = Kp::of(&pool, "key_a").tmb.to_b64();
    let r = verify_naked_revoke(&signed_with(|p| {
        p.insert("id".into(), json!(other));
    }));
    assert!(
        matches!(r, Err(RevokeFailure::Malformed(_))),
        "an `id` member must be refused: {r:?}"
    );
}
