//! The transport binding statement discloses its signer as `keys`, an
//! array of exactly one key (SPEC 4.6.1: "the plural is always used";
//! "`key` - Use `keys`"), the shape a naked revoke already has. The
//! singular `key` is refused, as `verify_naked_revoke` refuses it.
//!
//! Node K3, acceptance: "a statement carrying `key` is refused".

mod common;

use common::{Kp, kp};
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_net::transport::{BindStatement, Role, assemble_statement, statement_pay};
use serde_json::{Value, json};

const HASH: &[u8] = &[7; 32];
const NOW: i64 = 1_700_000_000;

/// A signed responder statement by `signer`, assembled with its sidecar.
fn statement(signer: &Kp, with_key: bool) -> Vec<u8> {
    let pg = signer.pg();
    let pay = statement_pay(
        signer.kp.alg.name(),
        &signer.tmb,
        &pg,
        Role::Responder,
        HASH,
        NOW,
    )
    .expect("pay");
    let (sig, _) = coz::sign_json(
        &pay,
        signer.kp.alg.name(),
        &signer.kp.prv_bytes,
        &signer.kp.pub_bytes,
    )
    .expect("sign");
    let key = with_key.then_some((
        signer.kp.alg.name(),
        signer.kp.pub_bytes.as_slice(),
        &signer.tmb,
    ));
    assemble_statement(&pay, &sig, key).expect("assemble")
}

fn key_json(signer: &Kp) -> Value {
    json!({
        "alg": signer.kp.alg.name(),
        "pub": Base64UrlUnpadded::encode_string(&signer.kp.pub_bytes),
        "tmb": signer.tmb.to_b64(),
    })
}

/// The statement with its sidecar members replaced: `None` removes the
/// member, `Some` sets it.
fn with_members(bytes: &[u8], key: Option<Value>, keys: Option<Value>) -> Vec<u8> {
    let mut v: Value = serde_json::from_slice(bytes).expect("statement json");
    let o = v.as_object_mut().expect("object");
    o.remove("key");
    o.remove("keys");
    if let Some(key) = key {
        o.insert("key".into(), key);
    }
    if let Some(keys) = keys {
        o.insert("keys".into(), keys);
    }
    serde_json::to_vec(&v).expect("json")
}

/// What the receiver makes of a statement's sidecar: the key, no key, or
/// a refusal, whether at parse or when the sidecar is read.
fn sidecar(bytes: &[u8]) -> Result<Option<cyphr::Key>, cyphr_net::transport::TransportError> {
    BindStatement::parse(bytes)?.sidecar_key()
}

/// Claim: the sender writes the one-key sidecar as `keys: [key]` and never
/// as `key`, and a receiver reads it back to the same key. Absent a
/// sidecar, neither member is written.
///
/// Turns red if the assembled statement carries `key` or lacks `keys`, or
/// the round trip yields another key.
#[test]
fn the_sidecar_is_written_as_keys_of_exactly_one() {
    let s = kp();
    let with = statement(&s, true);
    let v: Value = serde_json::from_slice(&with).expect("json");
    assert!(
        v.get("key").is_none(),
        "the singular `key` is prohibited: {v}"
    );
    assert_eq!(
        v.get("keys"),
        Some(&json!([key_json(&s)])),
        "the sidecar is `keys`, one key: {v}"
    );
    let read = sidecar(&with).expect("own statement parses").expect("key");
    assert_eq!(read.tmb(), &s.tmb);
    assert_eq!(read.pub_key(), s.kp.pub_bytes.as_slice());

    let without: Value = serde_json::from_slice(&statement(&s, false)).expect("json");
    assert!(without.get("key").is_none() && without.get("keys").is_none());
    assert!(sidecar(&statement(&s, false)).expect("parses").is_none());
}

/// Claim: a statement carrying the singular `key` is refused, alone or
/// beside a valid `keys`, as a naked revoke carrying it is.
///
/// Turns red if the receiver reads `key`, or reads `keys` and ignores a
/// `key` beside it.
#[test]
fn a_statement_carrying_key_is_refused() {
    let s = kp();
    let base = statement(&s, true);
    let old = with_members(&base, Some(key_json(&s)), None);
    assert!(sidecar(&old).is_err(), "`key` alone is refused");
    let both = with_members(&base, Some(key_json(&s)), Some(json!([key_json(&s)])));
    assert!(sidecar(&both).is_err(), "`key` beside `keys` is refused");
    let good = with_members(&base, None, Some(json!([key_json(&s)])));
    assert!(
        sidecar(&good).expect("keys of one is read").is_some(),
        "control: the same key as `keys` is read"
    );
}

/// Claim: `keys` is exactly one key: none, two, a non-array, and a key
/// whose `tmb` is not its `pub`'s are each refused.
///
/// Turns red if `keys` is ignored (read as no sidecar) or accepts any
/// other length or a lying thumbprint.
#[test]
fn keys_must_be_one_honest_key() {
    let (s, other) = (kp(), kp());
    let base = statement(&s, true);
    let refused = |keys: Value| sidecar(&with_members(&base, None, Some(keys))).is_err();
    assert!(refused(json!([])), "no key");
    assert!(
        refused(json!([key_json(&s), key_json(&other)])),
        "two keys"
    );
    assert!(refused(json!(key_json(&s))), "an object, not an array");
    let mut lying = key_json(&s);
    lying["tmb"] = other.tmb.to_b64().into();
    assert!(refused(json!([lying])), "a thumbprint that is not its key's");
}
