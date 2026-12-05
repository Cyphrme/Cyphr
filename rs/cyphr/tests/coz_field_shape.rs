//! The shape of a coz's fields at the parse boundary, read through
//! `ParsedCoz::from_pay` so the verdict is the parser's and not a later
//! stage's: required fields are required, a self-revoke has no `id`
//! member, a key `id` has the width of a hash, and a base64url value is the
//! canonical encoding or nothing (no alias of the same bytes).

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use coz::{Czd, Pay};
use cyphr::error::Error;
use cyphr::nonce::Nonce;
use cyphr::parsed_coz::{ParsedCoz, SignedCoz, typ};
use cyphr::replay::{KeyEntry, StoredCoz, WireError};
use cyphr::state::{HashAlg, TaggedDigest};
use serde_json::{Value, json};

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn tagged(alg: &str, len: usize) -> String {
    format!("{alg}:{}", b64(&vec![0x5A; len]))
}

/// `from_pay` over `pay`, with a placeholder signature: it does not verify.
fn parse(pay: &Value) -> Result<ParsedCoz, Error> {
    let parsed: Pay = serde_json::from_value(pay.clone()).expect("a pay");
    let raw = SignedCoz::new(&serde_json::to_vec(pay).expect("bytes"), &[0; 64]).expect("raw");
    ParsedCoz::from_pay(&parsed, Czd::from_bytes(vec![0; 32]), HashAlg::Sha256, raw)
}

fn is_malformed(r: &Result<ParsedCoz, Error>) -> bool {
    matches!(r, Err(Error::MalformedPayload))
}

/// A pay of `typ` (the protocol suffix) with the given extra members.
fn pay(typ: &str, extra: Value) -> Value {
    let mut p = json!({"alg": "Ed25519", "now": 1_700_000_000, "tmb": b64(&[0xAA; 32]),
        "typ": format!("cyphr.me/{typ}")});
    for (k, v) in extra.as_object().expect("object") {
        p[k] = v.clone();
    }
    p
}

/// Every typ whose parse reads an `id`, with a well-formed one.
fn id_bearing() -> Vec<(&'static str, Value)> {
    let bare = json!({"id": b64(&[0x11; 32])});
    let digest = json!({"id": tagged("SHA-256", 32)});
    let mut all = vec![];
    for t in [typ::KEY_CREATE, typ::KEY_DELETE, typ::KEY_REPLACE] {
        all.push((t, bare.clone()));
    }
    for t in [
        typ::PRINCIPAL_CREATE,
        typ::PRINCIPAL_DELETE,
        typ::FREEZE_CREATE,
        typ::FREEZE_DELETE,
        typ::DS_CREATE,
    ] {
        all.push((t, digest.clone()));
    }
    for t in [
        typ::NONCE_CREATE_PR,
        typ::NONCE_DELETE_PR,
        typ::NONCE_CREATE_AT,
        typ::NONCE_DELETE_AT,
        typ::NONCE_CREATE_KT,
        typ::NONCE_DELETE_KT,
    ] {
        all.push((t, bare.clone()));
    }
    all
}

/// Pin for `id` being required (SPEC 7.2) on every verb that reads one:
/// the well-formed pay parses and the same pay without `id` is
/// `MalformedPayload`. Red if any arm substitutes a default for an absent
/// `id` (`extract_id`, `extract_tagged`, the nonce `id` read).
#[test]
fn every_id_bearing_typ_requires_its_id() {
    for (t, extra) in id_bearing() {
        let with = pay(t, extra);
        let parsed = parse(&with);
        assert!(parsed.is_ok(), "{t} with an id: {parsed:?}");
        let mut without = with;
        without.as_object_mut().expect("object").remove("id");
        let got = parse(&without);
        assert!(is_malformed(&got), "{t} without an id: {got:?}");
    }
}

/// Catches: a self-revoke's "`id` MUST be absent" read as "no decodable
/// `id`", so a present but non-string, null or undecodable `id` passes as
/// absent. Any present `id` is `MalformedPayload`; none parses.
#[test]
fn a_self_revoke_with_any_id_member_is_malformed() {
    let ok = parse(&pay(typ::KEY_REVOKE, json!({"rvk": 1_700_000_000})));
    assert!(ok.is_ok(), "control: {ok:?}");
    for id in [json!(5), Value::Null, json!("***"), json!(b64(&[0x11; 32]))] {
        let got = parse(&pay(
            typ::KEY_REVOKE,
            json!({"rvk": 1_700_000_000, "id": id}),
        ));
        assert!(is_malformed(&got), "id {id}: {got:?}");
    }
}

/// Pin for `from_pay` reading `tmb` and `now` with no default: a pay
/// lacking either is `MalformedPayload`. The end-to-end test asserts
/// `is_err()` only, so it survives relaxing these reads.
#[test]
fn a_pay_missing_tmb_or_now_is_malformed() {
    let full = pay(typ::KEY_CREATE, json!({"id": b64(&[0x11; 32])}));
    assert!(parse(&full).is_ok(), "control");
    for field in ["tmb", "now"] {
        let mut p = full.clone();
        p.as_object_mut().expect("object").remove(field);
        let got = parse(&p);
        assert!(is_malformed(&got), "without {field}: {got:?}");
    }
}

/// The canonical encoding of `bytes` and an alias of it: the last character
/// with a spare bit set (the canonical encoding of 32 or 64 bytes leaves 2
/// or 4 spare bits, all zero).
fn alias_of(canonical: &str) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let (head, last) = canonical.split_at(canonical.len() - 1);
    let idx = ALPHABET
        .iter()
        .position(|&c| c == last.as_bytes()[0])
        .expect("a base64url character");
    format!("{head}{}", ALPHABET[idx | 1] as char)
}

fn key_entry(kp: &coz::KeyPair) -> KeyEntry {
    let tmb = kp.alg.compute_thumbprint(&kp.pub_bytes).expect("tmb");
    KeyEntry {
        alg: kp.alg.name().to_string(),
        pub_key: b64(&kp.pub_bytes),
        tmb: tmb.to_b64(),
        tag: None,
        now: None,
    }
}

/// Pin for the canonical base64url rule at every site that reads one
/// outside a coz's key `id` (covered by the SPEC 2.2.2 conformance test):
/// the canonical text of 32 or 64 bytes is accepted and its alias of the
/// same length is refused. It goes red if a site is switched to a lenient
/// decoder.
#[test]
fn a_non_canonical_base64url_alias_is_refused_at_every_site() {
    for (bytes, label, alg) in [
        (&[0xA7; 32][..], "SHA-256", HashAlg::Sha256),
        (&[0x5C; 64][..], "SHA-512", HashAlg::Sha512),
    ] {
        let canon = b64(bytes);
        let alias = alias_of(&canon);
        assert_ne!(&alias, &canon);
        let (lab_canon, lab_alias) = (format!("{label}:{canon}"), format!("{label}:{alias}"));
        assert!(lab_canon.parse::<TaggedDigest>().is_ok());
        assert!(lab_alias.parse::<TaggedDigest>().is_err(), "tagged digest");
        assert!(Nonce::parse(&canon, alg).is_ok());
        assert!(Nonce::parse(&alias, alg).is_err(), "bare nonce");
        assert!(Nonce::parse(&lab_canon, alg).is_ok());
        assert!(Nonce::parse(&lab_alias, alg).is_err(), "labelled nonce");
    }

    // Key entry: Ed25519 has a 32-byte `pub` and `tmb`, ES256 a 64-byte `pub`.
    for alg in [coz::Alg::Ed25519, coz::Alg::ES256] {
        let kp = alg.generate_keypair();
        let ok = key_entry(&kp);
        assert!(ok.to_key().is_ok(), "control key entry");
        let bad_pub = KeyEntry {
            pub_key: alias_of(&ok.pub_key),
            ..ok.clone()
        };
        assert!(
            matches!(bad_pub.to_key(), Err(WireError::KeyFields)),
            "pub alias"
        );
        let bad_tmb = KeyEntry {
            tmb: alias_of(&ok.tmb),
            ..ok
        };
        assert!(
            matches!(bad_tmb.to_key(), Err(WireError::KeyFields)),
            "tmb alias"
        );
    }

    // A coz: its `sig` (64 bytes) and its pay's `tmb` (32).
    let kp = coz::Alg::Ed25519.generate_keypair();
    let tmb = kp
        .alg
        .compute_thumbprint(&kp.pub_bytes)
        .expect("tmb")
        .to_b64();
    let pay_text = |tmb: &str| {
        format!(
            r#"{{"alg":"Ed25519","now":1700000000,"tmb":"{tmb}","typ":"cyphr.me/comment/create"}}"#
        )
    };
    let (sig, _) = coz::sign_json(
        pay_text(&tmb).as_bytes(),
        "Ed25519",
        &kp.prv_bytes,
        &kp.pub_bytes,
    )
    .expect("sign");
    let wire = |pay: &str, sig: &str| format!(r#"{{"pay":{pay},"sig":"{sig}"}}"#).into_bytes();
    let sig_ok = b64(&sig);
    assert!(
        StoredCoz::from_wire(&wire(&pay_text(&tmb), &sig_ok)).is_ok(),
        "control coz"
    );
    let bad_sig = StoredCoz::from_wire(&wire(&pay_text(&tmb), &alias_of(&sig_ok)));
    assert!(matches!(bad_sig, Err(WireError::BadSig)), "sig alias");
    assert!(
        matches!(
            StoredCoz::from_wire(&wire(&pay_text(&alias_of(&tmb)), &sig_ok)),
            Err(WireError::Header(_))
        ),
        "pay tmb alias"
    );
}

/// Catches: a key `id` read as any base64url bytes whatever their length,
/// so one that is no hash's output size is accepted (SPEC 2.2.3: `id` is a
/// thumbprint, a digest of a supported hash). Widths that no supported hash
/// produces are `MalformedPayload`; 32, 48 and 64 parse. Which supported
/// hash the width must match is not asserted: that is open with the spec
/// author.
#[test]
fn a_key_id_of_an_impossible_width_is_malformed() {
    for t in [typ::KEY_CREATE, typ::KEY_DELETE, typ::KEY_REPLACE] {
        for len in [1, 20, 31, 33, 100] {
            let got = parse(&pay(t, json!({"id": b64(&vec![0x11; len])})));
            assert!(
                is_malformed(&got),
                "{t}: id of {len} bytes: {:?}",
                got.as_ref().map(ParsedCoz::kind)
            );
        }
        for len in [32, 48, 64] {
            let got = parse(&pay(t, json!({"id": b64(&vec![0x11; len])})));
            assert!(got.is_ok(), "{t}: control, id of {len} bytes: {got:?}");
        }
    }
}
