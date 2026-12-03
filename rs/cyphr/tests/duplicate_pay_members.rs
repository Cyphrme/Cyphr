//! A pay with a repeated member is refused, never read as its last value
//! (the Coz README: "duplicate fields must result in an error"), and a typ
//! is a core transaction only when its authority is the first path unit
//! (SPEC `auth`: "the first path unit").
//!
//! Properties: for a valid pay with any one member repeated at any position,
//! the same value or another, whether the signature covers the last-wins
//! form or the duplicated text, neither `verify_signed` nor the stored form
//! accepts it, and the refusal names a duplicate member; a typ of
//! `<extra>/<authority>/cyphr/<verb>` is no core transaction.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::Key;
use cyphr::parsed_coz::{typ, verify_signed};
use cyphr::replay::StoredCoz;
use proptest::prelude::*;

type Members = Vec<(String, String)>;

fn text(members: &Members) -> String {
    let body: Vec<String> = members
        .iter()
        .map(|(k, v)| format!("\"{k}\":{v}"))
        .collect();
    format!("{{{}}}", body.join(","))
}

/// Each name once, at its last occurrence: how a last-wins reader sees it.
fn last_wins(members: &Members) -> Members {
    members
        .iter()
        .enumerate()
        .filter(|(i, (k, _))| !members[i + 1..].iter().any(|(k2, _)| k2 == k))
        .map(|(_, m)| m.clone())
        .collect()
}

struct Case {
    kp: coz::KeyPair,
    key: Key,
}

fn case() -> Case {
    let kp = coz::Alg::from_str("ES256")
        .expect("ES256")
        .generate_keypair();
    let key = Key::from_pub_key("ES256", kp.pub_bytes.clone()).expect("key");
    Case { kp, key }
}

impl Case {
    fn base(&self, typ: &str, extra: &[(String, String)]) -> Members {
        let mut m: Members = vec![
            ("alg".into(), "\"ES256\"".into()),
            ("now".into(), "1700000000".into()),
            ("tmb".into(), format!("\"{}\"", self.key.tmb().to_b64())),
            ("typ".into(), format!("\"{typ}\"")),
        ];
        m.extend(extra.iter().cloned());
        m
    }

    fn sign(&self, pay: &str) -> Option<Vec<u8>> {
        coz::sign_json(
            pay.as_bytes(),
            "ES256",
            &self.kp.prv_bytes,
            &self.kp.pub_bytes,
        )
        .map(|s| s.0)
    }
}

/// Both readings of a refusal: it is an error that names a duplicate member.
fn names_duplicate(e: &impl std::fmt::Display) -> bool {
    e.to_string().to_lowercase().contains("duplicate")
}

/// Whether `pay` with `sig` is refused, by the bytes verifier and by the
/// stored form, each naming a duplicate; the failure says which accepted.
fn refused(c: &Case, pay: &str, sig: &[u8]) -> Result<(), String> {
    match verify_signed(pay.as_bytes(), sig, &c.key) {
        Ok(_) => return Err(format!("verify_signed accepted {pay}")),
        Err(e) if !names_duplicate(&e) => {
            return Err(format!(
                "verify_signed refused {pay} without naming a duplicate: {e}"
            ));
        },
        Err(_) => {},
    }
    let wire = format!(
        r#"{{"pay":{pay},"sig":"{}"}}"#,
        Base64UrlUnpadded::encode_string(sig)
    );
    match StoredCoz::from_wire(wire.as_bytes()) {
        Ok(_) => Err(format!("the stored form accepted {pay}")),
        Err(e) if !names_duplicate(&e) => Err(format!(
            "the stored form refused {pay} without naming a duplicate: {e}"
        )),
        Err(_) => Ok(()),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Catches: a repeated pay member that verifies, the last value winning.
    #[test]
    #[ignore = "RED(duplicate-pay-member): a pay with a repeated member verifies and is stored, the last value winning"]
    fn a_pay_with_a_repeated_member_is_refused(
        extra in proptest::collection::btree_map("x[a-z]{1,3}", "[a-z0-9]{0,5}", 0..4),
        of in any::<prop::sample::Index>(),
        at in any::<prop::sample::Index>(),
        same in any::<bool>(),
    ) {
        let c = case();
        let extra: Vec<_> = extra.into_iter().map(|(k, v)| (k, format!("\"{v}\""))).collect();
        let mut members = c.base("cyphr.me/msg/create", &extra);
        let (name, value) = members[of.index(members.len())].clone();
        // Repeating `alg`, `tmb` or `now` with another value would change
        // what is verified for a reason other than the repetition.
        let value = if same || matches!(name.as_str(), "alg" | "tmb" | "now") {
            value
        } else {
            "\"other\"".to_string()
        };
        members.insert(at.index(members.len() + 1), (name, value));
        let dup = text(&members);
        let mut sigs = vec![c.sign(&text(&last_wins(&members))).expect("sign the last-wins form")];
        sigs.extend(c.sign(&dup));
        for sig in sigs {
            prop_assert!(refused(&c, &dup, &sig).is_ok(), "{}", refused(&c, &dup, &sig).unwrap_err());
        }
    }

    /// Catches: a typ spelled with extra leading path units read as a core
    /// transaction by a loose suffix match.
    #[test]
    #[ignore = "RED(first-unit-authority): a multi-segment authority is classified as a core transaction"]
    fn a_typ_with_a_multi_segment_authority_is_no_core_transaction(
        extra in "[a-z0-9]{1,8}",
        authority in "[a-z0-9.]{1,8}",
        verb in prop::sample::select(vec![
            "key/create", "key/delete", "key/replace", "key/revoke",
            "principal/create", "principal/delete", "commit/create",
        ]),
    ) {
        let spoof = format!("{extra}/{authority}/cyphr/{verb}");
        prop_assert!(!typ::is_transaction(&spoof), "{spoof} classified as a transaction");
        let genuine = format!("cyphr.me/cyphr/{verb}");
        prop_assert!(typ::is_transaction(&genuine));
    }
}

/// Regression pin for one defect: a pay signed as `msg/create`-then-
/// `key/delete` last-wins is not accepted as a `key/delete` through a
/// duplicate `typ`, in either member order.
#[test]
#[ignore = "RED(duplicate-pay-member): a duplicate typ lets a signed last-wins pay run as another \
            transaction"]
fn a_duplicate_typ_cannot_change_what_a_signed_pay_is() {
    let c = case();
    for (first, last) in [
        ("cyphr.me/cyphr/msg/create", "cyphr.me/cyphr/key/delete"),
        ("cyphr.me/cyphr/key/delete", "cyphr.me/cyphr/msg/create"),
    ] {
        let tmb = c.key.tmb().to_b64();
        let signed = format!(r#"{{"alg":"ES256","now":1,"tmb":"{tmb}","typ":"{last}"}}"#);
        let sig = c.sign(&signed).expect("sign");
        let dup =
            format!(r#"{{"alg":"ES256","now":1,"tmb":"{tmb}","typ":"{first}","typ":"{last}"}}"#);
        refused(&c, &dup, &sig).unwrap_or_else(|why| panic!("{why}"));
    }
}
