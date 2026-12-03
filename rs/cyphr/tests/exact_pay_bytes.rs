//! A verifier hashes and verifies the exact pay bytes it received (Coz,
//! SPEC 20.2): the pay as written, never a key-sorted or otherwise
//! re-serialized form. The signature covers the written member order, so a
//! store that sorts before hashing computes a czd the signer never made and
//! cannot verify what it kept.
//!
//! Properties: the SPEC 20.2 golden message, in its written (unsorted)
//! order, yields the SPEC's `cad` and `czd` and its bytes survive ingestion
//! (golden); for a pay of random member order signed in that order, the
//! received bytes are kept, the czd is the czd of those bytes and they
//! verify (generated); swapping two members of a signed pay without
//! re-signing makes it fail to verify, and re-signing the swapped bytes
//! gives another czd (metamorphic).

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::Key;
use cyphr::error::Error;
use cyphr::parsed_coz::{compute_cad, compute_czd, verify_signed};
use cyphr::replay::StoredCoz;
use proptest::prelude::*;

// SPEC 20.1 User Key 0 and the 20.2 golden message, members in written order.
const GOLDEN_PAY: &str = r#"{"msg":"Coz is a cryptographic JSON messaging specification.","alg":"ES256","now":1623132000,"tmb":"U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg","typ":"cyphr.me/msg/create"}"#;
const GOLDEN_SIG: &str =
    "OJ4_timgp-wxpLF3hllrbe55wdjhzGOLgRYsGO1BmIMYbo4VKAdgZHnYyIU907ZTJkVr8B81A2K8U4nQA6ONEg";
const KEY0_PUB: &str =
    "2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g";
const GOLDEN_CAD: &str = "XzrXMGnY0QFwAKkr43Hh-Ku3yUS8NVE0BdzSlMLSuTU";
const GOLDEN_CZD: &str = "xrYMu87EXes58PnEACcDW1t0jF2ez4FCN-njTF0MHNo";

fn b64(s: &str) -> Vec<u8> {
    Base64UrlUnpadded::decode_vec(s).expect("base64url")
}

fn wire(pay: &str, sig: &[u8]) -> Vec<u8> {
    format!(
        r#"{{"pay":{pay},"sig":"{}"}}"#,
        Base64UrlUnpadded::encode_string(sig)
    )
    .into_bytes()
}

/// The pay members as `(name, json value text)`, in written order.
type Members = Vec<(String, String)>;

fn text(members: &Members) -> String {
    let body: Vec<String> = members
        .iter()
        .map(|(k, v)| format!("\"{k}\":{v}"))
        .collect();
    format!("{{{}}}", body.join(","))
}

struct Signer {
    kp: coz::KeyPair,
    key: Key,
}

fn signer() -> Signer {
    let kp = coz::Alg::from_str("ES256")
        .expect("ES256")
        .generate_keypair();
    let key = Key::from_pub_key("ES256", kp.pub_bytes.clone()).expect("a generated key");
    Signer { kp, key }
}

impl Signer {
    /// The four required members, then `extras`, in that order.
    fn members(&self, extras: &[(String, String)]) -> Members {
        let mut m: Members = vec![
            ("alg".into(), "\"ES256\"".into()),
            ("now".into(), "1700000000".into()),
            ("tmb".into(), format!("\"{}\"", self.key.tmb().to_b64())),
            ("typ".into(), "\"cyphr.me/msg/create\"".into()),
        ];
        m.extend(extras.iter().cloned());
        m
    }

    fn sign(&self, pay: &str) -> Vec<u8> {
        coz::sign_json(
            pay.as_bytes(),
            "ES256",
            &self.kp.prv_bytes,
            &self.kp.pub_bytes,
        )
        .expect("sign")
        .0
    }
}

fn extras() -> impl Strategy<Value = Vec<(String, String)>> {
    proptest::collection::btree_map("x[a-z]{1,3}", "[a-zA-Z0-9]{0,6}", 1..6).prop_map(|m| {
        m.into_iter()
            .map(|(k, v)| (k, format!("\"{v}\"")))
            .collect()
    })
}

/// Catches: ingestion that key-sorts the pay before hashing, so the SPEC's
/// own golden message gets a czd the SPEC does not give it.
#[test]
#[ignore = "RED(exact-pay-bytes): ingest key-sorts the pay, so the SPEC golden message is kept and \
            hashed in another order"]
fn the_spec_golden_message_keeps_its_written_bytes_and_digests() {
    let sig = b64(GOLDEN_SIG);
    let stored = StoredCoz::from_wire(&wire(GOLDEN_PAY, &sig)).expect("the golden coz ingests");
    assert_eq!(
        String::from_utf8_lossy(stored.pay_json()),
        GOLDEN_PAY,
        "the retained pay is not the received bytes"
    );
    let cad = compute_cad(stored.pay_json(), "ES256").expect("cad");
    assert_eq!(Base64UrlUnpadded::encode_string(cad.as_bytes()), GOLDEN_CAD);
    assert_eq!(
        stored.czd().to_b64(),
        GOLDEN_CZD,
        "the stored czd is not the SPEC's"
    );
    let key = Key::from_pub_key("ES256", b64(KEY0_PUB)).expect("User Key 0");
    let czd = verify_signed(stored.pay_json(), stored.sig(), &key)
        .expect("the retained bytes verify under User Key 0");
    assert_eq!(czd.to_b64(), GOLDEN_CZD);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Catches: ingestion that re-orders a signed pay, for any member order.
    #[test]
    #[ignore = "RED(exact-pay-bytes): ingest key-sorts the pay, so the kept bytes are not the received member order"]
    fn a_pay_signed_in_any_member_order_is_kept_and_verifies(
        extra in extras(),
        seed in any::<u64>(),
    ) {
        let s = signer();
        let mut members = s.members(&extra);
        // A shuffle driven by the drawn seed: member order is random per case.
        let mut seed = seed;
        for i in (1..members.len()).rev() {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            members.swap(i, (seed >> 33) as usize % (i + 1));
        }
        let pay = text(&members);
        let sig = s.sign(&pay);
        let stored = StoredCoz::from_wire(&wire(&pay, &sig)).expect("ingests");
        prop_assert_eq!(String::from_utf8_lossy(stored.pay_json()).into_owned(), pay.clone());
        let want = compute_czd(pay.as_bytes(), &sig, "ES256").expect("czd");
        prop_assert_eq!(stored.czd().to_b64(), want.to_b64());
        prop_assert!(verify_signed(stored.pay_json(), stored.sig(), &s.key).is_ok());
    }

    /// Catches: a store that lets a pay with members swapped verify as the
    /// pay that was signed (a sorted store maps both to one byte string).
    #[test]
    #[ignore = "RED(exact-pay-bytes): ingest key-sorts the pay, so a swapped copy of a sorted pay verifies as the signed one"]
    fn a_pay_with_two_members_swapped_does_not_verify(
        extra in extras(),
        i in 0usize..4,
        j in 4usize..5,
    ) {
        let s = signer();
        let mut members = s.members(&extra);
        members.sort();
        let signed = text(&members);
        let sig = s.sign(&signed);
        members.swap(i, j);
        let swapped = text(&members);
        prop_assert_ne!(&signed, &swapped);
        let refused = match StoredCoz::from_wire(&wire(&swapped, &sig)) {
            Err(_) => true,
            Ok(stored) => matches!(
                verify_signed(stored.pay_json(), stored.sig(), &s.key),
                Err(Error::InvalidSignature)
            ),
        };
        prop_assert!(refused, "the swapped bytes verified as the signed pay");
    }

    /// Catches: two byte strings of different member order stored as one
    /// (the cad of the kept bytes, since an ECDSA czd differs per signature
    /// whatever the bytes).
    #[test]
    #[ignore = "RED(exact-pay-bytes): ingest key-sorts the pay, so two member orders are kept as one byte string"]
    fn swapped_members_re_signed_are_kept_as_different_bytes(
        extra in extras(),
        i in 0usize..4,
        j in 4usize..5,
    ) {
        let s = signer();
        let mut members = s.members(&extra);
        members.sort();
        let original = text(&members);
        let sig = s.sign(&original);
        let a = StoredCoz::from_wire(&wire(&original, &sig)).expect("ingests");
        members.swap(i, j);
        let swapped = text(&members);
        let sig2 = s.sign(&swapped);
        let b = StoredCoz::from_wire(&wire(&swapped, &sig2)).expect("ingests");
        let cad = |c: &StoredCoz| compute_cad(c.pay_json(), "ES256").expect("cad").as_bytes().to_vec();
        prop_assert_ne!(cad(&a), cad(&b));
    }
}
