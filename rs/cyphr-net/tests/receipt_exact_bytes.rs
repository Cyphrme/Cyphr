//! A server-signed receipt is verified over the bytes that were signed and
//! received: a statement whose pay members are written out of key order
//! verifies, and the same statement with two members swapped, not
//! re-signed, does not.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_net::{PatchFailure, verify_authenticated_envelope};

fn pg() -> String {
    format!("SHA-256:{}", Base64UrlUnpadded::encode_string(&[1u8; 32]))
}

fn body(pay: &str, sig: &[u8]) -> serde_json::Value {
    let coz: serde_json::Value = serde_json::from_str(&format!(
        r#"{{"pay":{pay},"sig":"{}"}}"#,
        Base64UrlUnpadded::encode_string(sig)
    ))
    .expect("coz json");
    serde_json::json!({ "statement": { "kind": "signed", "coz": coz } })
}

/// Regression pin: the receipt path verifies the received member order
/// (the pay is written in reverse key order) and refuses a reordered pay.
#[test]
fn a_receipt_is_verified_over_the_received_member_order() {
    let kp = coz::Alg::Ed25519.generate_keypair();
    let key = cyphr::Key::from_pub_key(coz::Alg::Ed25519.name(), kp.pub_bytes.clone())
        .expect("a key");
    let tmb = kp
        .alg
        .compute_thumbprint(&kp.pub_bytes)
        .expect("tmb")
        .to_b64();
    let digest = format!("SHA-256:{}", Base64UrlUnpadded::encode_string(&[9u8; 32]));
    let members = [
        r#""typ":"cyphr-server/receipt/tip""#.to_string(),
        format!(r#""tmb":"{tmb}""#),
        r#""sequence":1"#.to_string(),
        format!(r#""roots":{{"pr":"{digest}","sr":null,"ar":null,"cr":null}}"#),
        format!(r#""pg":"{}""#, pg()),
        format!(r#""commit_id":"{digest}""#),
        r#""alg":"Ed25519""#.to_string(),
    ];
    let pay = format!("{{{}}}", members.join(","));
    let (sig, _) =
        test_fixtures::sign_unchecked("Ed25519", &kp.prv_bytes, pay.as_bytes()).expect("sign");
    let id: cyphr::PrincipalGenesis = pg().parse().expect("a labelled id");

    let report = verify_authenticated_envelope(&body(&pay, &sig), &key, &id)
        .expect("a receipt signed in written order verifies");
    assert_eq!(report.sequence, 1);

    let mut swapped = members.clone();
    swapped.swap(0, 6);
    let swapped = format!("{{{}}}", swapped.join(","));
    assert_eq!(
        verify_authenticated_envelope(&body(&swapped, &sig), &key, &id).unwrap_err(),
        PatchFailure::EnvelopeUnsignedOrMisSigned,
        "a reordered receipt verified as the one that was signed"
    );
}
