//! A bearer token is verified over the pay bytes that were signed and
//! received, in their written member order, never a key-sorted form.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_server::auth::ServerIdentity;
use cyphr_server::auth::token::BEARER_TOKEN_TYP;

/// Regression pin: a token whose pay is written out of key order verifies,
/// and the same pay with two members swapped, not re-signed, does not.
#[test]
fn a_token_is_verified_over_the_received_member_order() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("server.key");
    let kp = coz::Alg::Ed25519.generate_keypair();
    cyphr_server::auth::create_key_file(&path, &kp).expect("key file");
    let id = ServerIdentity::load_from_path(&path).expect("identity");
    let tmb = id
        .alg()
        .compute_thumbprint(id.pub_key())
        .expect("tmb")
        .to_b64();
    let pg = format!("SHA-256:{}", Base64UrlUnpadded::encode_string(&[1u8; 32]));
    let members = [
        format!(r#""typ":"{BEARER_TOKEN_TYP}""#),
        r#""perms":["read"]"#.to_string(),
        format!(r#""pg":"{pg}""#),
        r#""now":1700000000"#.to_string(),
        r#""aud":"cyphr.me""#.to_string(),
        r#""exp":4102444800"#.to_string(),
        format!(
            r#""ltmb":"SHA-512:{}""#,
            Base64UrlUnpadded::encode_string(&[2u8; 64])
        ),
        format!(r#""tmb":"{tmb}""#),
        r#""alg":"Ed25519""#.to_string(),
    ];
    let pay = format!("{{{}}}", members.join(","));
    let cad = coz::canonical_hash_for_alg(pay.as_bytes(), "Ed25519", None).expect("cad");
    let sig = id.signer().sign_now(&cad).expect("sign");
    let token = |pay: &str| {
        format!(
            r#"{{"pay":{pay},"sig":"{}"}}"#,
            Base64UrlUnpadded::encode_string(&sig)
        )
    };
    let claims = id
        .verify_token(&token(&pay), "cyphr.me", 1_700_000_001)
        .expect("a token signed in written order verifies");
    let read = cyphr_server::auth::token::Permission::new("read").expect("a permission");
    assert!(claims.permissions().contains(&read));

    let mut swapped = members.clone();
    swapped.swap(0, 8);
    let swapped = format!("{{{}}}", swapped.join(","));
    assert!(
        id.verify_token(&token(&swapped), "cyphr.me", 1_700_000_001)
            .is_err(),
        "a reordered token verified as the one that was signed"
    );
}
