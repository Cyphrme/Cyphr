//! Bearer tokens: the claims a token binds, the typed refusals of
//! `verify_token`, and the golden wire form, all through the public API.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::state::{HashAlg, TaggedDigest};
use cyphr::{CozDraft, PayEncoding, PrincipalGenesis};
use cyphr_server::auth::ServerIdentity;
use cyphr_server::auth::login::AuthorizedLogin;
use cyphr_server::auth::token::{
    AUDIENCE_FIELD, Binding, LOGIN_KEY_FIELD, Permission, Permissions, SessionTtl, TokenError,
};
use serde_json::Value;

const AUDIENCE: &str = "cyphr.me";

/// A login-shaped token under a fixed login key: some verifiable token.
fn issue_test_token(
    identity: &ServerIdentity,
    pg: &PrincipalGenesis,
    perms: Vec<String>,
    now: i64,
    ttl_secs: i64,
) -> Option<String> {
    // A login key must be a valid key: one derived from a fixed seed.
    let login_pub = coz::Alg::Ed25519.derive_public_key(&[7u8; 32])?;
    let tmb = coz::Alg::Ed25519.compute_thumbprint(&login_pub)?;
    let tmb = TaggedDigest::new(HashAlg::Sha512, tmb.as_bytes().to_vec()).ok()?;
    let login = AuthorizedLogin::for_tests(pg.clone(), AUDIENCE, tmb, Binding::Key, now);
    let perms = Permissions::new(perms.into_iter().filter_map(|p| Permission::new(p).ok()));
    identity
        .issue_login_token(&login, &perms, SessionTtl::new(ttl_secs).ok()?)
        .ok()
}

/// Write a signing key file for a fixed (deterministic) Ed25519
/// keypair, for golden-vector coverage.
fn write_fixed_key_file() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("signing-key.json");

    let prv_key = [0x11u8; 32];
    let pub_key = coz::Alg::Ed25519
        .derive_public_key(&prv_key)
        .expect("derive public key from fixed seed");

    let file = serde_json::json!({
        "alg": coz::Alg::Ed25519.name(),
        "pub_key": Base64UrlUnpadded::encode_string(&pub_key),
        "v": 1,
        "prv_key": Base64UrlUnpadded::encode_string(&prv_key),
    });
    std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
    (dir, path)
}

/// Write a signing key file for a fresh, randomly generated keypair.
fn write_random_key_file() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("signing-key.json");

    let kp = coz::Alg::Ed25519.generate_keypair();
    let file = serde_json::json!({
        "alg": kp.alg.name(),
        "pub_key": Base64UrlUnpadded::encode_string(&kp.pub_bytes),
        "v": 1,
        "prv_key": Base64UrlUnpadded::encode_string(&kp.prv_bytes),
    });
    std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
    (dir, path)
}

/// The labelled id whose digest is bytes 1..=32.
fn pr() -> cyphr::PrincipalGenesis {
    "SHA-256:AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"
        .parse()
        .expect("labelled id")
}

/// Backs: bearer-token claims are signature-bound; a rewritten claim is refused.
/// Unit: e2e cannot rewrite a token minted by the server.
#[test]
fn verify_rejects_tampered_claims() {
    let (_dir, path) = write_random_key_file();
    let identity = ServerIdentity::load_from_path(&path).expect("load signing key");

    let token = issue_test_token(&identity, &pr(), vec!["read".to_string()], 1_000, 300)
        .expect("issue token");

    // Flip a claim without re-signing: "read" -> "admin".
    let tampered = token.replace("read", "admin");
    assert_ne!(
        tampered, token,
        "test setup: replacement must actually change the token"
    );

    let result = identity.verify_token(&tampered, AUDIENCE, 1_100);
    assert!(
        matches!(result, Err(TokenError::InvalidSignature)),
        "tampered claims must fail signature verification, got: {result:?}"
    );
}

/// `token` with its pay edited by `edit` and signed again by `identity`:
/// what a message the server signed itself looks like.
fn resigned(
    identity: &ServerIdentity,
    token: &str,
    edit: impl FnOnce(&mut serde_json::Map<String, Value>),
) -> String {
    let coz: coz::CozJson = serde_json::from_str(token).expect("token is a coz");
    let mut pay = coz.pay.as_object().expect("pay is an object").clone();
    edit(&mut pay);
    let typ = pay.shift_remove("typ").expect("typ");
    let now = pay
        .shift_remove("now")
        .and_then(|n| n.as_i64())
        .expect("now");
    pay.shift_remove("alg");
    pay.shift_remove("tmb");
    let signed = CozDraft::new(
        typ.as_str().expect("typ is text"),
        now,
        pay,
        PayEncoding::AsBuilt,
    )
    .sign_now(identity.signer())
    .expect("server signs");
    String::from_utf8(signed.to_wire()).expect("token is text")
}

/// Backs: a token names the app it was minted for; the typed refusals
/// the e2e status code cannot tell apart. Unit: only the variant
/// distinguishes another audience from none.
#[test]
fn verify_refuses_another_or_no_audience() {
    let (_dir, path) = write_random_key_file();
    let identity = ServerIdentity::load_from_path(&path).expect("load signing key");
    let token = issue_test_token(&identity, &pr(), vec![], 1_000, 300).expect("issue token");
    assert!(matches!(
        identity.verify_token(&token, "other.example", 1_100),
        Err(TokenError::AudienceMismatch)
    ));

    let unnamed = resigned(&identity, &token, |pay| {
        pay.remove(AUDIENCE_FIELD);
    });
    assert!(matches!(
        identity.verify_token(&unnamed, AUDIENCE, 1_100),
        Err(TokenError::MissingClaim(AUDIENCE_FIELD))
    ));
}

/// Regression pin for the `typ` check in `verify_token`: a complete
/// server-signed pay under the challenge `typ` is refused as a token,
/// while the same re-signing under the bearer `typ` verifies, so `typ`
/// alone is why the first is refused. Red if the check is removed.
#[test]
fn verify_refuses_a_server_signed_non_token() {
    let (_dir, path) = write_random_key_file();
    let identity = ServerIdentity::load_from_path(&path).expect("load signing key");
    let token = issue_test_token(&identity, &pr(), vec![], 1_000, 300).expect("issue token");

    let challenge_typ = format!("{AUDIENCE}{}", cyphr_net::login::CHALLENGE_TYP_SUFFIX);
    let forged = resigned(&identity, &token, |pay| {
        pay.insert("typ".into(), challenge_typ.into());
    });
    assert!(matches!(
        identity.verify_token(&forged, AUDIENCE, 1_100),
        Err(TokenError::TypMismatch)
    ));

    let control = resigned(&identity, &token, |_| {});
    identity
        .verify_token(&control, AUDIENCE, 1_100)
        .expect("a re-signed token under the bearer typ verifies");
}

/// Backs: bearer tokens expire.
/// Unit: e2e cannot advance the server clock past `exp`.
#[test]
fn verify_rejects_expired_token() {
    let (_dir, path) = write_random_key_file();
    let identity = ServerIdentity::load_from_path(&path).expect("load signing key");

    let token = issue_test_token(&identity, &pr(), vec!["read".to_string()], 1_000, 300)
        .expect("issue token");

    // now == exp: expiry is inclusive of the boundary instant.
    let result = identity.verify_token(&token, AUDIENCE, 1_300);
    assert!(
        matches!(result, Err(TokenError::Expired)),
        "a token at/after its exp must be rejected, got: {result:?}"
    );
}

/// Backs the shared `json_fault` rule on the bearer path: a wrong-typed
/// token field is a typed refusal that does not echo the value.
#[test]
fn malformed_token_does_not_echo_values() {
    let (_dir, path) = write_random_key_file();
    let identity = ServerIdentity::load_from_path(&path).expect("load signing key");
    let err = identity
        .verify_token(r#"{"pay":{},"sig":424242424242}"#, AUDIENCE, 0)
        .expect_err("a numeric sig is malformed");
    assert!(matches!(err, TokenError::Malformed(_)));
    assert!(!err.to_string().contains("424242424242"), "{err}");
}

/// Byte-exact golden vector: a fixed key, fixed claims, and fixed
/// timestamps must always produce this exact wire-format string. A
/// silent change to field order, encoding, or the signing/canon
/// pipeline breaks this test loudly instead of drifting unnoticed.
#[test]
fn issued_token_matches_golden_vector() {
    let (_dir, path) = write_fixed_key_file();
    let identity = ServerIdentity::load_from_path(&path).expect("load signing key");

    let token = issue_test_token(
        &identity,
        &pr(),
        vec!["read".to_string(), "write".to_string()],
        1_700_000_000,
        900,
    )
    .expect("issue token");

    const GOLDEN: &str = concat!(
        r#"{"pay":{"alg":"Ed25519","now":1700000000,"#,
        r#""tmb":"aaMiqIXTeW8wfSkKY_ME3BDBAfz5t-qPLabapQ1TQfNzUFPOEp4_4KTGYRUHVbe18MOVsXusLb0qAWmmoV3Yvw","#,
        r#""typ":"cyphr.me/user/login/bearer/create","pg":"SHA-256:AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA","#,
        r#""aud":"cyphr.me","exp":1700000900,"perms":["read","write"],"#,
        r#""ltmb":"SHA-512:YY6vjQa71uTnqFCv-Lq0woxc5jcZjt9Fz8bqd8mm4RCbe3Cx-ouNB5kX5fxHBB8xpFZAUwWD7LIik5mfPCZP1A"},"#,
        r#""sig":"rAd6VmsfAJuuuquih4u4TnA-2GSnsrbHwMC8ZqJH8-vag0ORW_pp4Z1GdEHAT4tdaAcR6o45sHDGZyLzNqQoDQ"}"#,
    );

    assert_eq!(token, GOLDEN);

    // The golden vector must itself verify, so a future accidental
    // signature-only bit-flip in the constant above is also caught.
    let claims = identity
        .verify_token(&token, AUDIENCE, 1_700_000_000)
        .expect("golden-vector token must verify");
    assert_eq!(claims.pg(), &pr());
}

/// Backs: the login key rides in the signed token (#162). The claim
/// round-trips, a token without one is refused as unbound, `exp` is the
/// login's `now` plus the ttl, and rewriting the claim breaks the
/// signature, so a holder cannot rebind a session to another key.
#[test]
fn login_token_signs_in_the_login_key() {
    let (_dir, path) = write_random_key_file();
    let identity = ServerIdentity::load_from_path(&path).expect("load signing key");
    let login_tmb = coz::Alg::Ed25519
        .compute_thumbprint(&coz::Alg::Ed25519.generate_keypair().pub_bytes)
        .expect("thumbprint");
    let login_tmb = TaggedDigest::new(HashAlg::Sha512, login_tmb.as_bytes().to_vec())
        .expect("a SHA-512 thumbprint");

    let login = AuthorizedLogin::for_tests(pr(), AUDIENCE, login_tmb.clone(), Binding::Key, 1_000);
    let perms = Permissions::new([Permission::new("read").expect("a permission")]);
    let token = identity
        .issue_login_token(&login, &perms, SessionTtl::new(300).expect("a ttl"))
        .expect("issue login token");
    let claims = identity
        .verify_token(&token, AUDIENCE, 1_100)
        .expect("verifies");
    assert_eq!(claims.login_tmb(), &login_tmb);
    assert_eq!(
        claims.expires(),
        1_300,
        "exp is the login's now plus the ttl"
    );

    let unbound = resigned(&identity, &token, |pay| {
        pay.shift_remove(LOGIN_KEY_FIELD);
    });
    assert!(matches!(
        identity.verify_token(&unbound, AUDIENCE, 1_100),
        Err(TokenError::Unbound)
    ));

    let rebound = token.replace(
        &login_tmb.to_string(),
        &"A".repeat(login_tmb.to_string().len()),
    );
    assert!(matches!(
        identity.verify_token(&rebound, AUDIENCE, 1_100),
        Err(TokenError::InvalidSignature)
    ));
}
