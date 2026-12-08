//! Bearer-token issuance and verification (SPEC.md 17.4).
//!
//! A bearer token is a signed Coz message *from the service*: the server
//! signs the claims with its own [`ServerIdentity`], and a holder presents
//! the resulting opaque string on subsequent requests instead of re-signing
//! each one. `issue_login_token` is called from the login flow (`auth::login`);
//! `verify_token` is called from `auth::middleware`'s bearer-verification
//! helpers, wired into `/push`'s optional admission knob.
//!
//! There is no revocation list (ruling R8), but a session is bound to the
//! key that opened it: a login token carries that key's thumbprint in
//! [`LOGIN_KEY_FIELD`], and route protection refuses the token once the key
//! is no longer active in the server's current view of the principal
//! (`auth::middleware`). `exp` still caps a session on top of that.
//!
//! A login over the principal-authenticated Noise transport commits to its
//! channel: the client signs the session's handshake hash `h` into the
//! login, the server accepts it only from the session's own principal and
//! key and only when `h` equals that session's hash, and then signs the
//! hash into the token ([`CHANNEL_FIELD`]) so the token is good only on
//! that channel (Noise section 11.2: the handshake hash is the channel
//! binding). A login over plain HTTP, a browser edge, carries no `h` and
//! gets a token with no channel claim: that session is bound to its key
//! alone. Neither login can be presented as the other. Admission reads the
//! channel only from this server-signed token, never from the request.
//!
//! # Bearer residual
//!
//! A token is still a bearer credential. A channel-bound token is useless
//! off its channel, but whoever controls that channel (the client's own
//! endpoint, or a process that reads its memory) can use it until `exp`; a
//! key-bound (browser) token has no channel at all and works for anyone who
//! holds it until `exp` or until its key leaves the chain. Binding narrows
//! theft, it does not make a token proof of possession. The lifetime is
//! therefore short and configured (`session_ttl_secs`, at most an hour),
//! and a session is never extended: only a new login, which proves
//! possession of the key again, mints a new token. A timestamp-flow login
//! can be replayed inside its window; the challenge flow is single-use.
//! That residual is why Authenticated Atomic Actions (AAA), each signed
//! individually by the key, are preferred over a bearer token for
//! sensitive operations.
//! The binding is a signed claim rather than a server-side session table,
//! so it survives a restart and adds no state.
//!
//! A token names the app it was minted for ([`AUDIENCE_FIELD`], SPEC 17.4):
//! the audience the login signed, which the server has already verified is
//! its own. The server holds one audience, so it accepts only tokens that
//! name it; an app reading a token checks the same claim against its own
//! name.

use cyphr::PrincipalGenesis;
use cyphr::state::TaggedDigest;
use serde_json::Value;

use super::ServerIdentity;

/// The audience unit tests mint and verify tokens for.
#[cfg(test)]
pub(crate) const TEST_AUDIENCE: &str = "cyphr.me";

/// The `typ` every bearer token this server issues is stamped with, and
/// the only `typ` [`ServerIdentity::verify_token`] accepts.
///
/// A bearer token is just a Coz message the server signed; without a
/// fixed, checked `typ` any *other* message the server key ever signs
/// (a future signed notice, a different protocol message) whose payload
/// happens to carry `pg`/`exp`/`perms`/`tmb` would verify as a bearer
/// token. Stamping issuance and checking verification against this one
/// constant makes the two symmetric, so a token's kind is bound into
/// the signature, not merely assumed by the reader.
pub const BEARER_TOKEN_TYP: &str = cyphr_net::login::BEARER_TYP;

/// The signed claim naming the thumbprint (`<ALG>:<b64ut>`, in the key's
/// own hash family) of the principal key that logged in. The server signs it, so a holder cannot
/// rebind a session to a different key; route protection re-checks that key
/// against the principal chain on every request (#162). Absent on a
/// token not minted by a login, which route protection refuses.
pub const LOGIN_KEY_FIELD: &str = "ltmb";

/// The signed claim naming the audience (the relying app) the token was
/// minted for. The server verifies the login named its own audience before
/// signing it here, and refuses a token that names another or none.
pub const AUDIENCE_FIELD: &str = "aud";

/// The signed claim holding the handshake hash (`BLAKE2s:<b64ut>`) of the Noise
/// session that issued the token. Present only on a token minted over the
/// transport; route protection refuses such a token on any other channel.
pub const CHANNEL_FIELD: &str = "cb";

/// Claims extracted from a verified bearer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    /// The principal's genesis identifier.
    pub pg: PrincipalGenesis,
    /// The audience the token was minted for ([`AUDIENCE_FIELD`]).
    pub audience: String,
    /// Permissions the token authorizes.
    pub perms: Vec<String>,
    /// Unix expiry timestamp.
    pub exp: i64,
    /// The issuing key's thumbprint (b64ut), SPEC.md 17.4 / ruling R8.
    pub tmb: String,
    /// The thumbprint of the principal key that logged in
    /// ([`LOGIN_KEY_FIELD`]); `None` for a token not minted by a login.
    pub login_tmb: Option<TaggedDigest>,
    /// The handshake hash of the Noise session that issued the token
    /// ([`CHANNEL_FIELD`]); `None` for a key-bound (browser edge) token.
    pub channel: Option<Vec<u8>>,
}

/// Errors verifying a bearer token.
#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    /// The token was not valid JSON in the expected Coz shape.
    #[error("bearer token is not valid JSON ({})", super::json_fault(.0))]
    Malformed(#[from] serde_json::Error),

    /// A member is written twice, at some depth: the signature covers one
    /// reading of the pay and a reader may take the other.
    #[error("a member is repeated")]
    RepeatedMember,

    /// The payload verified but is missing a required claim.
    #[error("bearer token payload is missing required claim `{0}`")]
    MissingClaim(&'static str),

    /// The `pg` claim is not a labelled principal id.
    #[error("bearer token claim `pg` is not a principal id: {0}")]
    PgMalformed(String),

    /// The signature did not verify against this identity's key.
    #[error("bearer token signature is invalid")]
    InvalidSignature,

    /// The payload verified against this identity's key but its `typ` is
    /// not [`BEARER_TOKEN_TYP`] -- some other message the server signed,
    /// presented as a bearer token.
    #[error("message is not a bearer token: wrong `typ`")]
    TypMismatch,

    /// The token names an audience other than the one this server serves.
    #[error("bearer token was minted for another audience")]
    AudienceMismatch,

    /// The token's `exp` claim is at or before the reference time.
    #[error("bearer token has expired")]
    Expired,
}

impl ServerIdentity {
    /// Issue the bearer token a successful login mints: `pg`, naming
    /// `audience`, authorizing `perms`, expiring `ttl_secs` after `now`, plus the thumbprint of the
    /// key that logged in. That thumbprint is signed into the token so
    /// route protection can end the session when the key leaves the chain
    /// or dies (#162).
    ///
    /// The token is always stamped with [`BEARER_TOKEN_TYP`]; the caller
    /// cannot mint a token under any other `typ`, which is the issuance
    /// half of the `typ` binding (verification checks the same constant).
    ///
    /// `channel` is the handshake hash of the Noise session the login
    /// arrived on, or `None` for a login with no channel (a browser edge),
    /// whose token is bound to the key alone.
    ///
    /// Returns `None` if coz rejects the payload or this identity's key
    /// (mirrors [`ServerIdentity::sign`]).
    // As `issue`: one argument per signed claim.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_login_token(
        &self,
        pg: &PrincipalGenesis,
        audience: &str,
        login_tmb: &TaggedDigest,
        perms: Vec<String>,
        now: i64,
        ttl_secs: i64,
        channel: Option<&[u8]>,
    ) -> Option<String> {
        self.issue(pg, audience, Some(login_tmb), perms, now, ttl_secs, channel)
    }

    /// A login-shaped token under a fixed login key, for unit tests that
    /// only need some verifiable token.
    #[cfg(test)]
    pub(crate) fn issue_test_token(
        &self,
        pg: &PrincipalGenesis,
        perms: Vec<String>,
        now: i64,
        ttl_secs: i64,
    ) -> Option<String> {
        // A login key must be a valid key: one derived from a fixed seed.
        let login_pub = coz::Alg::Ed25519.derive_public_key(&[7u8; 32])?;
        let tmb = coz::Alg::Ed25519.compute_thumbprint(&login_pub)?;
        let tmb = TaggedDigest::new(cyphr::state::HashAlg::Sha512, tmb.as_bytes().to_vec()).ok()?;
        self.issue_login_token(pg, TEST_AUDIENCE, &tmb, perms, now, ttl_secs, None)
    }

    /// A validly signed token that names no login key -- what no login
    /// mints -- to exercise route protection's fail-closed arm.
    #[cfg(test)]
    pub(crate) fn issue_unbound_token(
        &self,
        pg: &PrincipalGenesis,
        perms: Vec<String>,
        now: i64,
        ttl_secs: i64,
    ) -> Option<String> {
        self.issue(pg, TEST_AUDIENCE, None, perms, now, ttl_secs, None)
    }

    // Each argument is a distinct signed claim of the token; a parameter
    // struct would only rename them.
    #[allow(clippy::too_many_arguments)]
    fn issue(
        &self,
        pg: &PrincipalGenesis,
        audience: &str,
        login_tmb: Option<&TaggedDigest>,
        perms: Vec<String>,
        now: i64,
        ttl_secs: i64,
        channel: Option<&[u8]>,
    ) -> Option<String> {
        let tmb = self.alg().compute_thumbprint(self.pub_key())?;

        let mut pay = coz::Pay::new();
        pay.alg = Some(self.alg().name().to_string());
        pay.now = Some(now);
        pay.tmb = Some(tmb);
        pay.typ = Some(BEARER_TOKEN_TYP.to_string());
        pay.extra
            .insert("pg".to_string(), Value::String(pg.to_string()));
        pay.extra.insert(
            AUDIENCE_FIELD.to_string(),
            Value::String(audience.to_string()),
        );
        pay.extra
            .insert("exp".to_string(), Value::from(now + ttl_secs));
        pay.extra.insert("perms".to_string(), Value::from(perms));
        if let Some(login_tmb) = login_tmb {
            pay.extra.insert(
                LOGIN_KEY_FIELD.to_string(),
                Value::String(login_tmb.to_string()),
            );
        }

        if let Some(channel) = channel {
            pay.extra.insert(
                CHANNEL_FIELD.to_string(),
                Value::String(cyphr_net::login::label_handshake_hash(channel)),
            );
        }

        let pay_json = serde_json::to_vec(&pay).ok()?;
        let (sig, _cad) = self.sign(&pay_json)?;
        let pay_value = serde_json::to_value(&pay).ok()?;

        serde_json::to_string(&coz::CozJson {
            pay: pay_value,
            sig,
        })
        .ok()
    }

    /// Verify a bearer token issued by this identity.
    ///
    /// Rejects a malformed token, a signature that does not verify against
    /// this identity's key (including a genuine token from a foreign
    /// service, or any tampering with the signed claims), a validly-signed
    /// message whose `typ` is not [`BEARER_TOKEN_TYP`] (so a different
    /// message the server signed cannot pose as a token), a token that
    /// names no audience or one other than `audience` (the one place the
    /// comparison is made), and a token whose `exp` is at or before `now`.
    pub fn verify_token(
        &self,
        token: &str,
        audience: &str,
        now: i64,
    ) -> Result<Claims, TokenError> {
        // A repeated member is its own defect, not "invalid JSON": coz's
        // reader refuses it too, but only as a parse error.
        if matches!(
            cyphr::parsed_coz::parse_pay(token.as_bytes()),
            Err(cyphr::Error::DuplicatePayMember)
        ) {
            return Err(TokenError::RepeatedMember);
        }
        let coz_json: coz::CozJson = serde_json::from_str(token)?;
        // The signature is checked over the pay as received, never over a
        // re-serialisation of what parsed.
        let pay_json = received_pay(token)?;

        if self.verify(pay_json.get().as_bytes(), &coz_json.sig) != Some(true) {
            return Err(TokenError::InvalidSignature);
        }

        let pay: coz::Pay = serde_json::from_value(coz_json.pay)?;

        // Bind the message kind into verification: the signature above
        // only proves *this server* signed *these bytes*, not that it
        // signed them *as a bearer token*.
        if pay.typ.as_deref() != Some(BEARER_TOKEN_TYP) {
            return Err(TokenError::TypMismatch);
        }

        let claims = claims_from_pay(&pay)?;

        if claims.audience != audience {
            return Err(TokenError::AudienceMismatch);
        }

        if claims.exp <= now {
            return Err(TokenError::Expired);
        }

        Ok(claims)
    }
}

/// The `pay` of a token as received, from the plain `{"pay", "sig"}` form or
/// the wrapped `{"coz": {...}}` one.
fn received_pay(token: &str) -> Result<Box<serde_json::value::RawValue>, TokenError> {
    #[derive(serde::Deserialize)]
    struct Inner {
        pay: Option<Box<serde_json::value::RawValue>>,
    }
    #[derive(serde::Deserialize)]
    struct Outer {
        pay: Option<Box<serde_json::value::RawValue>>,
        coz: Option<Inner>,
    }
    let outer: Outer = serde_json::from_str(token)?;
    outer
        .pay
        .or_else(|| outer.coz.and_then(|c| c.pay))
        .ok_or(TokenError::MissingClaim("pay"))
}

/// Extract [`Claims`] from a verified payload's fields.
fn claims_from_pay(pay: &coz::Pay) -> Result<Claims, TokenError> {
    let tmb = pay
        .tmb
        .as_ref()
        .ok_or(TokenError::MissingClaim("tmb"))?
        .to_b64();

    let pg = pay
        .extra
        .get("pg")
        .and_then(Value::as_str)
        .ok_or(TokenError::MissingClaim("pg"))?
        .parse()
        .map_err(|e: cyphr::Error| TokenError::PgMalformed(e.to_string()))?;

    let audience = pay
        .extra
        .get(AUDIENCE_FIELD)
        .and_then(Value::as_str)
        .ok_or(TokenError::MissingClaim(AUDIENCE_FIELD))?
        .to_string();

    let exp = pay
        .extra
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or(TokenError::MissingClaim("exp"))?;

    let perms = pay
        .extra
        .get("perms")
        .and_then(Value::as_array)
        .ok_or(TokenError::MissingClaim("perms"))?
        .iter()
        .map(|v| v.as_str().map(str::to_string))
        .collect::<Option<Vec<_>>>()
        .ok_or(TokenError::MissingClaim("perms"))?;

    let login_tmb = pay
        .extra
        .get(LOGIN_KEY_FIELD)
        .map(|v| {
            v.as_str()
                .and_then(|s| s.parse::<TaggedDigest>().ok())
                .ok_or(TokenError::MissingClaim(LOGIN_KEY_FIELD))
        })
        .transpose()?;

    let channel = pay
        .extra
        .get(CHANNEL_FIELD)
        .map(|v| {
            v.as_str()
                .and_then(cyphr_net::login::parse_handshake_hash)
                .ok_or(TokenError::MissingClaim(CHANNEL_FIELD))
        })
        .transpose()?;

    Ok(Claims {
        pg,
        audience,
        perms,
        exp,
        tmb,
        login_tmb,
        channel,
    })
}

#[cfg(test)]
mod tests {
    use coz::base64ct::{Base64UrlUnpadded, Encoding};
    use cyphr::state::HashAlg;

    use super::*;

    const AUDIENCE: &str = TEST_AUDIENCE;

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

        let token = identity
            .issue_test_token(&pr(), vec!["read".to_string()], 1_000, 300)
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
        let mut coz: coz::CozJson = serde_json::from_str(token).expect("token is a coz");
        edit(coz.pay.as_object_mut().expect("pay is an object"));
        let (sig, _cad) = identity
            .sign(&serde_json::to_vec(&coz.pay).expect("pay serializes"))
            .expect("server signs");
        coz.sig = sig;
        serde_json::to_string(&coz).expect("token serializes")
    }

    /// Backs: a token names the app it was minted for; the typed refusals
    /// the e2e status code cannot tell apart. Unit: only the variant
    /// distinguishes another audience from none.
    #[test]
    fn verify_refuses_another_or_no_audience() {
        let (_dir, path) = write_random_key_file();
        let identity = ServerIdentity::load_from_path(&path).expect("load signing key");
        let token = identity
            .issue_test_token(&pr(), vec![], 1_000, 300)
            .expect("issue token");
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
        let token = identity
            .issue_test_token(&pr(), vec![], 1_000, 300)
            .expect("issue token");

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

        let token = identity
            .issue_test_token(&pr(), vec!["read".to_string()], 1_000, 300)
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

        let token = identity
            .issue_test_token(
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
        assert_eq!(claims.pg, pr());
    }

    /// Backs: the login key rides in the signed token (#162). The claim
    /// round-trips, a plain token carries none, and rewriting it breaks the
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

        let token = identity
            .issue_login_token(
                &pr(),
                AUDIENCE,
                &login_tmb,
                vec!["read".to_string()],
                1_000,
                300,
                None,
            )
            .expect("issue login token");
        let claims = identity
            .verify_token(&token, AUDIENCE, 1_100)
            .expect("verifies");
        assert_eq!(claims.login_tmb, Some(login_tmb.clone()));

        let plain = identity
            .issue_unbound_token(&pr(), vec!["read".to_string()], 1_000, 300)
            .expect("issue plain token");
        assert_eq!(
            identity
                .verify_token(&plain, AUDIENCE, 1_100)
                .unwrap()
                .login_tmb,
            None
        );

        let rebound = token.replace(
            &login_tmb.to_string(),
            &"A".repeat(login_tmb.to_string().len()),
        );
        assert!(matches!(
            identity.verify_token(&rebound, AUDIENCE, 1_100),
            Err(TokenError::InvalidSignature)
        ));
    }
}
