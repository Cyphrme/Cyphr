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

use std::collections::BTreeSet;

use cyphr::state::TaggedDigest;
use cyphr::{CozDraft, PayEncoding, PrincipalGenesis};
use serde_json::{Map, Value};

use super::ServerIdentity;
use super::login::AuthorizedLogin;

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
/// against the principal chain on every request (#162). A token without it
/// was not minted by a login and is refused ([`TokenError::Unbound`]).
pub const LOGIN_KEY_FIELD: &str = "ltmb";

/// The signed claim naming the audience (the relying app) the token was
/// minted for. The server verifies the login named its own audience before
/// signing it here, and refuses a token that names another or none.
pub const AUDIENCE_FIELD: &str = "aud";

/// The signed claim holding the handshake hash (`BLAKE2s:<b64ut>`) of the Noise
/// session that issued the token. Present only on a token minted over the
/// transport; route protection refuses such a token on any other channel.
pub const CHANNEL_FIELD: &str = "cb";

/// A permission a service's policy grants and a route requires: an opaque,
/// non-empty name without whitespace or control characters. The names are
/// the integrating service's own (SPEC 17.4 names none).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Permission(String);

/// A permission name that is empty or holds whitespace or a control
/// character.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a permission is a non-empty name without whitespace or control characters")]
pub struct InvalidPermission;

impl Permission {
    /// The permission named `name`.
    ///
    /// # Errors
    ///
    /// [`InvalidPermission`] for an empty name or one holding whitespace or
    /// a control character.
    pub fn new(name: impl Into<String>) -> Result<Self, InvalidPermission> {
        let name = name.into();
        if name.is_empty() || name.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(InvalidPermission);
        }
        Ok(Self(name))
    }

    /// The name, as signed into a token.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The permissions a session carries: a set, so a permission is named once.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Permissions(BTreeSet<Permission>);

impl Permissions {
    /// The set of `perms`.
    #[must_use]
    pub fn new(perms: impl IntoIterator<Item = Permission>) -> Self {
        Self(perms.into_iter().collect())
    }

    /// Whether `perm` is granted.
    #[must_use]
    pub fn contains(&self, perm: &Permission) -> bool {
        self.0.contains(perm)
    }

    /// The permissions, in name order.
    pub fn iter(&self) -> impl Iterator<Item = &Permission> {
        self.0.iter()
    }
}

/// How long a session lives: whole seconds in `1..=`
/// [`MAX_SESSION_TTL_SECS`](crate::config::MAX_SESSION_TTL_SECS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionTtl(i64);

/// A session lifetime outside the allowed range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("session_ttl_secs {0} is outside 1..=3600")]
pub struct SessionTtlOutOfRange(pub i64);

impl SessionTtl {
    /// A lifetime of `secs`.
    ///
    /// # Errors
    ///
    /// [`SessionTtlOutOfRange`] outside `1..=3600`.
    pub fn new(secs: i64) -> Result<Self, SessionTtlOutOfRange> {
        if (1..=crate::config::MAX_SESSION_TTL_SECS).contains(&secs) {
            Ok(Self(secs))
        } else {
            Err(SessionTtlOutOfRange(secs))
        }
    }

    /// The lifetime in seconds.
    #[must_use]
    pub fn secs(self) -> i64 {
        self.0
    }
}

/// What a session is bound to besides its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Binding {
    /// The key alone (a browser edge login over HTTP).
    Key,
    /// The Noise session that issued it: the handshake hash it was signed
    /// over, so the token is good only on that channel.
    Channel(Vec<u8>),
}

/// The claims of a verified bearer token: a session, whole. Built only by
/// [`ServerIdentity::verify_token`], so every session in hand names its
/// login key and its binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionClaims {
    pg: PrincipalGenesis,
    audience: String,
    perms: Permissions,
    expires: i64,
    issuer: coz::Thumbprint,
    login_tmb: TaggedDigest,
    binding: Binding,
}

impl SessionClaims {
    /// The principal's canonical genesis identifier.
    #[must_use]
    pub fn pg(&self) -> &PrincipalGenesis {
        &self.pg
    }

    /// The audience the token was minted for ([`AUDIENCE_FIELD`]).
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// The permissions the token authorizes.
    #[must_use]
    pub fn permissions(&self) -> &Permissions {
        &self.perms
    }

    /// Unix expiry timestamp.
    #[must_use]
    pub fn expires(&self) -> i64 {
        self.expires
    }

    /// The thumbprint of the server key that signed the token (SPEC.md
    /// 17.4 / ruling R8).
    #[must_use]
    pub fn issuer(&self) -> &coz::Thumbprint {
        &self.issuer
    }

    /// The thumbprint of the principal key that logged in
    /// ([`LOGIN_KEY_FIELD`]).
    #[must_use]
    pub fn login_tmb(&self) -> &TaggedDigest {
        &self.login_tmb
    }

    /// What the session is bound to ([`CHANNEL_FIELD`]).
    #[must_use]
    pub fn binding(&self) -> &Binding {
        &self.binding
    }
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

    /// The token names no [`LOGIN_KEY_FIELD`]: no login minted it, so no
    /// key vouches for it.
    #[error("bearer token names no login key")]
    Unbound,

    /// A permission is named twice in `perms`.
    #[error("bearer token names a permission twice")]
    RepeatedPermission,

    /// A name in `perms` is not a permission.
    #[error("bearer token claim `perms` holds an invalid permission")]
    InvalidPermission,
}

impl ServerIdentity {
    /// Issue the bearer token `login` earns: its principal `pg`, naming its
    /// audience, authorizing `perms`, expiring `ttl` after the login's own
    /// `now`, plus the thumbprint of the key that logged in. That
    /// thumbprint is signed into the token so route protection can end the
    /// session when the key leaves the chain or dies (#162).
    ///
    /// The token is always stamped with [`BEARER_TOKEN_TYP`]; the caller
    /// cannot mint a token under any other `typ`, which is the issuance
    /// half of the `typ` binding (verification checks the same constant).
    ///
    /// # Errors
    ///
    /// The core's refusal if this identity's key cannot sign the payload.
    pub fn issue_login_token(
        &self,
        login: &AuthorizedLogin,
        perms: &Permissions,
        ttl: SessionTtl,
    ) -> Result<String, cyphr::Error> {
        // The order is the signed order (`AsBuilt`), which the pinned token
        // vectors fix.
        let mut fields = Map::new();
        fields.insert("pg".to_string(), Value::from(login.pg().to_string()));
        fields.insert(AUDIENCE_FIELD.to_string(), Value::from(login.audience()));
        fields.insert(
            "exp".to_string(),
            Value::from(login.now().saturating_add(ttl.secs())),
        );
        fields.insert(
            "perms".to_string(),
            Value::from(perms.iter().map(Permission::as_str).collect::<Vec<_>>()),
        );
        fields.insert(
            LOGIN_KEY_FIELD.to_string(),
            Value::from(login.login_tmb().to_string()),
        );
        if let Binding::Channel(hash) = login.binding() {
            fields.insert(
                CHANNEL_FIELD.to_string(),
                Value::from(cyphr_net::login::label_handshake_hash(hash)),
            );
        }
        let signed = CozDraft::new(BEARER_TOKEN_TYP, login.now(), fields, PayEncoding::AsBuilt)
            .sign_now(self.signer())?;
        Ok(String::from_utf8(signed.to_wire()).map_err(|_| cyphr::Error::MalformedPayload)?)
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
        let login =
            AuthorizedLogin::for_tests(pg.clone(), TEST_AUDIENCE, tmb, Binding::Key, now);
        let perms = Permissions::new(perms.into_iter().map(|p| Permission::new(p).ok()).flatten());
        self.issue_login_token(&login, &perms, SessionTtl::new(ttl_secs).ok()?)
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
    /// comparison is made), a token whose `exp` is at or before `now`, and
    /// one that names no login key.
    pub fn verify_token(
        &self,
        token: &str,
        audience: &str,
        now: i64,
    ) -> Result<SessionClaims, TokenError> {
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

        if claims.expires <= now {
            return Err(TokenError::Expired);
        }

        claims.into_session()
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

/// A verified payload's claims, before the login key is required: what the
/// audience and expiry checks read.
struct ReadClaims {
    pg: PrincipalGenesis,
    audience: String,
    perms: Permissions,
    expires: i64,
    issuer: coz::Thumbprint,
    login_tmb: Option<TaggedDigest>,
    binding: Binding,
}

impl ReadClaims {
    fn into_session(self) -> Result<SessionClaims, TokenError> {
        Ok(SessionClaims {
            pg: self.pg,
            audience: self.audience,
            perms: self.perms,
            expires: self.expires,
            issuer: self.issuer,
            login_tmb: self.login_tmb.ok_or(TokenError::Unbound)?,
            binding: self.binding,
        })
    }
}

/// Extract the claims from a verified payload's fields.
fn claims_from_pay(pay: &coz::Pay) -> Result<ReadClaims, TokenError> {
    let issuer = pay
        .tmb
        .clone()
        .ok_or(TokenError::MissingClaim("tmb"))?;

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

    let expires = pay
        .extra
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or(TokenError::MissingClaim("exp"))?;

    let named = pay
        .extra
        .get("perms")
        .and_then(Value::as_array)
        .ok_or(TokenError::MissingClaim("perms"))?
        .iter()
        .map(|v| v.as_str().map(str::to_string))
        .collect::<Option<Vec<_>>>()
        .ok_or(TokenError::MissingClaim("perms"))?;
    let mut perms = BTreeSet::new();
    for name in named {
        let perm = Permission::new(name).map_err(|_| TokenError::InvalidPermission)?;
        if !perms.insert(perm) {
            return Err(TokenError::RepeatedPermission);
        }
    }

    let login_tmb = pay
        .extra
        .get(LOGIN_KEY_FIELD)
        .map(|v| {
            v.as_str()
                .and_then(|s| s.parse::<TaggedDigest>().ok())
                .ok_or(TokenError::MissingClaim(LOGIN_KEY_FIELD))
        })
        .transpose()?;

    let binding = match pay.extra.get(CHANNEL_FIELD) {
        None => Binding::Key,
        Some(v) => Binding::Channel(
            v.as_str()
                .and_then(cyphr_net::login::parse_handshake_hash)
                .ok_or(TokenError::MissingClaim(CHANNEL_FIELD))?,
        ),
    };

    Ok(ReadClaims {
        pg,
        audience,
        perms: Permissions(perms),
        expires,
        issuer,
        login_tmb,
        binding,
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
        let coz: coz::CozJson = serde_json::from_str(token).expect("token is a coz");
        let mut pay = coz.pay.as_object().expect("pay is an object").clone();
        edit(&mut pay);
        let typ = pay.shift_remove("typ").expect("typ");
        let now = pay.shift_remove("now").and_then(|n| n.as_i64()).expect("now");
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

        let login = AuthorizedLogin::for_tests(
            pr(),
            AUDIENCE,
            login_tmb.clone(),
            Binding::Key,
            1_000,
        );
        let perms = Permissions::new([Permission::new("read").expect("a permission")]);
        let token = identity
            .issue_login_token(&login, &perms, SessionTtl::new(300).expect("a ttl"))
            .expect("issue login token");
        let claims = identity
            .verify_token(&token, AUDIENCE, 1_100)
            .expect("verifies");
        assert_eq!(claims.login_tmb(), &login_tmb);
        assert_eq!(claims.expires(), 1_300, "exp is the login's now plus the ttl");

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
}
