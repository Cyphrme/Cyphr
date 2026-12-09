//! The login contract (SPEC 17.2), defined once for every party that signs
//! a login or checks one: the user's device, a Cyphr server, and a
//! separated relying party.
//!
//! The user signs a login request, the service verifies it and signs a
//! bearer token (design reference: `login/README.md`). A challenge is
//! optional; when used it is a Coz the service signed, carried back beside
//! the request's own signature so the service need only recognise its own.
//! Four `typ` names are recommended: `.../challenge/create`,
//! `.../request/create`, `.../bearer/create` and `.../bearer/delete`
//! (sign-out is the client dropping its token, so no constant is kept).
//!
//! What is bound: the audience (the authority segment of `typ`, the service
//! the signer believes it signs in to; a service accepts only its own name,
//! so a login cannot be relayed), the principal (`pg`, since SPEC permits one
//! key across many principals and a `tmb` alone is ambiguous) and single use
//! ([`SpentChallenges`] remembers a used nonce until the challenge could no
//! longer verify). Correlation is not hidden: a principal's `pg` and `tmb`
//! are the same at every service it signs in to.

use std::collections::BTreeMap;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use coz::{CozJson, Thumbprint};
use cyphr::signer::{Signer, SoftwareSigner};
use cyphr::{CozDraft, PayEncoding, PrincipalGenesis};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Suffix of a login request `typ`; the text before it is the audience.
pub const REQUEST_TYP_SUFFIX: &str = "/user/login/request/create";

/// Suffix of a challenge `typ`; the text before it is the audience.
pub const CHALLENGE_TYP_SUFFIX: &str = "/user/login/challenge/create";

/// The `typ` of the bearer token a service signs after a login.
pub const BEARER_TYP: &str = "cyphr.me/user/login/bearer/create";

/// Acceptance half-window, in seconds, for a request that carries no
/// challenge (SPEC 17.2 Option B: +-60s).
pub const TIMESTAMP_WINDOW_SECS: i64 = 60;

/// How long an issued challenge stays redeemable.
pub const CHALLENGE_TTL_SECS: i64 = 120;

/// Default lifetime of a signed-in session, in seconds: 15 minutes.
///
/// SPEC 17.4 names no duration. A bearer token is good for whoever holds
/// it until it ends, so a session is short and never extended; one that
/// wants longer signs in again. A server's `session_ttl_secs` and a relying
/// party's [`session_ttl`](crate::RpConfig::session_ttl) both read as this.
pub const DEFAULT_SESSION_TTL_SECS: i64 = 15 * 60;

/// Challenge nonce length: 256 bits (SPEC 17.2).
pub const CHALLENGE_BYTES: usize = 32;

/// Names of the claims a login carries beyond `alg`, `now`, `tmb`, `typ`.
pub mod field {
    /// The claimed principal's genesis, in a request.
    pub const PG: &str = "pg";
    /// The challenge nonce, in a request (the challenge Coz carries it as
    /// [`NONCE`]).
    pub const CHALLENGE: &str = "challenge";
    /// The nonce, in a challenge.
    pub const NONCE: &str = "nonce";
    /// The Noise handshake hash (`BLAKE2s:<b64ut>`) of the channel a login is sent
    /// over, signed so the login names its channel.
    pub const CHANNEL: &str = "h";
}

/// The label of the Noise suite's hash (`Noise_NN_25519_ChaChaPoly_BLAKE2s`),
/// the one spelling of a handshake hash carried as text.
const HANDSHAKE_HASH_LABEL: &str = "BLAKE2s";

/// The text form of a handshake hash, `BLAKE2s:<b64ut>`; the one place it
/// is built.
#[must_use]
pub fn label_handshake_hash(hash: &[u8]) -> String {
    format!(
        "{HANDSHAKE_HASH_LABEL}:{}",
        Base64UrlUnpadded::encode_string(hash)
    )
}

/// Read a handshake hash from its `BLAKE2s:<b64ut>` text; `None` for a bare
/// digest, another label, a non-canonical tail or a length other than 32.
/// The one place it is parsed.
#[must_use]
pub fn parse_handshake_hash(text: &str) -> Option<Vec<u8>> {
    let tail = text.strip_prefix(HANDSHAKE_HASH_LABEL)?.strip_prefix(':')?;
    let mut buf = [0u8; 32];
    let decoded = Base64UrlUnpadded::decode(tail, &mut buf).ok()?;
    (decoded.len() == 32).then(|| decoded.to_vec())
}

/// Why a login or challenge was refused when checked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// A required claim is absent or not the type the contract needs.
    #[error("login is missing required claim `{0}`")]
    MissingField(&'static str),
    /// `typ` is absent or not a login request.
    #[error("login `typ` is not a login request")]
    NotALogin,
    /// A login-shaped `typ` whose authority segment is empty.
    #[error("login names no audience")]
    AudienceMissing,
    /// The `pg` claim is not a labelled principal id.
    #[error("login claim `pg` is not a principal id: {0}")]
    PgMalformed(String),
    /// The channel claim is not a labelled handshake hash.
    #[error("login claim `h` is not `BLAKE2s:<b64ut>`")]
    ChannelMalformed,
    /// The challenge is absent where one is needed, is not this issuer's,
    /// is for another audience, is expired, does not match the request's
    /// nonce, or was already redeemed.
    #[error("login challenge is unknown, used, or expired")]
    ChallengeInvalid,
    /// The request's signature did not verify under the key it names.
    #[error("login signature is invalid")]
    InvalidSignature,
}

/// Why a login request or challenge could not be signed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignError {
    /// The pay does not serialize or canonicalize.
    #[error("login pay cannot be canonicalized: {0}")]
    Canonicalize(String),
    /// The challenge to answer carries no nonce.
    #[error("the challenge to answer carries no nonce")]
    ChallengeHasNoNonce,
    /// The user's signer failed.
    #[error("the signer failed: {0}")]
    Signer(String),
    /// The issuer's key cannot sign.
    #[error(transparent)]
    Issuer(#[from] IssuerError),
}

/// An [`Issuer`] failed to produce a signature.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the issuer key cannot sign: {0}")]
pub struct IssuerError(pub String);

/// A login request on the wire: the signed Coz and, in the challenge flow,
/// the challenge the service signed, returned to it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    /// The signed request: `{pay, sig}`.
    #[serde(flatten)]
    pub coz: CozJson,
    /// The service's signed challenge, present iff the request answers one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<CozJson>,
}

/// A request's claims, extracted and shape-checked. The signature is not
/// yet verified: that needs the key, which only the caller can look up.
/// The claims are read through accessors, so a parsed request can only come
/// from [`parse_request`] and only be promoted by [`ParsedRequest::verify`].
#[derive(Debug, Clone)]
pub struct ParsedRequest {
    tmb: Thumbprint,
    now: i64,
    audience: String,
    pg: PrincipalGenesis,
    nonce: Option<String>,
    channel: Option<Vec<u8>>,
    pay_bytes: Vec<u8>,
    sig: Vec<u8>,
    challenge: Option<CozJson>,
    /// The challenge's pay as received, when the request was read from
    /// bytes: what the issuer's signature covers.
    challenge_pay: Option<Vec<u8>>,
}

impl ParsedRequest {
    /// The signing key's thumbprint.
    #[must_use]
    pub fn tmb(&self) -> &Thumbprint {
        &self.tmb
    }

    /// The signer's own `now`, as it signed it.
    #[must_use]
    pub fn now(&self) -> i64 {
        self.now
    }

    /// The service the signer names (the `typ`'s authority segment).
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// The claimed principal's genesis.
    #[must_use]
    pub fn pg(&self) -> &PrincipalGenesis {
        &self.pg
    }

    /// The challenge nonce the request answers, if any.
    #[must_use]
    pub fn nonce(&self) -> Option<&str> {
        self.nonce.as_deref()
    }

    /// The channel hash the request commits to, if any.
    #[must_use]
    pub fn channel(&self) -> Option<&[u8]> {
        self.channel.as_deref()
    }

    /// The signature, for a replay cache that keys a login by it.
    #[must_use]
    pub fn sig(&self) -> &[u8] {
        &self.sig
    }

    /// The service's challenge, returned.
    #[must_use]
    pub fn challenge(&self) -> Option<&CozJson> {
        self.challenge.as_ref()
    }

    /// Check the signature under `key`, the key the caller looked up for
    /// [`tmb`](Self::tmb), by the core's one signature rule: the pay must
    /// name `key` (`alg` and `tmb`) and the signature must verify.
    ///
    /// # Errors
    ///
    /// [`VerifyError::InvalidSignature`] when the pay does not name `key`
    /// or the signature does not verify.
    pub fn verify(self, key: &cyphr::Key) -> Result<VerifiedRequest, VerifyError> {
        cyphr::parsed_coz::verify_signed(&self.pay_bytes, &self.sig, key)
            .map(drop)
            .map_err(|_| VerifyError::InvalidSignature)?;
        Ok(VerifiedRequest(self))
    }

    /// Whether the request's `now` is within the window of `server_now`
    /// ([`within_window`]).
    #[must_use]
    pub fn in_window(&self, server_now: i64) -> bool {
        within_window(self.now, server_now)
    }
}

/// Whether `client_now` is within [`TIMESTAMP_WINDOW_SECS`] of `server_now`,
/// in either direction. The client's value is attacker-chosen, so the
/// distance is `abs_diff`, which cannot overflow where a subtract-then-abs
/// would at `i64::MIN`.
#[must_use]
pub fn within_window(client_now: i64, server_now: i64) -> bool {
    server_now.abs_diff(client_now) <= TIMESTAMP_WINDOW_SECS.unsigned_abs()
}

/// A request whose signature verified under the key its signer named: the
/// only thing [`redeem_challenge`] accepts, so a challenge cannot be spent
/// by a login that was never checked.
#[derive(Debug, Clone)]
pub struct VerifiedRequest(ParsedRequest);

impl std::ops::Deref for VerifiedRequest {
    type Target = ParsedRequest;

    fn deref(&self) -> &ParsedRequest {
        &self.0
    }
}

/// How a login proves it is not a replay (SPEC 17.2): by answering a
/// challenge the service signed, or by its `now` alone, held to a window.
#[derive(Debug, Clone, Copy)]
pub enum Freshness<'a> {
    /// The request names the challenge's nonce and returns the challenge.
    Challenge {
        /// The nonce the request signed.
        nonce: &'a str,
        /// The challenge returned.
        challenge: &'a CozJson,
        /// Its pay as received, if the request was read from bytes.
        pay: Option<&'a [u8]>,
    },
    /// Neither: the timestamp window decides.
    Window,
}

impl VerifiedRequest {
    /// The replay defense this request asks for.
    ///
    /// # Errors
    ///
    /// [`VerifyError::ChallengeInvalid`] for a request that names a nonce
    /// but returns no challenge, or returns one but names no nonce.
    pub fn freshness(&self) -> Result<Freshness<'_>, VerifyError> {
        match (self.0.nonce(), self.0.challenge()) {
            (None, None) => Ok(Freshness::Window),
            (Some(nonce), Some(challenge)) => Ok(Freshness::Challenge {
                nonce,
                challenge,
                pay: self.0.challenge_pay.as_deref(),
            }),
            _ => Err(VerifyError::ChallengeInvalid),
        }
    }
}

fn str_claim<'a>(pay: &'a Value, name: &'static str) -> Result<&'a str, VerifyError> {
    pay.get(name)
        .and_then(Value::as_str)
        .ok_or(VerifyError::MissingField(name))
}

/// Extract and shape-check a request's claims.
///
/// # Errors
///
/// The [`VerifyError`] naming the first claim that is absent or malformed.
pub fn parse_request(request: &LoginRequest) -> Result<ParsedRequest, VerifyError> {
    let pay_bytes =
        serde_json::to_vec(&request.coz.pay).map_err(|_| VerifyError::MissingField("pay"))?;
    parse_request_over(request, pay_bytes, None)
}

/// [`parse_request`] for a request read from bytes received: the signature
/// is later checked over `pay_bytes`, the pay as the signer wrote it, since
/// a re-serialization of the parsed pay can spell it differently (a `\u`
/// escape) than what was signed. `challenge_pay` is the returned
/// challenge's pay as written, likewise.
///
/// # Errors
///
/// As [`parse_request`].
pub fn parse_request_over(
    request: &LoginRequest,
    pay_bytes: Vec<u8>,
    challenge_pay: Option<Vec<u8>>,
) -> Result<ParsedRequest, VerifyError> {
    let pay = &request.coz.pay;
    let typ = pay
        .get("typ")
        .and_then(Value::as_str)
        .ok_or(VerifyError::NotALogin)?;
    let audience = typ
        .strip_suffix(REQUEST_TYP_SUFFIX)
        .ok_or(VerifyError::NotALogin)?;
    if audience.is_empty() {
        return Err(VerifyError::AudienceMissing);
    }
    let tmb = Thumbprint::from_bytes(
        Base64UrlUnpadded::decode_vec(str_claim(pay, "tmb")?)
            .map_err(|_| VerifyError::MissingField("tmb"))?,
    );
    let now = pay
        .get("now")
        .and_then(Value::as_i64)
        .ok_or(VerifyError::MissingField("now"))?;
    let channel = pay
        .get(field::CHANNEL)
        .map(|v| {
            v.as_str()
                .and_then(parse_handshake_hash)
                .ok_or(VerifyError::ChannelMalformed)
        })
        .transpose()?;
    // SPEC 2.3.1: `alg` is required. Whether it is the key's is the
    // signature rule's to say, once the caller has the key.
    str_claim(pay, "alg")?;
    Ok(ParsedRequest {
        tmb,
        now,
        audience: audience.to_owned(),
        pg: str_claim(pay, field::PG)?
            .parse()
            .map_err(|e: cyphr::Error| VerifyError::PgMalformed(e.to_string()))?,
        nonce: pay
            .get(field::CHALLENGE)
            .and_then(Value::as_str)
            .map(str::to_owned),
        channel,
        pay_bytes,
        sig: request.coz.sig.clone(),
        challenge: request.challenge.clone(),
        challenge_pay,
    })
}

/// Build and sign a login request as `signer`, for the service `audience`,
/// naming the principal `pg`. `challenge` selects the challenge flow;
/// `channel` is the handshake hash to commit to over Noise.
///
/// # Errors
///
/// [`SignError`] if the pay cannot be canonicalized or the signer fails.
pub async fn sign_request<S: Signer>(
    signer: &S,
    audience: &str,
    pg: &PrincipalGenesis,
    now: i64,
    challenge: Option<&CozJson>,
    channel: Option<&[u8]>,
) -> Result<LoginRequest, SignError> {
    let mut fields = Map::new();
    fields.insert(field::PG.into(), pg.to_string().into());
    if let Some(challenge) = challenge {
        let nonce = challenge_nonce(challenge).map_err(|_| SignError::ChallengeHasNoNonce)?;
        fields.insert(field::CHALLENGE.into(), nonce.into());
    }
    if let Some(h) = channel {
        fields.insert(field::CHANNEL.into(), label_handshake_hash(h).into());
    }
    let typ = format!("{audience}{REQUEST_TYP_SUFFIX}");
    let signed = CozDraft::new(&typ, now, fields, PayEncoding::Canonical)
        .sign(signer)
        .await
        .map_err(|e| match e {
            cyphr::Error::Signer(e) => SignError::Signer(e.to_string()),
            other => SignError::Canonicalize(other.to_string()),
        })?;
    Ok(LoginRequest {
        coz: CozJson {
            pay: signed.pay().clone(),
            sig: signed.sig().to_vec(),
        },
        challenge: challenge.cloned(),
    })
}

fn challenge_nonce(challenge: &CozJson) -> Result<String, VerifyError> {
    str_claim(&challenge.pay, field::NONCE).map(str::to_owned)
}

/// A key a service signs challenges with, supplied by the integrating
/// site. The library holds no key of its own.
///
/// Synchronous and object-safe, so a config can hold an `Arc<dyn Issuer>`.
/// The core [`Signer`] returns `impl Future` and is not object-safe, which
/// is why this is a second trait; [`SoftwareSigner`] implements both.
pub trait Issuer: Send + Sync + std::fmt::Debug {
    /// Coz algorithm name of the key.
    fn alg(&self) -> &str;
    /// Public key bytes, as `coz::verify_json` takes them.
    fn pub_key(&self) -> &[u8];
    /// Sign the `cad` of a pay, returning the low-S signature (the signer
    /// owns canonicality, as for [`Signer`]).
    ///
    /// # Errors
    ///
    /// [`IssuerError`] naming why the key could not sign.
    fn sign(&self, cad: &coz::Cad) -> Result<Vec<u8>, IssuerError>;
}

/// The software signer is an issuer: signing is synchronous, so
/// [`SoftwareSigner::sign_now`] is exact.
impl Issuer for SoftwareSigner {
    fn alg(&self) -> &str {
        Signer::alg(self)
    }

    fn pub_key(&self) -> &[u8] {
        Signer::pub_key(self)
    }

    fn sign(&self, cad: &coz::Cad) -> Result<Vec<u8>, IssuerError> {
        self.sign_now(cad).map_err(|e| IssuerError(e.to_string()))
    }
}

/// Issue a challenge for `audience`: a Coz the issuer signs over a fresh
/// 256-bit nonce.
///
/// # Errors
///
/// [`SignError`] if the issuer's key has no thumbprint or cannot sign.
pub fn issue_challenge(
    issuer: &dyn Issuer,
    audience: &str,
    now: i64,
) -> Result<CozJson, SignError> {
    let tmb = coz::compute_thumbprint_for_alg(issuer.alg(), issuer.pub_key())
        .ok_or_else(|| IssuerError("the key has no thumbprint".into()))?;
    let mut nonce = [0u8; CHALLENGE_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let mut fields = Map::new();
    fields.insert(
        field::NONCE.into(),
        Base64UrlUnpadded::encode_string(&nonce).into(),
    );
    let typ = format!("{audience}{CHALLENGE_TYP_SUFFIX}");
    let prepared = CozDraft::new(&typ, now, fields, PayEncoding::Canonical)
        .prepare(issuer.alg(), &tmb)
        .map_err(|e| SignError::Canonicalize(e.to_string()))?;
    let sig = issuer.sign(prepared.cad())?;
    let signed = prepared
        .finish(sig)
        .map_err(|e| IssuerError(e.to_string()))?;
    Ok(CozJson {
        pay: signed.pay().clone(),
        sig: signed.sig().to_vec(),
    })
}

/// Check that `challenge` is one `issuer` signed for `audience`, still
/// within [`CHALLENGE_TTL_SECS`] of `now`, and return its nonce and the
/// time it stops verifying.
///
/// # Errors
///
/// [`VerifyError::ChallengeInvalid`] for anything else.
///
/// `received` is the challenge's pay as written when the caller read it
/// from bytes, the bytes the issuer's signature covers; `None` checks the
/// pay as parsed.
pub fn verify_challenge(
    issuer: &dyn Issuer,
    audience: &str,
    challenge: &CozJson,
    received: Option<&[u8]>,
    now: i64,
) -> Result<(String, i64), VerifyError> {
    let pay = &challenge.pay;
    let typ_ok = pay.get("typ").and_then(Value::as_str)
        == Some(format!("{audience}{CHALLENGE_TYP_SUFFIX}").as_str());
    let issued = pay.get("now").and_then(Value::as_i64);
    let pay_bytes = match received {
        Some(received) => received.to_vec(),
        None => serde_json::to_vec(pay).map_err(|_| VerifyError::ChallengeInvalid)?,
    };
    let signed = cyphr::Key::from_pub_key(issuer.alg(), issuer.pub_key().to_vec())
        .and_then(|key| cyphr::parsed_coz::verify_signed(&pay_bytes, &challenge.sig, &key))
        .is_ok();
    let (Some(issued), true, true) = (issued, typ_ok, signed) else {
        return Err(VerifyError::ChallengeInvalid);
    };
    let nonce = challenge_nonce(challenge).map_err(|_| VerifyError::ChallengeInvalid)?;
    let expires = issued.saturating_add(CHALLENGE_TTL_SECS);
    // A challenge from the future would outlive its TTL, so it is refused.
    if issued > now || expires <= now {
        return Err(VerifyError::ChallengeInvalid);
    }
    Ok((nonce, expires))
}

/// Redeem the challenge a request returns: it must verify as the issuer's
/// ([`verify_challenge`]), carry the nonce the request signed, and not have
/// been redeemed before.
///
/// # Verification order
///
/// The one order every party follows: verify the request's signature
/// ([`ParsedRequest::verify`]) first, then redeem. Redeeming spends the
/// challenge, so a login with a junk signature must never reach it; taking a
/// [`VerifiedRequest`] makes the order the only one that compiles. Whatever
/// else a party checks (key activity, lifecycle, channel) it checks before
/// calling this, so the spend is the last step that can refuse.
///
/// # Errors
///
/// [`VerifyError::ChallengeInvalid`] when any of those fails.
pub fn redeem_challenge(
    issuer: &dyn Issuer,
    request: &VerifiedRequest,
    spent: &mut SpentChallenges,
    now: i64,
) -> Result<(), VerifyError> {
    let Freshness::Challenge {
        nonce,
        challenge,
        pay,
    } = request.freshness()?
    else {
        return Err(VerifyError::ChallengeInvalid);
    };
    let (nonce, expires) =
        challenge_to_spend(issuer, request.audience(), nonce, challenge, pay, now)?;
    spent.spend(&nonce, expires, now)
}

/// The nonce and expiry of `challenge`, once it is the issuer's own for
/// `audience` ([`verify_challenge`]) and carries the `nonce` the request
/// signed: everything [`redeem_challenge`] checks short of the spend, for a
/// party that keeps its spent set somewhere durable.
///
/// # Errors
///
/// [`VerifyError::ChallengeInvalid`] when either check fails.
pub fn challenge_to_spend(
    issuer: &dyn Issuer,
    audience: &str,
    nonce: &str,
    challenge: &CozJson,
    received: Option<&[u8]>,
    now: i64,
) -> Result<(String, i64), VerifyError> {
    let (challenge_nonce, expires) = verify_challenge(issuer, audience, challenge, received, now)?;
    if nonce != challenge_nonce {
        return Err(VerifyError::ChallengeInvalid);
    }
    Ok((challenge_nonce, expires))
}

/// Nonces already redeemed, each kept until its challenge can no longer
/// verify, so a used challenge is refused for as long as it would
/// otherwise pass and the set is bounded by the issue rate over the TTL.
#[derive(Debug, Default)]
pub struct SpentChallenges {
    until: BTreeMap<String, i64>,
}

impl SpentChallenges {
    /// An empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record `nonce` as redeemed until `expires`.
    ///
    /// # Errors
    ///
    /// [`VerifyError::ChallengeInvalid`] if it was already redeemed.
    pub fn spend(&mut self, nonce: &str, expires: i64, now: i64) -> Result<(), VerifyError> {
        self.until.retain(|_, until| *until > now);
        if self.until.contains_key(nonce) {
            return Err(VerifyError::ChallengeInvalid);
        }
        self.until.insert(nonce.to_owned(), expires);
        Ok(())
    }
}

/// Why a document a pinned peer served as part of a login was not believed.
#[derive(Debug, thiserror::Error)]
pub enum PeerLoginError {
    /// The document is not signed by a key the pinned principal's chain lets
    /// sign, its signature does not verify, or the peer's pin cannot be held
    /// to. The cause names the signer the document claims.
    #[error("not signed by the pinned peer: {0}")]
    NotSignedByPeer(#[from] crate::PeerFailure),
    /// The token is not a Coz, or a claim of it is absent or ill-typed.
    #[error("not a bearer token: {0}")]
    MalformedToken(String),
    /// The token's `typ` is not [`BEARER_TYP`]: some other message the peer
    /// signed, presented as a login.
    #[error("not a bearer token: `typ` is {found:?}, not {BEARER_TYP:?}")]
    WrongTyp {
        /// The `typ` the token states.
        found: Option<String>,
    },
    /// The token's `exp` is not after the verifier's clock.
    #[error("the bearer token expired at {exp}, before {now}")]
    Expired {
        /// The token's `exp`.
        exp: i64,
        /// The verifier's clock.
        now: i64,
    },
    /// The token is for another principal.
    #[error("the bearer token is for {found}, not {expected}")]
    WrongPrincipal {
        /// The `pg` the token states.
        found: String,
        /// The principal that logged in.
        expected: String,
    },
    /// The token names another key as the one that logged in.
    #[error("the bearer token names login key {found:?}, not {expected}")]
    WrongLoginKey {
        /// The `ltmb` the token states.
        found: Option<String>,
        /// The key that signed the login.
        expected: String,
    },
    /// The token was minted for another audience.
    #[error("the bearer token is for audience {found:?}, not {expected}")]
    WrongAudience {
        /// The `aud` the token states.
        found: Option<String>,
        /// The audience the login signed.
        expected: String,
    },
}

/// What a login must come back as: the principal, key and audience it
/// signed, and the verifier's clock.
#[derive(Debug, Clone, Copy)]
pub struct ExpectedToken<'a> {
    /// The principal that logged in.
    pub principal: &'a PrincipalGenesis,
    /// The key that signed the login, labelled with its hash family.
    pub login_key: &'a cyphr::state::TaggedDigest,
    /// The audience the login signed.
    pub audience: &'a str,
    /// The verifier's clock, in Unix seconds.
    pub now: i64,
}

/// Believe a challenge only if `peer` signed it: a key its pinned
/// principal's chain lets sign, under the core's one signature rule. A
/// device calls this before it signs a login that carries the challenge.
///
/// # Errors
///
/// [`PeerLoginError::NotSignedByPeer`] when it is not, or the peer's pin
/// cannot be held to, naming the signer it claims.
pub async fn verify_peer_challenge(
    peer: &crate::gossip::Peer,
    pins: &impl crate::gossip::VerifierStore,
    challenge: &CozJson,
) -> Result<(), PeerLoginError> {
    let (chain, _) = peer.authority(pins).await?;
    chain.verify_statement(challenge, None).map(drop)?;
    Ok(())
}

/// Believe a bearer token only if `peer` signed it and it is the login that
/// was asked for: signed by a key its pinned principal's chain lets sign,
/// of [`BEARER_TYP`], unexpired at `expected.now`, for the principal, login
/// key and audience in `expected`.
///
/// # Errors
///
/// A [`PeerLoginError`] naming the first check that failed.
pub async fn verify_peer_token(
    peer: &crate::gossip::Peer,
    pins: &impl crate::gossip::VerifierStore,
    token: &str,
    expected: &ExpectedToken<'_>,
) -> Result<(), PeerLoginError> {
    let coz: CozJson =
        serde_json::from_str(token).map_err(|e| PeerLoginError::MalformedToken(e.to_string()))?;
    let (chain, _) = peer.authority(pins).await?;
    // The token's pay as it was written is what the peer signed.
    #[derive(serde::Deserialize)]
    struct Written {
        pay: Box<serde_json::value::RawValue>,
    }
    let written: Written =
        serde_json::from_str(token).map_err(|e| PeerLoginError::MalformedToken(e.to_string()))?;
    chain
        .verify_statement(&coz, Some(written.pay.get().as_bytes()))
        .map(drop)?;

    let claim = |name: &str| coz.pay.get(name);
    let text = |name: &str| claim(name).and_then(Value::as_str).map(str::to_owned);
    let found = text("typ");
    if found.as_deref() != Some(BEARER_TYP) {
        return Err(PeerLoginError::WrongTyp { found });
    }
    let exp = claim("exp")
        .and_then(Value::as_i64)
        .ok_or_else(|| PeerLoginError::MalformedToken("`exp` is absent".into()))?;
    if exp <= expected.now {
        return Err(PeerLoginError::Expired {
            exp,
            now: expected.now,
        });
    }
    let pg =
        text(field::PG).ok_or_else(|| PeerLoginError::MalformedToken("`pg` is absent".into()))?;
    if pg.parse::<PrincipalGenesis>().ok().as_ref() != Some(expected.principal) {
        return Err(PeerLoginError::WrongPrincipal {
            found: pg,
            expected: expected.principal.to_string(),
        });
    }
    // `ltmb` is a labelled digest in the login key's own hash family; a bare
    // one does not parse and so is not the key that logged in.
    let found = text("ltmb");
    let names_login_key = found
        .as_deref()
        .and_then(|s| s.parse::<cyphr::state::TaggedDigest>().ok())
        .is_some_and(|d| d == *expected.login_key);
    if !names_login_key {
        return Err(PeerLoginError::WrongLoginKey {
            found,
            expected: expected.login_key.to_string(),
        });
    }
    let found = text("aud");
    if found.as_deref() != Some(expected.audience) {
        return Err(PeerLoginError::WrongAudience {
            found,
            expected: expected.audience.to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// A `SoftwareSigner` over a fresh key.
    fn issuer() -> SoftwareSigner {
        let kp = coz::Alg::Ed25519.generate_keypair();
        SoftwareSigner::new(kp.alg.name(), &kp.prv_bytes, &kp.pub_bytes, &kp.thumbprint)
    }

    proptest! {
        /// Backs: SPEC 17.2 timestamp window. For any pair of signed
        /// timestamps, extremes included, the window is exactly
        /// `|client - server| <= TIMESTAMP_WINDOW_SECS`, computed here in
        /// i128, so an attacker-chosen `now` can never overflow it.
        #[test]
        fn window_is_exactly_the_absolute_difference(
            client in any::<i64>(),
            server in any::<i64>(),
        ) {
            let diff = (i128::from(server) - i128::from(client)).abs();
            prop_assert_eq!(
                within_window(client, server),
                diff <= i128::from(TIMESTAMP_WINDOW_SECS)
            );
        }

        /// Backs: SPEC 17.2 challenge freshness. A challenge verifies
        /// exactly while `issued <= now < issued + TTL`: not before it was
        /// issued, not at or after its expiry.
        #[test]
        fn a_challenge_verifies_exactly_within_its_ttl(
            issued in 0i64..1_000_000,
            now in -1_000i64..1_002_000,
        ) {
            let issuer = issuer();
            let challenge = issue_challenge(&issuer, "svc.example", issued).expect("issues");
            let verdict = verify_challenge(&issuer, "svc.example", &challenge, None, now);
            prop_assert_eq!(
                verdict.is_ok(),
                issued <= now && now < issued + CHALLENGE_TTL_SECS
            );
        }
    }
}
