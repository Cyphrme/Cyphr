//! Login flows (SPEC.md §17.2) and their one shared, centralized payload
//! schema.
//!
//! Two flows issue a bearer token: challenge-response (Option A) and
//! timestamp-based (Option B). Both sign the same login payload and differ
//! only in replay defense: a single-use signed challenge versus a bounded
//! timestamp window.
//!
//! Both ends are named in the signature, because SPEC 17.2's examples name
//! neither and both omissions are exploitable. Without the audience (the
//! authority segment of the login `typ`, SPEC 7.3), a malicious service could
//! relay a login signed for it to a victim service and collect a token there;
//! the client asserts it and the server verifies it against its own
//! configured identity, never an unsigned transport detail. Without the
//! claimed principal a `tmb`-only lookup is ambiguous, since SPEC permits one
//! key across many principals (Appendix "Sharing Keys"): the signer names the
//! principal and the server verifies the `tmb` is an active key of it. The
//! wire contract lives in `cyphr_net::login`.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use cyphr::PrincipalGenesis;
use cyphr::state::TaggedDigest;
use cyphr_net::login::{self, LoginRequest, ParsedRequest, VerifiedRequest};
use cyphr_storage::engine::EngineError;
use serde::{Deserialize, Serialize};

use super::token::{Binding, Permission, Permissions};
use super::{ServerIdentity, Signing, server_now};
use crate::AppState;
use crate::envelope::Envelope;
use crate::error::AppError;

impl From<login::VerifyError> for LoginError {
    fn from(err: login::VerifyError) -> Self {
        match err {
            login::VerifyError::MissingField(name) => Self::MissingField(name),
            login::VerifyError::NotALogin => Self::NotALogin,
            login::VerifyError::AudienceMissing => Self::AudienceMissing,
            login::VerifyError::PgMalformed(why) => Self::PgMalformed(why),
            login::VerifyError::ChannelMalformed => Self::ChannelMismatch("`h` is not base64url"),
            login::VerifyError::ChallengeInvalid => Self::ChallengeInvalid,
            login::VerifyError::InvalidSignature => Self::InvalidSignature,
        }
    }
}

/// Why a login was rejected. Each variant is a distinct, testable
/// failure -- an audience or principal mismatch is never conflated with a
/// generic malformed-payload error.
#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    /// The request body was not valid JSON in the expected Coz shape.
    #[error("login payload is not valid JSON in the expected shape ({})", super::json_fault(.0))]
    Malformed(#[from] serde_json::Error),

    /// A member is written twice in the request body: which one the signer
    /// meant is unknowable, so none is read.
    #[error("login payload repeats a member")]
    RepeatedMember,

    /// A required field was absent from the signed payload.
    #[error("login payload is missing required field `{0}`")]
    MissingField(&'static str),

    /// The signed `pg` is not a labelled principal id: a refusal that
    /// shows the labelled form.
    #[error("login payload `pg` is not a principal id: {0}")]
    PgMalformed(String),

    /// `typ` is absent or is not a login request
    /// (`<audience>/user/login/request/create`).
    #[error("login payload `typ` is not a login request")]
    NotALogin,

    /// A login-shaped `typ` whose authority segment (the audience) is
    /// empty -- the signer named no audience at all.
    #[error("login payload names no audience")]
    AudienceMissing,

    /// The named audience is not this server's own identity -- possibly a
    /// login relayed from the service the user actually intended.
    #[error("login audience does not name this server")]
    AudienceMismatch,

    /// The signature did not verify against the claimed key's public key.
    #[error("login signature is invalid")]
    InvalidSignature,

    /// The signing `tmb` is not an active key of the *claimed* principal
    /// (unknown to it, or revoked) -- even if it is active in some other
    /// principal that shares the key.
    #[error("signing key is not an active key of the claimed principal")]
    KeyNotActive,

    /// The claimed principal is not in an Active lifecycle state (it is
    /// Frozen, Deleted, Dead, ...).
    #[error("claimed principal is not in an active lifecycle state")]
    PrincipalNotActive,

    /// The signing key is naked-revoked (SPEC §6.4): recorded dead in the
    /// global death-set and refused at login even though it is still active
    /// on-chain, since the key's own holder declared it compromised out of
    /// band.
    #[error("signing key was naked-revoked")]
    KeyNakedRevoked,

    /// The timestamp-based `now` is outside the acceptance window.
    #[error("login timestamp is outside the acceptance window")]
    TimestampOutOfWindow,

    /// The challenge is unknown, already used, or expired.
    #[error("login challenge is unknown, already used, or expired")]
    ChallengeInvalid,

    /// The login does not commit to the channel it arrived on: over Noise
    /// it must carry the session's handshake hash and over HTTP none, and
    /// it must be signed by the session's own principal and key.
    #[error("login does not match the channel it arrived on: {0}")]
    ChannelMismatch(&'static str),
}

/// A login that has passed every gate: the signature, the key and
/// lifecycle checks, the channel rule, the naked-revoke death-set and the
/// replay defense (a challenge spent, or the timestamp window). It is built
/// only at the end of [`login`], after the challenge is spent, and is what
/// [`ServerIdentity::issue_login_token`] takes, so no token can be minted
/// for a login that skipped one.
#[derive(Debug)]
pub struct AuthorizedLogin {
    pg: PrincipalGenesis,
    audience: String,
    login_tmb: TaggedDigest,
    binding: Binding,
    now: i64,
}

impl AuthorizedLogin {
    /// The principal the login is for, in its canonical id.
    #[must_use]
    pub fn pg(&self) -> &PrincipalGenesis {
        &self.pg
    }

    /// The audience the login named, which is the server's own.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// The labelled thumbprint of the key that logged in.
    #[must_use]
    pub fn login_tmb(&self) -> &TaggedDigest {
        &self.login_tmb
    }

    /// What the session is bound to.
    #[must_use]
    pub fn binding(&self) -> &Binding {
        &self.binding
    }

    /// The server's reading of its clock that judged the login.
    #[must_use]
    pub fn now(&self) -> i64 {
        self.now
    }

    /// A login that passed no gate, for tests that mint tokens of chosen
    /// claims.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn for_tests(
        pg: PrincipalGenesis,
        audience: &str,
        login_tmb: TaggedDigest,
        binding: Binding,
        now: i64,
    ) -> Self {
        Self {
            pg,
            audience: audience.to_owned(),
            login_tmb,
            binding,
            now,
        }
    }
}

/// Parse a login request against `server_audience`: the contract's
/// extraction and shape checks ([`login::parse_request`]) plus the one thing
/// only the server knows, that the audience is itself.
///
/// This deliberately does *not* verify the signature or touch the
/// principal -- those need the loaded principal's keyring and are
/// [`authorize_login`]'s responsibility.
///
/// `body` is the request as received: the signature is verified over the
/// pay as it was written, never a re-serialization of what parsed.
pub fn parse_login(
    request: &LoginRequest,
    body: &str,
    server_audience: &str,
) -> Result<ParsedRequest, LoginError> {
    // A repeated member is its own defect: serde would keep the last one,
    // and the signer's bytes would no longer be the ones read.
    if matches!(
        cyphr::parsed_coz::parse_pay(body.as_bytes()),
        Err(cyphr::Error::DuplicatePayMember)
    ) {
        return Err(LoginError::RepeatedMember);
    }
    // A wrong-typed standard claim is a malformed body (400), not a missing
    // field (401), whatever its value; the error never echoes the value.
    serde_json::from_value::<coz::Pay>(request.coz.pay.clone())?;
    let received = received_pays(body)?;
    let parsed = login::parse_request_over(request, received.pay, received.challenge_pay)?;
    if parsed.audience() != server_audience {
        return Err(LoginError::AudienceMismatch);
    }
    Ok(parsed)
}

/// The pays of a login body as received, byte for byte: the request's, and
/// the returned challenge's if it carries one.
struct ReceivedPays {
    pay: Vec<u8>,
    challenge_pay: Option<Vec<u8>>,
}

fn received_pays(body: &str) -> Result<ReceivedPays, serde_json::Error> {
    #[derive(Deserialize)]
    struct Challenge {
        pay: Box<serde_json::value::RawValue>,
    }
    #[derive(Deserialize)]
    struct Members {
        pay: Option<Box<serde_json::value::RawValue>>,
        challenge: Option<Challenge>,
    }
    let members: Members = serde_json::from_str(body)?;
    Ok(ReceivedPays {
        pay: members
            .pay
            .map_or_else(Vec::new, |pay| pay.get().as_bytes().to_vec()),
        challenge_pay: members
            .challenge
            .map(|challenge| challenge.pay.get().as_bytes().to_vec()),
    })
}

/// Verify a parsed login against the *claimed* principal: the signing key
/// belongs to and is active in that principal, its signature verifies,
/// and the principal is Active.
///
/// `principal` is the one named by `login.pg`, already loaded by the
/// caller. The key is looked up in *this* principal only -- never a
/// global `tmb` index -- which is what closes the key-sharing ambiguity.
///
/// Key state is judged at `now`, the server's own clock: a login's `now` is
/// the client's claim and never decides whether a key may sign.
pub fn authorize_login<S: eml::Storage>(
    login: ParsedRequest,
    principal: &cyphr::Principal<S>,
    now: i64,
) -> Result<VerifiedRequest, LoginError> {
    // The key must be one this claimed principal knows. `get_key` returns
    // active or revoked keys; an unknown key (active only in some *other*
    // principal that shares it) is not found here and is rejected.
    let key = principal
        .get_key(login.tmb())
        .ok_or(LoginError::KeyNotActive)?;

    // Proof of possession: the signature must verify against that key.
    let login = login.verify(key)?;

    // A present-but-revoked key proves possession but is no longer active:
    // the core's one rule for whether a key may sign at the server's `now`.
    principal
        .authorize(login.tmb(), now)
        .map_err(|_| LoginError::KeyNotActive)?;

    // Only an Active principal may log in (reject Frozen/Deleted/Dead/...).
    principal
        .require_active()
        .map_err(|_| LoginError::PrincipalNotActive)?;

    Ok(login)
}

// ========================================================================
// HTTP handlers
// ========================================================================

/// Response for `POST /auth/challenge`.
#[derive(Debug, Serialize)]
pub struct ChallengeResponse {
    /// A Coz the server signed over a single-use 256-bit nonce. The signer
    /// returns it, whole, inside the login it signs.
    pub challenge: coz::CozJson,
}

/// Response for a successful `POST /auth/login`.
#[derive(Debug, Serialize)]
pub struct LoginResponse {
    /// The issued bearer token (an opaque signed Coz string).
    pub token: String,
}

/// A login rejection is authentication failure (401); only a malformed
/// request (a body that is not a login, a missing field, a typ that is no
/// login request, no audience) is a 400. Every distinct [`LoginError`] keeps
/// its own message so the specific reason is still observable, without
/// conflating an audience or principal mismatch with a parse error.
impl From<LoginError> for AppError {
    fn from(err: LoginError) -> Self {
        match err {
            LoginError::Malformed(_)
            | LoginError::RepeatedMember
            | LoginError::MissingField(_)
            | LoginError::PgMalformed(_)
            | LoginError::NotALogin
            | LoginError::AudienceMissing => AppError::bad_request(err.to_string()),
            LoginError::AudienceMismatch
            | LoginError::InvalidSignature
            | LoginError::KeyNotActive
            | LoginError::PrincipalNotActive
            | LoginError::KeyNakedRevoked
            | LoginError::TimestampOutOfWindow
            | LoginError::ChallengeInvalid
            | LoginError::ChannelMismatch(_) => AppError::unauthorized(err.to_string()),
        }
    }
}

/// The explicit, honest rejection a keyless server (no configured signing
/// identity) gives both login and challenge -- the SAME condition, the
/// SAME error, never `AppError::internal`. A keyless server cannot
/// issue a bearer token, so login is a declared capability absence, not
/// a fault; a challenge nobody can ever redeem would be a silent trap,
/// so challenge shares the same rejection rather than issuing one. The
/// message points a rejected client at `GET /server`
/// (`docs/specs/server-identity.md`), where the server's declared
/// capability tier ("repository" here) actually lives.
fn keyless_identity_rejection() -> AppError {
    AppError::not_implemented(
        "this server runs without a signing identity; login is not offered -- see GET /server for \
         the declared capability tier",
    )
}

/// The explicit refusal a server with a signing key but no configured
/// audience gives: it cannot verify any login's audience binding, so no
/// login can succeed. Same shape as [`keyless_identity_rejection`] -- a
/// declared capability absence, not a fault.
fn audienceless_rejection() -> AppError {
    AppError::not_implemented(
        "this server has no configured audience; login is not offered -- see GET /server for the \
         declared capability tier",
    )
}

/// What a server must hold before it can complete any login: a signing
/// identity to issue the token and an audience to bind logins against.
/// Both `challenge` and `login` gate on this one function, so the server
/// never issues a nonce that a login cannot redeem.
fn login_capability(state: &AppState) -> Result<(&ServerIdentity, &str), AppError> {
    match state.signing() {
        Signing::Keyless => Err(keyless_identity_rejection()),
        Signing::Keyed { audience: None, .. } => Err(audienceless_rejection()),
        Signing::Keyed {
            identity,
            audience: Some(audience),
            ..
        } => Ok((identity, audience.as_str())),
    }
}

/// Map a principal-load failure: an unknown principal is an
/// authentication failure (401, and indistinguishable from a
/// wrong-audience or inactive rejection, so principal existence is not an
/// oracle), while a genuine storage fault surfaces as 500.
fn map_load_error(err: EngineError) -> AppError {
    match err {
        EngineError::NotFound(_) => AppError::unauthorized("login: unknown principal"),
        other => AppError::engine(other),
    }
}

/// `POST /auth/challenge` — issue a single-use challenge for the
/// challenge-response flow (SPEC 17.2 Option A).
///
/// A server that cannot complete a login (no signing identity, or no
/// audience) never issues a challenge at all: a nonce that can never be
/// redeemed by a login that can never succeed is a silent trap, not a
/// service worth offering, so this fails the same honest way `login`
/// does rather than succeeding here and only failing later.
pub async fn challenge(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Envelope<ChallengeResponse>>, AppError> {
    let (identity, audience) = login_capability(&state)?;
    let challenge = login::issue_challenge(identity.signer(), audience, server_now())
        .map_err(|e| AppError::internal(e.to_string()))?;
    Ok(Json(Envelope::unsigned(ChallengeResponse { challenge })))
}

/// `POST /auth/login` — verify a signed login payload (either flow) and
/// issue a bearer token (SPEC 17.2).
///
/// One handler serves both flows: they share the whole pipeline (schema
/// parse, audience binding, principal load, key-activity and lifecycle
/// gate, token issuance) and diverge only at the replay check, selected
/// by whether the payload carries a challenge.
pub async fn login(
    State(state): State<Arc<AppState>>,
    peer: Option<axum::Extension<crate::transport::AuthenticatedPeer>>,
    body: String,
) -> Result<Json<Envelope<LoginResponse>>, AppError> {
    let (identity, audience) = login_capability(&state)?;
    // One reading of the server's clock judges the whole login: key state,
    // the window, the redeem and the token's issue date.
    let now = server_now();

    let request: LoginRequest = serde_json::from_str(&body).map_err(|e| {
        AppError::bad_request(format!(
            "failed to parse login body as JSON ({})",
            super::json_fault(&e)
        ))
    })?;

    // One schema parse + audience binding for both flows.
    let parsed = parse_login(&request, &body, audience)?;

    // Read the *claimed* principal and gate on it: key active in it, and
    // it is Active. The verified state at its tip, from the same engine
    // entry the write path uses.
    let principal = state
        .engine
        .at_tip(parsed.pg())
        .await
        .map_err(map_load_error)?
        .ok_or_else(|| AppError::unauthorized("login: unknown principal"))?;
    let parsed = authorize_login(parsed, &principal, now)?;
    // `authorize_login` found the key, so this is its labelled thumbprint.
    let login_tmb = principal
        .get_key(parsed.tmb())
        .ok_or(LoginError::KeyNotActive)?
        .tmb_tagged()
        .map_err(|e| AppError::internal(e.to_string()))?;
    // A fork leaves the lifecycle base state Active (SPEC 11.1: Errored is
    // orthogonal), so `authorize_login` cannot see it; the engine's verdict
    // can (SPEC 17.2: reject Errored).
    if state
        .engine
        .is_errored(parsed.pg())
        .await
        .map_err(map_load_error)?
    {
        return Err(LoginError::PrincipalNotActive.into());
    }
    let canonical_id = state
        .engine
        .canonical_pg(parsed.pg())
        .await
        .map_err(map_load_error)?;

    // The login must name the channel it arrived on (no downgrade either
    // way) and, over Noise, come from the principal and key that
    // authenticated the session: otherwise a signed login could be carried
    // to the server on someone else's channel and earn a token bound to it.
    let binding = match (peer.as_ref(), parsed.channel()) {
        (None, None) => Binding::Key,
        (Some(p), Some(h)) => {
            if *h != p.0.handshake_hash {
                return Err(LoginError::ChannelMismatch("`h` is not this session's hash").into());
            }
            if p.0.tmb != *parsed.tmb() || p.0.pg != canonical_id {
                return Err(LoginError::ChannelMismatch(
                    "the session's principal and key did not sign this login",
                )
                .into());
            }
            Binding::Channel(h.to_vec())
        },
        (Some(_), None) => {
            return Err(LoginError::ChannelMismatch("a login over Noise must sign `h`").into());
        },
        (None, Some(_)) => {
            return Err(LoginError::ChannelMismatch("a login over HTTP must not sign `h`").into());
        },
    };

    // Naked-revoke gate (SPEC §6.4): a key its own holder self-revoked out of
    // band is refused here even though `authorize_login` found it still active
    // on-chain -- the death-set, not the chain, carries that fact. Death is
    // global by thumbprint, so the check names only the key, never a principal.
    if state
        .engine
        .is_revoked(&parsed.tmb().to_b64())
        .await
        .map_err(AppError::engine)?
    {
        return Err(LoginError::KeyNakedRevoked.into());
    }

    // Replay defense: the two flows diverge only here.
    match parsed.freshness().map_err(LoginError::from)? {
        login::Freshness::Challenge {
            nonce,
            challenge,
            pay,
        } => {
            // Verified first, spent last: a login that fails any earlier gate
            // never burns the challenge, and a spent one is durable before the
            // token is issued.
            let (nonce, _) = login::challenge_to_spend(
                identity.signer(),
                parsed.audience(),
                nonce,
                challenge,
                pay,
                now,
            )
            .map_err(LoginError::from)?;
            if !state
                .engine
                .spend_challenge(&nonce)
                .await
                .map_err(AppError::engine)?
            {
                return Err(LoginError::ChallengeInvalid.into());
            }
        },
        login::Freshness::Window => {
            if !parsed.in_window(now) {
                return Err(LoginError::TimestampOutOfWindow.into());
            }
        },
    }

    // The subject is the principal's canonical id, whichever address
    // the client named it by (its key or its PG): a relying party keys
    // accounts on this, and two addresses of one identity must not yield
    // two accounts.
    let authorized = AuthorizedLogin {
        pg: canonical_id,
        audience: parsed.audience().to_owned(),
        login_tmb,
        binding,
        now,
    };
    let perms = state
        .login_policy
        .perms(authorized.pg(), parsed.tmb())
        .into_iter()
        .map(|name| {
            Permission::new(name).map_err(|e| {
                AppError::internal(format!("the login policy granted a bad permission: {e}"))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let token = identity
        .issue_login_token(&authorized, &Permissions::new(perms), state.session_ttl())
        .map_err(|e| AppError::internal(format!("failed to issue bearer token: {e}")))?;

    Ok(Json(Envelope::unsigned(LoginResponse { token })))
}

/// Response for `POST /auth/session`: what a live session stands for.
#[derive(Debug, Serialize)]
pub struct SessionResponse {
    /// The session's principal.
    pub pg: PrincipalGenesis,
    /// The key that opened the session, which it stands or falls with,
    /// labelled `<ALG>:<b64ut>`.
    pub tmb: TaggedDigest,
    /// `noise-handshake-hash` for a session bound to the Noise channel that
    /// issued it, `key` for a browser edge session bound to its key alone.
    pub binding: &'static str,
    /// When the session ends (Unix seconds). Fixed at login: presenting the
    /// token never extends it.
    pub exp: i64,
}

/// `POST /auth/session` — present a bearer token (the request body) and
/// learn whether its session still stands.
///
/// The token must verify, the channel it arrives on must be the one it was
/// issued on (a token minted over Noise is refused over any other
/// session, and over HTTP), and the key that opened it must still be
/// active in the principal's chain. This is the one route that presents a
/// token as its whole input, since the transport carries no headers.
pub async fn session(
    State(state): State<Arc<AppState>>,
    peer: Option<axum::Extension<crate::transport::AuthenticatedPeer>>,
    body: String,
) -> Result<Json<Envelope<SessionResponse>>, AppError> {
    login_capability(&state)?;
    let claims = super::middleware::authenticate(
        &state,
        body.trim(),
        peer.as_ref().map(|p| p.0.handshake_hash.as_slice()),
    )
    .await?;
    let binding = match claims.binding() {
        Binding::Channel(_) => "noise-handshake-hash",
        Binding::Key => "key",
    };
    Ok(Json(Envelope::unsigned(SessionResponse {
        pg: claims.pg().clone(),
        tmb: claims.login_tmb().clone(),
        binding,
        exp: claims.expires(),
    })))
}
