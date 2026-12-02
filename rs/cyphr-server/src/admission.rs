//! Server-side admission FENCE (orthogonal to the protocol).
//!
//! Admission gates the single unauthenticated resource-acquisition event --
//! a brand-new principal taking up residency via `POST /push` -- and nothing
//! else. It is a tower layer composed only in [`crate::serve`], never in
//! `build_router`, so the protocol handlers never learn admission exists: the
//! strip test (delete this layer, a correct self-bootstrapping server remains)
//! holds by construction.
//!
//! Orthogonality is compiler-checked: this module imports NO `cyphr::*` or
//! `coz::*` protocol type. The one protocol fact it needs -- does a principal
//! already have a resident tip -- crosses the boundary as a `bool` through the
//! [`ResidentProbe`] closure defined in `serve()`, so the storage engine type
//! never enters here. The layer can only *refuse* service (fail-open on
//! ambiguity); it has no path that admits, validates, or mutates protocol
//! state.

use std::collections::HashSet;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use axum::Json;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use cyphr::PrincipalGenesis;
use futures::future::BoxFuture;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tower::{Layer, Service};

use crate::config::AdmissionConfig;
use crate::envelope::Envelope;

/// Header carrying the opaque, out-of-band invite token.
const INVITE_HEADER: &str = "x-cyphr-invite";

/// A residency probe: given a principal id, resolve whether it already has a
/// resident tip. The sole protocol fact admission reads, reduced to a `bool`
/// so no protocol type crosses into this module.
pub type ResidentProbe = Arc<dyn Fn(PrincipalGenesis) -> BoxFuture<'static, bool> + Send + Sync>;

/// Why the invite ledger could not answer: the store's own error, which this
/// module never inspects.
pub type LedgerError = Box<dyn std::error::Error + Send + Sync>;

/// The record of spent invites, kept by the storage engine: this module
/// holds none of its own. A hash is spent once, for good.
pub trait InviteLedger: Send + Sync {
    /// Whether the invite whose token hashes to `hash` was spent.
    fn is_spent(&self, hash: [u8; 32]) -> BoxFuture<'_, Result<bool, LedgerError>>;

    /// Spend the invite, durably, before this returns.
    fn spend(&self, hash: [u8; 32]) -> BoxFuture<'_, Result<(), LedgerError>>;
}

/// Failures constructing or operating the admission fence.
#[derive(Debug, thiserror::Error)]
pub enum AdmissionError {
    /// The deployment invite-tokens file could not be read.
    #[error("reading invite tokens file {path}: {source}")]
    TokensRead {
        path: PathBuf,
        source: std::io::Error,
    },

    /// The deployment invite-tokens file could not be written (admin command).
    #[error("writing invite tokens file {path}: {source}")]
    TokensWrite {
        path: PathBuf,
        source: std::io::Error,
    },

    /// A line in the tokens file is not a 64-hex-char sha256 hash.
    #[error("invite tokens file {path} line {line}: expected 64 hex chars (a sha256 token hash)")]
    TokensParse { path: PathBuf, line: usize },
}

/// Build the admission layer for `config`, or `Ok(None)` for `Open` (the
/// layer is *absent*, not an always-pass middleware).
///
/// `resident` is the residency probe captured from `serve()`'s state.
/// `max_body_bytes` is the deployer's configured `[limits] max_body_bytes` --
/// the same single authoritative body cap enforced on every other route --
/// so a genesis push is bounded by the deployer's own knob, never a private
/// admission constant.
///
/// `ledger` is the engine's record of spent invites.
pub fn layer(
    config: &AdmissionConfig,
    resident: ResidentProbe,
    ledger: Arc<dyn InviteLedger>,
    max_body_bytes: usize,
) -> Result<Option<AdmissionLayer>, AdmissionError> {
    let policy = match config {
        AdmissionConfig::Open => return Ok(None),
        AdmissionConfig::Invite { tokens_path } => {
            let hashes = load_token_hashes(tokens_path)?;
            Policy::Invite {
                hashes,
                ledger,
                in_flight: Mutex::default(),
            }
        },
    };
    let gate = Gate {
        resident,
        policy,
        max_body_bytes,
    };
    Ok(Some(AdmissionLayer {
        gate: Arc::new(gate),
    }))
}

/// Generate `count` fresh invite tokens, append their `sha256` hashes to
/// `tokens_path` (creating it if absent), and return the plaintext tokens for
/// the deployer to distribute. The plaintext is never persisted server-side.
pub fn issue_tokens(tokens_path: &Path, count: usize) -> Result<Vec<String>, AdmissionError> {
    use rand::RngCore;

    let mut rng = rand::thread_rng();
    let mut plaintexts = Vec::with_capacity(count);
    let mut lines = String::new();
    for _ in 0..count {
        let mut raw = [0u8; 24];
        rng.fill_bytes(&mut raw);
        let token = hex_encode(&raw);
        let hash = sha256(token.as_bytes());
        writeln!(lines, "{}", hex_encode(&hash)).expect("writing to a String cannot fail");
        plaintexts.push(token);
    }

    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(tokens_path)
        .map_err(|source| AdmissionError::TokensWrite {
            path: tokens_path.to_path_buf(),
            source,
        })?;
    file.write_all(lines.as_bytes())
        .map_err(|source| AdmissionError::TokensWrite {
            path: tokens_path.to_path_buf(),
            source,
        })?;
    Ok(plaintexts)
}

// ========================================================================
// The fence gate
// ========================================================================

/// The admission decision state, shared behind an `Arc` across all cloned
/// service instances.
struct Gate {
    /// Residency probe (a resident principal bypasses admission).
    resident: ResidentProbe,
    /// The active policy and its per-policy state.
    policy: Policy,
    /// The deployer's configured `[limits] max_body_bytes` -- the single
    /// authoritative body cap, enforced here exactly as on every other route.
    max_body_bytes: usize,
}

/// The active admission policy. `Open` installs no layer, so it never reaches
/// here; only the enforcing policies carry runtime state.
enum Policy {
    /// Single-use invite tokens over the engine's record of spent ones.
    Invite {
        /// `sha256(token)` for every deployment-issued token.
        hashes: Vec<[u8; 32]>,
        /// The record of spent tokens.
        ledger: Arc<dyn InviteLedger>,
        /// Tokens whose admission is under way: a second use of one is
        /// refused before it can create a second principal. Holds one entry
        /// per request in flight, never more.
        in_flight: Mutex<HashSet<[u8; 32]>>,
    },
}

impl Gate {
    /// Apply the fence to `req`, delegating to `inner` on a pass.
    async fn handle<S>(&self, req: Request, inner: &mut S) -> Response
    where
        S: Service<Request, Response = Response, Error = Infallible>,
        S::Future: Send,
    {
        // (1) Only a new-principal genesis push is gated.
        if req.method() != Method::POST || req.uri().path() != "/push" {
            return call_inner(inner, req).await;
        }

        // (2) Buffer the body to peek `principal_id`, then restore it. Bound
        // by the deployer's configured `max_body_bytes`, not a private
        // constant -- the handler's own body limit enforces the same cap, so
        // this never refuses a body the rest of the stack would accept.
        let (parts, body) = req.into_parts();
        let bytes = match axum::body::to_bytes(body, self.max_body_bytes).await {
            Ok(bytes) => bytes,
            Err(_) => return refuse(StatusCode::PAYLOAD_TOO_LARGE, "push body too large"),
        };
        let principal_id = peek_principal_id(&bytes);
        let req = Request::from_parts(parts, Body::from(bytes));

        // Absent/unparseable `principal_id`: nothing to gate. Fail open -- the
        // handler's own full parse rejects it and no state is created.
        let Some(id) = principal_id else {
            return call_inner(inner, req).await;
        };

        // (3) An already-resident principal is bound to its chain by the
        // protocol; admission never fires for it.
        if (self.resident)(id).await {
            return call_inner(inner, req).await;
        }

        // (4) A new principal -- apply the active policy.
        match &self.policy {
            Policy::Invite {
                hashes,
                ledger,
                in_flight,
            } => admit_invite(hashes, ledger.as_ref(), in_flight, req, inner).await,
        }
    }
}

/// Whether `hash` matches any deployment token hash, in constant time
/// (data-independent over the secret: every entry is compared, no early exit,
/// no length branch).
fn is_known(hashes: &[[u8; 32]], hash: &[u8; 32]) -> bool {
    let mut found = subtle::Choice::from(0u8);
    for known in hashes {
        found |= hash.as_slice().ct_eq(known.as_slice());
    }
    bool::from(found)
}

/// Forgets a token's in-flight mark when the admission under way ends, however
/// it ends.
struct InFlight<'a> {
    set: &'a Mutex<HashSet<[u8; 32]>>,
    hash: [u8; 32],
}

impl<'a> InFlight<'a> {
    /// Mark `hash` in flight, or `None` when it already is.
    fn mark(set: &'a Mutex<HashSet<[u8; 32]>>, hash: [u8; 32]) -> Option<Self> {
        // The mutex guards a set that every step leaves consistent, so a
        // poisoned lock is recovered.
        let fresh = set
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(hash);
        fresh.then_some(Self { set, hash })
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.set
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.hash);
    }
}

/// Invite policy for a new principal: a valid, unspent token admits; anything
/// else is a 403 naming the policy. The token is spent on an observed 2xx, so
/// a genesis the protocol refuses does not burn it; a second use while the
/// first is under way is refused by the in-flight mark.
async fn admit_invite<S>(
    hashes: &[[u8; 32]],
    ledger: &dyn InviteLedger,
    in_flight: &Mutex<HashSet<[u8; 32]>>,
    req: Request,
    inner: &mut S,
) -> Response
where
    S: Service<Request, Response = Response, Error = Infallible>,
    S::Future: Send,
{
    let token = req
        .headers()
        .get(INVITE_HEADER)
        .and_then(|value| value.to_str().ok());
    let Some(token) = token else {
        return denied_invite();
    };
    let hash = sha256(token.as_bytes());
    if !is_known(hashes, &hash) {
        return denied_invite();
    }

    // A store failure must never admit; refuse honestly (infra fault, not a
    // missing invite).
    match ledger.is_spent(hash).await {
        Ok(false) => {},
        Ok(true) => return denied_invite(),
        Err(e) => {
            tracing::error!(error = %e, "admission could not read the spent invites");
            return refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "admission store unavailable",
            );
        },
    }
    let Some(_mark) = InFlight::mark(in_flight, hash) else {
        return denied_invite();
    };

    let response = call_inner(inner, req).await;
    if response.status().is_success()
        && let Err(e) = ledger.spend(hash).await
    {
        // The principal is admitted but the token is not recorded spent:
        // say so, so the caller and the operator both see the fault.
        tracing::error!(error = %e, "admission could not record a spent invite");
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "admission recorded no spent invite; retry",
        );
    }
    response
}

/// Drive the inner service. Its error is `Infallible`, so the match is total.
async fn call_inner<S>(inner: &mut S, req: Request) -> Response
where
    S: Service<Request, Response = Response, Error = Infallible>,
    S::Future: Send,
{
    match inner.call(req).await {
        Ok(response) => response,
        Err(never) => match never {},
    }
}

/// An invite-policy denial: 403 (never 401 -- this is not an authentication
/// failure) whose JSON body names the policy.
fn denied_invite() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(Envelope::unsigned(serde_json::json!({
            "error": "admission required",
            "policy": "invite",
        }))),
    )
        .into_response()
}

/// A non-denial refusal on a transport/infrastructure fact.
fn refuse(status: StatusCode, error: &str) -> Response {
    (
        status,
        Json(Envelope::unsigned(serde_json::json!({ "error": error }))),
    )
        .into_response()
}

/// One-field peek at the wire `PushRequest` shape, using the same serde
/// discipline as the handler so the layer and the handler agree on what a
/// parseable `principal_id` is.
#[derive(Deserialize)]
struct PrincipalIdPeek {
    principal_id: PrincipalGenesis,
}

fn peek_principal_id(bytes: &[u8]) -> Option<PrincipalGenesis> {
    serde_json::from_slice::<PrincipalIdPeek>(bytes)
        .ok()
        .map(|peek| peek.principal_id)
}

// ========================================================================
// tower plumbing
// ========================================================================

/// The admission tower layer. Cheap to clone (shares the [`Gate`]).
#[derive(Clone)]
pub struct AdmissionLayer {
    gate: Arc<Gate>,
}

impl<S> Layer<S> for AdmissionLayer {
    type Service = AdmissionService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AdmissionService {
            inner,
            gate: self.gate.clone(),
        }
    }
}

/// The admission tower service wrapping the inner router service.
#[derive(Clone)]
pub struct AdmissionService<S> {
    inner: S,
    gate: Arc<Gate>,
}

impl<S> Service<Request> for AdmissionService<S>
where
    S: Service<Request, Response = Response, Error = Infallible> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response, Infallible>> + Send>>;
    type Response = Response;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request) -> Self::Future {
        let gate = self.gate.clone();
        // Readiness was checked on `self.inner`; move that ready clone into the
        // future and leave a fresh (not-yet-ready) clone behind.
        let ready = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, ready);
        Box::pin(async move { Ok(gate.handle(req, &mut inner).await) })
    }
}

// ========================================================================
// Hashing and hex (no protocol-crate dependency)
// ========================================================================

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("writing to a String cannot fail");
    }
    out
}

fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Parse a deployment tokens file: one `sha256(token)` hex hash per non-blank
/// line. A malformed line is a startup error (a broken tokens file must fail
/// loudly, never silently admit or deny).
fn load_token_hashes(path: &Path) -> Result<Vec<[u8; 32]>, AdmissionError> {
    let text = std::fs::read_to_string(path).map_err(|source| AdmissionError::TokensRead {
        path: path.to_path_buf(),
        source,
    })?;
    let mut hashes = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let hash = hex_decode_32(line).ok_or(AdmissionError::TokensParse {
            path: path.to_path_buf(),
            line: index + 1,
        })?;
        hashes.push(hash);
    }
    Ok(hashes)
}
