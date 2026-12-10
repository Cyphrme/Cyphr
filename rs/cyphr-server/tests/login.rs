//! End-to-end tests for the login flows (SPEC.md 17.2) over real HTTP.
//!
//! Both flows and the full rejection matrix are exercised against a running
//! axum router (via `tower::ServiceExt::oneshot`, no TCP bind). Principals
//! are built through the real write path so the login handler reconstructs
//! them exactly as in production (genesis auto-detected from the stored
//! commit's embedded key). The Frozen and Deleted cases drive real
//! `freeze/create` and `principal/delete` transactions through the full
//! storage path and assert the reconstructed lifecycle state before the
//! login attempt.

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_server::config::ServerConfig;
use cyphr_server::{AppState, build_router};
use http_body_util::BodyExt;
use test_fixtures::PushWire as _;
use test_fixtures::kit::{Kp, b64, golden_key_json};
use tower::ServiceExt;

/// A push body: `principal_id` and `bundle` in the wire form (SPEC 4.6.2).
fn push_body(pg: &cyphr::PrincipalGenesis, bundle: &cyphr::replay::WireBundle) -> String {
    let mut body = serde_json::to_value(bundle).expect("bundle serializes");
    body["principal_id"] = pg.to_string().into();
    body.to_string()
}

// ========================================================================
// Shared fixture helpers (mirrored from tests/e2e.rs, which is a separate
// integration-test crate and cannot be imported here)
// ========================================================================

/// Load a golden fixture from the shared test vectors.
fn load_golden(category: &str, name: &str) -> serde_json::Value {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests/golden")
        .join(category)
        .join(format!("{name}.json"));
    let content =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {path:?}: {e}"));
    serde_json::from_str(&content).unwrap_or_else(|e| panic!("failed to parse {path:?}: {e}"))
}

/// Build genesis from a golden fixture's `genesis_keys` array.
fn make_genesis(genesis_keys: &[serde_json::Value]) -> cyphr_storage::Genesis {
    let keys: Vec<cyphr::Key> = genesis_keys.iter().map(golden_key_json).collect();
    if keys.len() == 1 {
        cyphr_storage::Genesis::Implicit(keys.into_iter().next().unwrap())
    } else {
        cyphr_storage::Genesis::Disclosed(keys)
    }
}

/// A golden fixture's commit line as the wire bundle a client would push
/// (SPEC 4.6.2: `txs` by transaction, the keys they introduce in `keys`).
fn build_bundle(commit: &serde_json::Value) -> cyphr::replay::WireBundle {
    cyphr_storage::CommitEntry::from_json(&commit.to_string())
        .expect("fixture commit line")
        .bundle()
}

/// Assert `body` is a well-formed unsigned envelope
/// (`docs/specs/http-envelope.md`) and return its `payload` for further
/// field assertions -- migrated suites read `payload.*`, never top-level
/// fields (`[envelope-r-migration]`). Error bodies (`{"error": ...}`) are
/// NOT enveloped (`[envelope-r-error]`) and must never be passed here.
fn envelope_payload(body: &serde_json::Value) -> &serde_json::Value {
    assert_eq!(
        body["v"],
        serde_json::json!(1),
        "response must carry envelope v=1: {body:?}"
    );
    assert_eq!(
        body["statement"]["kind"],
        serde_json::json!("unsigned"),
        "an unattested response must be explicitly unsigned, not merely missing a signature: \
         {body:?}"
    );
    &body["payload"]
}

// ========================================================================
// Login-specific helpers
// ========================================================================

const AUDIENCE: &str = "cyphr.me";

/// An `AppState` configured for login: a fresh Ed25519 signing identity and
/// an audience, over a temporary database.
fn login_state() -> Arc<AppState> {
    Arc::new(login_app_state())
}

/// [`login_state`] before it is shared, for a test that configures it.
fn login_app_state() -> AppState {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let key_path = temp_dir.path().join("signing-key.json");
    let kp = coz::Alg::Ed25519.generate_keypair();
    let key_file = serde_json::json!({
        "alg": kp.alg.name(),
        "pub_key": Base64UrlUnpadded::encode_string(&kp.pub_bytes),
        "v": 1,
        "prv_key": Base64UrlUnpadded::encode_string(&kp.prv_bytes),
    });
    std::fs::write(&key_path, serde_json::to_vec(&key_file).unwrap()).unwrap();

    let config = ServerConfig {
        data_dir: temp_dir.path().to_path_buf(),
        signing_key_path: Some(key_path),
        audience: Some(AUDIENCE.to_string()),
        ..Default::default()
    };
    std::mem::forget(temp_dir);
    common::app_state(config).expect("open login AppState")
}

/// A well-formed labelled id no test ever pushes.
fn unknown_id() -> String {
    cyphr::PrincipalGenesis::from_digest(cyphr::HashAlg::Sha256, vec![0x5a; 32])
        .expect("digest")
        .to_string()
}

/// Current wall-clock Unix seconds, for signing timestamp-flow logins the
/// server will accept as in-window.
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// The wire request: the signed Coz and, in the challenge flow, the
/// challenge the server issued, returned to it.
fn cyphr_server_login_request(
    coz: coz::CozJson,
    challenge: Option<&serde_json::Value>,
) -> cyphr_net::login::LoginRequest {
    cyphr_net::login::LoginRequest {
        coz,
        challenge: challenge.map(|c| serde_json::from_value(c.clone()).expect("challenge coz")),
    }
}

/// Sign a login envelope with a pool key, returning the JSON request body.
///
/// `audience` becomes the login `typ`'s authority segment (pass "" to name
/// no audience). `claimed_pr` is the principal the signer claims (`None`
/// omits it entirely). `challenge`, when present, selects the
/// challenge-response flow.
fn login_body(
    pool: &test_fixtures::Pool,
    signer_name: &str,
    audience: &str,
    claimed_pr: Option<&str>,
    challenge: Option<&serde_json::Value>,
    now: i64,
) -> String {
    let signer = Kp::of(pool, signer_name);
    let prv = signer.prv();
    let tmb = signer.tmb.clone();

    let mut pay = coz::Pay::new();
    pay.alg = Some(signer.alg.clone());
    pay.now = Some(now);
    pay.tmb = Some(tmb);
    pay.typ = Some(format!("{audience}/user/login/request/create"));
    if let Some(pr) = claimed_pr {
        pay.extra
            .insert("pg".to_string(), serde_json::Value::String(pr.into()));
    }
    if let Some(c) = challenge {
        pay.extra
            .insert("challenge".to_string(), c["pay"]["nonce"].clone());
    }

    let pay_bytes = serde_json::to_vec(&pay).unwrap();
    let (sig, _cad) =
        test_fixtures::sign_unchecked(&signer.alg, prv, &pay_bytes).expect("sign login");
    serde_json::to_string(&cyphr_server_login_request(
        coz::CozJson {
            pay: serde_json::to_value(&pay).unwrap(),
            sig,
        },
        challenge,
    ))
    .unwrap()
}

/// POST a JSON body and return the status plus parsed JSON response.
async fn post_json(app: axum::Router, uri: &str, body: String) -> (StatusCode, serde_json::Value) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    };
    (status, json)
}

/// Bootstrap a brand-new Active principal through the real `/push` wire
/// path: its genesis commit (SPEC 5.1), in which `genesis_name` creates
/// itself and `add_key`, so both keys are active and the principal is
/// loadable by the login handler. Returns the principal's id (its PG) in
/// the labelled spelling, the only one the server accepts.
async fn bootstrap_active_labelled(
    app: axum::Router,
    pool: &test_fixtures::Pool,
    genesis_name: &str,
    add_key: &str,
) -> String {
    let key = |name: &str| {
        pool.get(name)
            .expect("key in pool")
            .key()
            .expect("pool key")
    };
    let mut principal = cyphr::Principal::implicit(key(genesis_name))
        .await
        .expect("genesis");
    let blobs = test_fixtures::bundle::genesis_bundle(
        &mut principal,
        &Kp::of(pool, genesis_name),
        &[key(add_key)],
        1_700_000_000,
    )
    .await
    .expect("genesis commit");
    let pg = test_fixtures::bundle::genesis_id(&blobs).expect("PG");

    let body = push_body(&pg, &blobs);
    let (status, _) = post_json(app, "/push", body).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "bootstrap active principal push must succeed"
    );
    pg.to_string()
}

/// [`bootstrap_active_labelled`], returning the id's bare digest: what a
/// client that drops the label would send.
async fn bootstrap_active_with_key(
    app: axum::Router,
    pool: &test_fixtures::Pool,
    genesis_name: &str,
    add_key: &str,
) -> String {
    let id = bootstrap_active_labelled(app, pool, genesis_name, add_key).await;
    id.split_once(':').expect("labelled PG").1.to_string()
}

/// Bootstrap a golden `lifecycle/` fixture so the login handler can load it:
/// its first commit is its genesis commit (what `resolve_genesis` recovers
/// an existing principal's genesis from), and the
/// fixture's own pre-signed transactions drive the real lifecycle
/// transition. Only reachable once the storage layer recognizes the
/// lifecycle transactions (see the module-level note).
async fn bootstrap_lifecycle(state: &AppState, fixture_name: &str) -> cyphr::PrincipalGenesis {
    let fixture = load_golden("lifecycle", fixture_name);
    let genesis_keys = fixture["genesis_keys"].as_array().unwrap();
    let pg = cyphr_storage::engine::genesis_pg(&make_genesis(genesis_keys))
        .expect("fixture genesis derives an id");

    for commit in fixture["commits"].as_array().unwrap() {
        state
            .engine
            .push_wire(&pg, Some(make_genesis(genesis_keys)), &build_bundle(commit))
            .await
            .expect("bootstrap lifecycle commit");
    }
    pg
}

/// Sign a fresh "self-revoke `signer_name`" commit onto `principal`. Mirrors
/// the common `sign_key_create_commit`'s shape (see that function for the
/// pattern), but for `key/revoke`: no new key is introduced, the signer revokes
/// itself (`rvk`, no `id` -- SPEC's self-revoke shape), so the mechanism
/// differs enough not to share a body with the create case.
async fn sign_key_revoke_commit<S: eml::Storage>(
    mut principal: cyphr::Principal<S>,
    pool: &test_fixtures::Pool,
    signer_name: &str,
    rvk: i64,
) -> cyphr::replay::WireBundle {
    let signer = Kp::of(pool, signer_name);
    let signer_tmb_b64 = signer.tmb.to_b64();

    let pay_value = serde_json::json!({
        "alg": signer.alg,
        "now": rvk,
        "rvk": rvk,
        "tmb": signer_tmb_b64,
        "typ": "cyphr.me/cyphr/key/revoke",
    });
    let pay_vec = serde_json::to_vec(&pay_value).unwrap();

    let signer_prv = signer.prv();
    let (sig_bytes, cad) = test_fixtures::sign_unchecked(&signer.alg, signer_prv, &pay_vec)
        .expect("signing supported for this algorithm");
    let czd = coz::czd_for_alg(&cad, &sig_bytes, &signer.alg).expect("czd for this algorithm");

    let mut scope = principal.begin_commit();
    scope
        .verify_and_apply(&pay_vec, &sig_bytes, czd, None)
        .expect("key/revoke should verify against the starting principal state");

    // The revoked key signs nothing after its revoke: `golden`, still active,
    // closes the commit.
    let closer = Kp::of(pool, "golden");
    scope
        .finalize_with_software(&closer.signer(), rvk, "cyphr.me")
        .await
        .expect("commit should finalize");

    let commit = principal.commits().last().expect("the new commit");
    cyphr::replay::WireBundle::of_commit(commit)
}

/// Bootstrap a principal with two active keys (`golden` + `revoked_key`)
/// through the real `/push` wire path, then genuinely revoke `revoked_key`
/// via a real, separately-signed `key/revoke` commit submitted through the
/// real storage path -- so the login attempt against it exercises a key
/// that really was active in this exact principal and really was revoked,
/// not a key that was merely never introduced.
async fn bootstrap_active_then_revoke(
    state: &Arc<AppState>,
    pool: &test_fixtures::Pool,
    genesis_name: &str,
    revoked_key: &str,
) -> String {
    let pg =
        bootstrap_active_labelled(build_router(state.clone()), pool, genesis_name, revoked_key)
            .await;
    let pg: cyphr::PrincipalGenesis = pg.parse().expect("labelled PG");
    let pg = &pg;

    let genesis = state
        .engine
        .resolve_genesis(pg, &[])
        .await
        .expect("resolve genesis");
    let principal = state
        .engine
        .load_principal(pg, genesis)
        .await
        .expect("load principal")
        .detach()
        .await
        .expect("detach principal");
    let blobs = sign_key_revoke_commit(principal, pool, revoked_key, 1_700_000_100).await;
    state
        .engine
        .push_wire(pg, None, &blobs)
        .await
        .expect("submit the revoke commit");
    pg.to_string()
}

// ========================================================================
// Happy paths
// ========================================================================

/// Timestamp flow: a golden-signed login for an Active principal issues a
/// bearer token that verifies as a genuine token for that principal.
#[tokio::test]
async fn login_timestamp_flow_issues_valid_token() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let pid =
        bootstrap_active_labelled(build_router(state.clone()), &pool, "golden", "key_a").await;
    let pid = pid.as_str();

    let app = build_router(state.clone());
    let body = login_body(&pool, "golden", AUDIENCE, Some(pid), None, now_secs());
    let (status, json) = post_json(app, "/auth/login", body).await;

    assert_eq!(
        status,
        StatusCode::OK,
        "valid timestamp login must succeed: {json:?}"
    );
    let payload = envelope_payload(&json);
    let token = payload["token"].as_str().expect("token in response");

    let claims = state
        .identity()
        .as_ref()
        .unwrap()
        .verify_token(token, AUDIENCE, now_secs())
        .expect("issued token must verify as a genuine bearer token");
    assert_eq!(
        claims.pg().to_string(),
        pid,
        "token must bind the logged-in principal"
    );
}

/// Challenge flow: fetch a challenge, sign it, receive a valid token.
#[tokio::test]
async fn login_challenge_flow_issues_valid_token() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let pid =
        bootstrap_active_labelled(build_router(state.clone()), &pool, "golden", "key_a").await;
    let pid = pid.as_str();
    let app = build_router(state.clone());

    let (cs, cj) = post_json(app.clone(), "/auth/challenge", String::new()).await;
    assert_eq!(cs, StatusCode::OK);
    let challenge = envelope_payload(&cj)["challenge"].clone();
    assert!(challenge.is_object(), "a signed challenge is issued");

    let body = login_body(
        &pool,
        "golden",
        AUDIENCE,
        Some(pid),
        Some(&challenge),
        now_secs(),
    );
    let (status, json) = post_json(app, "/auth/login", body).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "valid challenge login must succeed: {json:?}"
    );
    let payload = envelope_payload(&json);
    assert!(
        payload["token"].as_str().is_some(),
        "a token must be issued"
    );
}

// ========================================================================
// Permissions: a service's policy and a route that requires one
// ========================================================================

/// The test service: it grants `notes:write` to one key only.
struct NotesPolicy {
    writer: coz::Thumbprint,
}

impl cyphr_server::auth::policy::LoginPolicy for NotesPolicy {
    fn perms(&self, _pg: &cyphr::PrincipalGenesis, login_key: &coz::Thumbprint) -> Vec<String> {
        if *login_key == self.writer {
            vec!["notes:write".to_string()]
        } else {
            Vec::new()
        }
    }
}

/// The service's one protected route.
async fn save_note(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<&'static str, cyphr_server::error::AppError> {
    let perm = cyphr_server::auth::token::Permission::new("notes:write").expect("a permission");
    cyphr_server::auth::middleware::require(&state, &headers, None, &perm).await?;
    Ok("saved")
}

/// An integrating service supplies its own permissions and protects its
/// own route with them: no token is refused, a token whose login the
/// policy did not grant the permission is forbidden, and a token it did is
/// served. The permission names are the service's alone.
#[tokio::test]
async fn a_service_policy_grants_and_its_route_requires_a_permission() {
    let pool = test_fixtures::Pool::load_default();
    let writer = Kp::of(&pool, "golden").tmb;
    let state = Arc::new(login_app_state().with_login_policy(Arc::new(NotesPolicy { writer })));
    let pid =
        bootstrap_active_labelled(build_router(state.clone()), &pool, "golden", "key_a").await;
    let app = build_router(state.clone()).merge(
        axum::Router::new()
            .route("/notes", axum::routing::post(save_note))
            .with_state(state.clone()),
    );

    let token_for = |signer: &'static str| {
        let app = app.clone();
        let body = login_body(&pool, signer, AUDIENCE, Some(&pid), None, now_secs());
        async move {
            let (status, json) = post_json(app, "/auth/login", body).await;
            assert_eq!(status, StatusCode::OK, "login must succeed: {json:?}");
            envelope_payload(&json)["token"]
                .as_str()
                .unwrap()
                .to_string()
        }
    };
    let save = |token: Option<String>| {
        let app = app.clone();
        async move {
            let mut req = Request::builder().method("POST").uri("/notes");
            if let Some(t) = token {
                req = req.header("authorization", format!("Bearer {t}"));
            }
            app.oneshot(req.body(Body::empty()).unwrap())
                .await
                .unwrap()
                .status()
        }
    };

    assert_eq!(save(None).await, StatusCode::UNAUTHORIZED);
    assert_eq!(
        save(Some(token_for("key_a").await)).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(save(Some(token_for("golden").await)).await, StatusCode::OK);
}

/// A challenge signed by another issuer is refused, though it is for this
/// audience, fresh, and answered by a valid login: the server accepts only
/// challenges it signed itself.
#[tokio::test]
async fn login_refuses_a_challenge_another_issuer_signed() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let pid =
        bootstrap_active_labelled(build_router(state.clone()), &pool, "golden", "key_a").await;
    let other = coz::Alg::Ed25519.generate_keypair();
    let other = cyphr::signer::SoftwareSigner::new(
        other.alg.name(),
        &other.prv_bytes,
        &other.pub_bytes,
        &other.thumbprint,
    );
    let foreign = serde_json::to_value(
        cyphr_net::login::issue_challenge(&other, AUDIENCE, now_secs()).expect("issues"),
    )
    .expect("json");

    let body = login_body(
        &pool,
        "golden",
        AUDIENCE,
        Some(&pid),
        Some(&foreign),
        now_secs(),
    );
    let (status, json) = post_json(build_router(state), "/auth/login", body).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a challenge another issuer signed must be refused: {json:?}"
    );
}

// ========================================================================
// Replay defenses
// ========================================================================

/// A consumed challenge cannot be replayed.
// @docket: signon-replay-bound :: scripts/docket-run signon-replay-bound
#[tokio::test]
async fn login_rejects_replayed_challenge() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let pid =
        bootstrap_active_labelled(build_router(state.clone()), &pool, "golden", "key_a").await;
    let pid = pid.as_str();
    let app = build_router(state.clone());

    let (_, cj) = post_json(app.clone(), "/auth/challenge", String::new()).await;
    let challenge = envelope_payload(&cj)["challenge"].clone();
    let body = login_body(
        &pool,
        "golden",
        AUDIENCE,
        Some(pid),
        Some(&challenge),
        now_secs(),
    );

    let (first, _) = post_json(app.clone(), "/auth/login", body.clone()).await;
    assert_eq!(first, StatusCode::OK, "first use of the challenge succeeds");

    let (second, _) = post_json(app, "/auth/login", body).await;
    assert_eq!(
        second,
        StatusCode::UNAUTHORIZED,
        "a replayed challenge must be rejected"
    );
}

/// A timestamp far outside the acceptance window is rejected.
#[tokio::test]
async fn login_rejects_out_of_window_timestamp() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let pid =
        bootstrap_active_labelled(build_router(state.clone()), &pool, "golden", "key_a").await;
    let pid = pid.as_str();
    let app = build_router(state);

    let stale = now_secs() - 3600;
    let body = login_body(&pool, "golden", AUDIENCE, Some(pid), None, stale);
    let (status, _) = post_json(app, "/auth/login", body).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "an out-of-window timestamp must be rejected"
    );
}

// ========================================================================
// Audience binding
// ========================================================================

/// A login for a different audience (the relay attack) is rejected.
// @docket: signon-audience-binding :: scripts/docket-run signon-audience-binding
#[tokio::test]
async fn login_rejects_mismatched_audience() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let pid =
        bootstrap_active_labelled(build_router(state.clone()), &pool, "golden", "key_a").await;
    let pid = pid.as_str();
    let app = build_router(state);

    let body = login_body(&pool, "golden", "evil.example", Some(pid), None, now_secs());
    let (_status, json) = post_json(app, "/auth/login", body).await;
    let err = json["payload"]["error"]
        .as_str()
        .or_else(|| json["error"].as_str())
        .unwrap_or("");
    assert!(
        err.contains("audience"),
        "the rejection must be a distinct audience error, not a generic one: {json:?}"
    );
}

/// A login naming no audience at all is rejected distinctly.
#[tokio::test]
async fn login_rejects_missing_audience() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let pid =
        bootstrap_active_labelled(build_router(state.clone()), &pool, "golden", "key_a").await;
    let pid = pid.as_str();
    let app = build_router(state);

    let body = login_body(&pool, "golden", "", Some(pid), None, now_secs());
    let (status, json) = post_json(app, "/auth/login", body).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a login naming no audience is a malformed request, not a failed authentication: {json:?}"
    );
    let err = json["payload"]["error"]
        .as_str()
        .or_else(|| json["error"].as_str())
        .unwrap_or("");
    assert!(
        err.contains("audience"),
        "the rejection must name the audience gap: {json:?}"
    );
}

// ========================================================================
// Principal binding
// ========================================================================

/// The claimed principal must be named.
#[tokio::test]
async fn login_rejects_missing_principal_claim() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    bootstrap_active_labelled(build_router(state.clone()), &pool, "golden", "key_a").await;
    let app = build_router(state);

    let body = login_body(&pool, "golden", AUDIENCE, None, None, now_secs());
    let (status, json) = post_json(app, "/auth/login", body).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a login without a claimed principal is a malformed request: {json:?}"
    );
    let err = json["payload"]["error"].as_str().unwrap_or_default();
    assert!(
        err.contains("missing required field"),
        "the refusal must name the missing field: {json:?}"
    );
}

/// A signed statement whose `typ` is no login request is a malformed login
/// (400, `NotALogin`), not a failed authentication: the same class as a
/// login naming no audience or no principal. The login-shaped but wrong
/// audience stays a 401 (`AudienceMismatch`), pinned by
/// `login_rejects_mismatched_audience`.
#[tokio::test]
async fn login_of_another_typ_is_a_malformed_request() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let pid =
        bootstrap_active_labelled(build_router(state.clone()), &pool, "golden", "key_a").await;
    let typ = format!("{AUDIENCE}/user/login/request/delete");
    let body = login_body_typ(&pool, "golden", &typ, &pid, None, now_secs());
    let (status, json) = post_json(build_router(state), "/auth/login", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json:?}");
    let err = json["payload"]["error"].as_str().unwrap_or_default();
    assert!(
        err.contains("not a login request"),
        "the refusal must say the typ is no login: {json:?}"
    );
}

/// The key-sharing ambiguity: the same key+signature is accepted for the
/// principal it is active in, but rejected for a different claimed principal
/// that does not have it -- the server never infers the principal from the
/// thumbprint.
// @docket: signon-claimed-principal :: scripts/docket-run signon-claimed-principal
#[tokio::test]
async fn login_binds_key_to_claimed_principal_not_thumbprint() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();

    // P_other genuinely has key_a active; P_claimed (alice + key_b) does not.
    // Distinct genesis keys, because a principal's id is derived from its
    // genesis.
    let other =
        bootstrap_active_labelled(build_router(state.clone()), &pool, "golden", "key_a").await;
    let claimed =
        bootstrap_active_labelled(build_router(state.clone()), &pool, "alice", "key_b").await;
    let (other, claimed) = (other.as_str(), claimed.as_str());

    // key_a claiming P_other: accepted (key_a is active there).
    let ok_body = login_body(&pool, "key_a", AUDIENCE, Some(other), None, now_secs());
    let (ok_status, _) = post_json(build_router(state.clone()), "/auth/login", ok_body).await;
    assert_eq!(
        ok_status,
        StatusCode::OK,
        "key_a is active in P_other, so login there succeeds"
    );

    // The same key_a signature claiming P_claimed: rejected -- key_a is not
    // an active key of the claimed principal, even though it is a valid
    // active key of another principal.
    let bad_body = login_body(&pool, "key_a", AUDIENCE, Some(claimed), None, now_secs());
    let (bad_status, _) = post_json(build_router(state), "/auth/login", bad_body).await;
    assert_eq!(
        bad_status,
        StatusCode::UNAUTHORIZED,
        "key_a is not active in the claimed principal, so this login must reject"
    );
}

// ========================================================================
// Signature
// ========================================================================

/// A tampered signed payload (pr unchanged so the principal still loads, but
/// the signature no longer matches) is rejected.
#[tokio::test]
async fn login_rejects_invalid_signature() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let pid =
        bootstrap_active_labelled(build_router(state.clone()), &pool, "golden", "key_a").await;
    let pid = pid.as_str();
    let app = build_router(state);

    let body = login_body(&pool, "golden", AUDIENCE, Some(pid), None, now_secs());
    // Corrupt the detached signature without touching the payload.
    let mut value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let sig = value["sig"].as_str().unwrap();
    let mut sig_bytes = Base64UrlUnpadded::decode_vec(sig).unwrap();
    sig_bytes[0] ^= 0x01;
    value["sig"] = serde_json::Value::String(Base64UrlUnpadded::encode_string(&sig_bytes));
    let tampered = serde_json::to_string(&value).unwrap();

    let (status, _) = post_json(app, "/auth/login", tampered).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "an invalid signature must be rejected"
    );
}

// ========================================================================
// Malformed bodies
// ========================================================================

/// A login (or push) body with a wrong-typed field is refused 400 and the
/// refusal does not echo the field's value: serde's and axum's own texts
/// quote it. Covers the handler's body parse, the payload schema parse and
/// the shared JSON extractor. Turns red if any of the three reflects it.
#[tokio::test]
async fn malformed_login_bodies_do_not_echo_values() {
    let app = build_router(login_state());
    for (path, body) in [
        ("/auth/login", r#"{"pay":{},"sig":424242424242}"#),
        (
            "/auth/login",
            r#"{"pay":{"tmb":424242424242},"sig":"AAAA"}"#,
        ),
        ("/push", r#"{"principal_id":424242424242}"#),
    ] {
        let (status, reply) = post_json(app.clone(), path, body.to_string()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path} {body}: {reply:?}");
        assert!(
            !reply.to_string().contains("424242424242"),
            "{path} echoed the value: {reply:?}"
        );
    }
}

// ========================================================================
// Unknown principal
// ========================================================================

/// Login for a principal the server has never seen is rejected with the same
/// 401 status as any other auth failure. The response body's message text
/// does currently differ by cause (unknown vs. known-but-inactive key) --
/// this test only asserts on status code, not message equality, and does not
/// claim the message text is generic; whether existence-disclosure across the
/// public route surface needs closing is open.
#[tokio::test]
async fn login_rejects_unknown_principal() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let app = build_router(state);

    let body = login_body(
        &pool,
        "golden",
        AUDIENCE,
        Some(&unknown_id()),
        None,
        now_secs(),
    );
    let (status, _) = post_json(app, "/auth/login", body).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "login for an unknown principal must reject"
    );
}

// ========================================================================
// Lifecycle gate (real states via real transactions)
// ========================================================================

/// Login against a genuinely Frozen principal is rejected.
///
/// The principal is frozen by submitting a real `freeze/create` transaction
/// through the full storage path, then reconstructed by the login handler
/// from durable state -- its lifecycle state is asserted Frozen before the
/// login attempt, so the 401 is the lifecycle gate firing, not an incidental
/// failure.
#[tokio::test]
async fn login_rejects_frozen_principal() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let pg = bootstrap_lifecycle(&state, "freeze_create_transitions_to_frozen").await;
    let pid = pg.to_string();
    let pid = pid.as_str();

    // The reconstructed principal is genuinely Frozen (real state, real path).
    let genesis = state
        .engine
        .resolve_genesis(&pg, &[])
        .await
        .expect("resolve genesis");
    let principal = state
        .engine
        .load_principal(&pg, genesis)
        .await
        .expect("load principal");
    assert_eq!(
        principal.lifecycle_state(),
        cyphr::lifecycle::LifecycleState::Frozen,
        "the bootstrapped principal must be genuinely Frozen via the real transaction path"
    );

    let app = build_router(state);
    let body = login_body(&pool, "golden", AUDIENCE, Some(pid), None, now_secs());
    let (status, _) = post_json(app, "/auth/login", body).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "login against a Frozen principal must reject"
    );
}

/// Login against a genuinely Deleted principal is rejected.
///
/// Built the same way via a real `principal/delete` transaction, with the
/// reconstructed lifecycle state asserted Deleted before the login attempt.
#[tokio::test]
async fn login_rejects_deleted_principal() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let pg = bootstrap_lifecycle(&state, "principal_delete_transitions_to_deleted").await;
    let pid = pg.to_string();
    let pid = pid.as_str();

    let genesis = state
        .engine
        .resolve_genesis(&pg, &[])
        .await
        .expect("resolve genesis");
    let principal = state
        .engine
        .load_principal(&pg, genesis)
        .await
        .expect("load principal");
    assert_eq!(
        principal.lifecycle_state(),
        cyphr::lifecycle::LifecycleState::Deleted,
        "the bootstrapped principal must be genuinely Deleted via the real transaction path"
    );

    let app = build_router(state);
    let body = login_body(&pool, "golden", AUDIENCE, Some(pid), None, now_secs());
    let (status, _) = post_json(app, "/auth/login", body).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "login against a Deleted principal must reject"
    );
}

// ========================================================================
// Revoked key (distinct from a key unknown to the claimed principal: this
// key WAS active in this exact principal and was genuinely revoked from it)
// ========================================================================

/// Login with a key that was genuinely revoked *from the claimed principal*
/// is rejected -- distinct from `login_binds_key_to_claimed_principal_not_thumbprint`,
/// which tests a key active in a *different* principal. The principal here
/// keeps one other active key (`golden`, so it stays Active, not Dead),
/// built via a real implicit genesis, a real `key/create` for `key_a`, and
/// a real, separately-signed `key/revoke` self-revoking `key_a` -- all
/// through the full storage path.
// @docket: signon-key-active-in-principal :: scripts/docket-run signon-key-active-in-principal
#[tokio::test]
async fn login_rejects_key_revoked_in_claimed_principal() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let pid = bootstrap_active_then_revoke(&state, &pool, "golden", "key_a").await;
    let pg: cyphr::PrincipalGenesis = pid.parse().expect("labelled PG");
    let pid = pid.as_str();

    let genesis = state
        .engine
        .resolve_genesis(&pg, &[])
        .await
        .expect("resolve genesis");
    let principal = state
        .engine
        .load_principal(&pg, genesis)
        .await
        .expect("load principal");
    assert!(
        !principal.is_key_active(&pool.get("key_a").unwrap().compute_tmb().unwrap()),
        "key_a must be genuinely revoked (not merely absent) in the bootstrapped principal"
    );

    let app = build_router(state);
    // key_a is the key that was revoked; golden remains active.
    let body = login_body(&pool, "key_a", AUDIENCE, Some(pid), None, now_secs());
    let (status, json) = post_json(app, "/auth/login", body).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a key genuinely revoked from the claimed principal must be rejected: {json:?}"
    );
}

/// `signer` creates `new_key` on `principal` and returns the commit's push
/// body under `id`.
async fn create_key_push(
    principal: &mut cyphr::Principal,
    pool: &test_fixtures::Pool,
    signer_name: &str,
    new_key: &str,
    now: i64,
    id: &cyphr::PrincipalGenesis,
) -> String {
    let signer = Kp::of(pool, signer_name);
    let new = pool
        .get(new_key)
        .expect("new key in pool")
        .key()
        .expect("key");
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": signer.alg,
        "id": new.tmb().to_b64(),
        "now": now,
        "tmb": signer.tmb.to_b64(),
        "typ": "cyphr.me/cyphr/key/create",
    }))
    .expect("pay");
    let prv = signer.prv();
    let (sig, cad) = test_fixtures::sign_unchecked(&signer.alg, prv, &pay).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &signer.alg).expect("czd");
    let mut scope = principal.begin_commit();
    scope
        .verify_and_apply(&pay, &sig, czd, Some(new))
        .expect("key/create applies");
    scope
        .finalize_with_software(&signer.signer(), now, "cyphr.me")
        .await
        .expect("finalize");
    let bundle = test_fixtures::bundle::last_commit_bundle(principal).expect("bundle");
    push_body(id, &bundle)
}

/// Push the genesis of a fresh principal (`golden` + `eve_ed25519`) and
/// return its id with the genesis-state principal to fork from.
async fn push_genesis(
    state: &Arc<AppState>,
    pool: &test_fixtures::Pool,
) -> (cyphr::PrincipalGenesis, cyphr::Principal) {
    let app = build_router(state.clone());
    let key = |name: &str| Kp::of(pool, name).key();
    let mut shared = cyphr::Principal::implicit(key("golden"))
        .await
        .expect("genesis");
    let genesis = test_fixtures::bundle::genesis_bundle(
        &mut shared,
        &Kp::of(pool, "golden"),
        &[key("eve_ed25519")],
        1_700_000_000,
    )
    .await
    .expect("genesis commit");
    let id = test_fixtures::bundle::genesis_id(&genesis).expect("PG");
    let (status, _) = post_json(app, "/push", push_body(&id, &genesis)).await;
    assert_eq!(status, StatusCode::CREATED, "genesis");
    (id, shared)
}

/// Drive the principal `shared` (pushed as `id`) into Error by a fork, two
/// commits on each branch, through the real push path.
async fn fork_into_error_from(
    state: &Arc<AppState>,
    pool: &test_fixtures::Pool,
    id: &cyphr::PrincipalGenesis,
    shared: &cyphr::Principal,
) {
    let app = build_router(state.clone());
    let (golden, eve) = ("golden", "eve_ed25519");
    // Branch A is golden's, branch B is eve's; each gets two commits.
    let mut a = shared.fork().await.expect("fork");
    let mut b = shared.fork().await.expect("fork");
    let a1 = create_key_push(&mut a, pool, golden, "key_a", 1_700_000_003, id).await;
    let b1 = create_key_push(&mut b, pool, eve, "key_b", 1_700_000_004, id).await;
    let b2 = create_key_push(&mut b, pool, eve, "carol", 1_700_000_005, id).await;
    let a2 = create_key_push(&mut a, pool, golden, "bob", 1_700_000_006, id).await;
    let mut statuses = Vec::new();
    for body in [a1, b1, b2, a2] {
        statuses.push(post_json(app.clone(), "/push", body).await.0);
    }
    assert_eq!(
        statuses,
        [
            StatusCode::CREATED,
            StatusCode::CONFLICT,
            StatusCode::CREATED,
            StatusCode::CONFLICT
        ],
        "A, B (rival), B2 (resolves for B), A2 (rival)"
    );
}

/// A fresh principal in Error by a fork.
async fn fork_into_error(
    state: &Arc<AppState>,
    pool: &test_fixtures::Pool,
) -> cyphr::PrincipalGenesis {
    let (id, shared) = push_genesis(state, pool).await;
    fork_into_error_from(state, pool, &id, &shared).await;
    id
}

/// Backs SPEC 17.2 ("Principal lifecycle state is Active (reject Frozen,
/// Deleted, Errored, etc.)"): a principal in Error by a fork, two commits
/// on each branch, one branch per genesis key, refuses a login by either
/// key. Turns red if login consults only the lifecycle base state, which
/// stays Active under a fork. End to end: yes.
#[tokio::test]
async fn login_rejects_errored_principal() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let app = build_router(state.clone());
    let (golden, eve) = ("golden", "eve_ed25519");
    let id = fork_into_error(&state, &pool).await;
    let claimed = id.to_string();
    assert!(
        state.engine.is_errored(&id).await.expect("verdict"),
        "both branches extended: Error"
    );

    for signer in [golden, eve] {
        let body = login_body(&pool, signer, AUDIENCE, Some(&claimed), None, now_secs());
        let (status, json) = post_json(app.clone(), "/auth/login", body).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{signer}: an Errored principal must refuse login: {json:?}"
        );
    }
}

// ========================================================================
// A session ends when its principal leaves Active
// ========================================================================

/// A bearer token a real login would have earned for `golden` on `pg`.
fn golden_session_token(state: &AppState, pg: &cyphr::PrincipalGenesis) -> String {
    let pool = test_fixtures::Pool::load_default();
    let tmb = Kp::of(&pool, "golden").key().tmb_tagged().expect("tmb");
    common::issue_token(
        state.identity().expect("keyed state"),
        pg,
        AUDIENCE,
        &tmb,
        &[],
        now_secs(),
        600,
    )
}

/// The `/auth/session` refusal of `token`: its status and error text.
async fn session_refusal(state: &Arc<AppState>, token: &str) -> (StatusCode, String) {
    let (status, json) = post_json(
        build_router(state.clone()),
        "/auth/session",
        token.to_owned(),
    )
    .await;
    let error = json["payload"]["error"]
        .as_str()
        .or_else(|| json["error"].as_str())
        .unwrap_or_default()
        .to_owned();
    (status, error)
}

/// Backs SPEC 17.2 (login rejects an Errored principal) and SPEC 15.5
/// Error ("no new transactions or actions are processed"): a session opened
/// before the principal forked into Error is refused afterwards, on
/// `/auth/session` and as the token of a push, as `PrincipalNotActive`
/// (401). Turns red while `check_session_key` consults only the lifecycle
/// base state, which stays Active under a fork.
#[tokio::test]
async fn a_session_ends_when_its_principal_is_errored() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let (pg, shared) = push_genesis(&state, &pool).await;
    let token = golden_session_token(&state, &pg);
    let (status, error) = session_refusal(&state, &token).await;
    assert_eq!(status, StatusCode::OK, "control, Active: {error}");

    fork_into_error_from(&state, &pool, &pg, &shared).await;
    assert!(
        state.engine.is_errored(&pg).await.expect("verdict"),
        "the fork must have put the principal in Error"
    );
    let (status, error) = session_refusal(&state, &token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{error}");
    assert!(
        error.contains("not in an active lifecycle state"),
        "must be PrincipalNotActive: {error}"
    );

    let mut p = cyphr::Principal::implicit(Kp::of(&pool, "golden").key())
        .await
        .expect("genesis");
    let again =
        test_fixtures::bundle::genesis_bundle(&mut p, &Kp::of(&pool, "golden"), &[], 1_700_000_000)
            .await
            .expect("genesis commit");
    let mut body: serde_json::Value =
        serde_json::from_str(&push_body(&pg, &again)).expect("push body");
    body["token"] = token.into();
    let (status, json) = post_json(build_router(state), "/push", body.to_string()).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "token-gated push: {json:?}"
    );
}

/// Control for the above, same rule for the states `require_active` already
/// covers: a session of a Frozen or Deleted principal is refused with 401.
#[tokio::test]
async fn a_session_ends_when_its_principal_is_frozen_or_deleted() {
    for fixture in [
        "freeze_create_transitions_to_frozen",
        "principal_delete_transitions_to_deleted",
    ] {
        let state = login_state();
        let pg = bootstrap_lifecycle(&state, fixture).await;
        let token = golden_session_token(&state, &pg);
        let (status, error) = session_refusal(&state, &token).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{fixture}: {error}");
        assert!(
            error.contains("bearer token rejected"),
            "{fixture}: refused as a session, not by accident: {error}"
        );
    }
}

// ========================================================================
// Sign-on hardening (SO1)
// ========================================================================

/// Backs: one principal has one token subject. Two logins by the same
/// principal, one per flow (timestamp and challenge), both claiming its
/// labelled id, mint tokens naming the same subject. Turns red if either
/// flow's `parsed.pg` reaches `issue_login_token` in another form, giving a
/// relying party two account rows for one identity. End to end: yes.
#[tokio::test]
async fn token_subject_is_one_whatever_flow_logged_in() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let id = bootstrap_active_labelled(build_router(state.clone()), &pool, "golden", "key_a").await;

    let (_, cj) = post_json(
        build_router(state.clone()),
        "/auth/challenge",
        String::new(),
    )
    .await;
    let challenge = envelope_payload(&cj)["challenge"].clone();

    let mut subjects = Vec::new();
    for challenge in [None, Some(&challenge)] {
        let body = login_body(&pool, "golden", AUDIENCE, Some(&id), challenge, now_secs());
        let (status, json) = post_json(build_router(state.clone()), "/auth/login", body).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "login must succeed (challenge: {}): {json:?}",
            challenge.is_some()
        );
        let token = envelope_payload(&json)["token"].as_str().expect("token");
        let claims = state
            .identity()
            .as_ref()
            .unwrap()
            .verify_token(token, AUDIENCE, now_secs())
            .expect("issued token verifies");
        subjects.push(claims.pg().clone());
    }
    assert_eq!(
        subjects[0], subjects[1],
        "two logins of one principal produced two token subjects"
    );
    assert_eq!(
        subjects[0].to_string(),
        id,
        "the subject is the labelled id"
    );
}

/// Backs: signon-honest-refusal. A server that holds a signing key but no
/// audience cannot complete any login (login answers "not configured"), so
/// it must not hand out a challenge a login can never redeem, and must
/// refuse both steps alike. Turns red if: `challenge` checks the identity
/// only and issues a nonce (200) while `login` refuses. A no-op that makes
/// challenge fail with a different status/body than login still fails the
/// equality. End to end: yes.
#[tokio::test]
async fn login_and_challenge_refuse_alike_without_audience() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let key_path = temp_dir.path().join("signing-key.json");
    let kp = coz::Alg::Ed25519.generate_keypair();
    let key_file = serde_json::json!({
        "alg": kp.alg.name(),
        "pub_key": Base64UrlUnpadded::encode_string(&kp.pub_bytes),
        "v": 1,
        "prv_key": Base64UrlUnpadded::encode_string(&kp.prv_bytes),
    });
    std::fs::write(&key_path, serde_json::to_vec(&key_file).unwrap()).unwrap();
    let config = ServerConfig {
        data_dir: temp_dir.path().join("data"),
        signing_key_path: Some(key_path),
        audience: None,
        ..Default::default()
    };
    std::mem::forget(temp_dir);
    let state = Arc::new(common::app_state(config).expect("open audience-less AppState"));

    let pool = test_fixtures::Pool::load_default();
    let body = login_body(
        &pool,
        "golden",
        AUDIENCE,
        Some(&unknown_id()),
        None,
        now_secs(),
    );
    let (login_status, login_json) =
        post_json(build_router(state.clone()), "/auth/login", body).await;
    let (challenge_status, challenge_json) =
        post_json(build_router(state), "/auth/challenge", String::new()).await;

    assert!(
        !login_status.is_success(),
        "premise: a server with no audience cannot log anyone in: {login_json:?}"
    );
    assert_eq!(
        challenge_status, login_status,
        "challenge must refuse with login's status: {challenge_json:?}"
    );
    // The two answers are built a moment apart and each carries its own
    // `now`, so they are compared without it.
    let alike = |mut body: serde_json::Value| {
        body["payload"]
            .as_object_mut()
            .expect("payload object")
            .remove("now");
        body
    };
    assert_eq!(
        alike(challenge_json),
        alike(login_json),
        "challenge must refuse with login's body"
    );
}

/// Backs: signon-replay-bound (window arm), future side. A timestamp as far
/// ahead of server time as the stale one is behind is refused too: the
/// window is two-sided. Turns red if: the bound is one-sided (only
/// `server - client` is checked), letting a pre-dated signature live for
/// hours. Characterization (green today); the existing stale-timestamp test
/// covers only the past side. End to end: yes.
#[tokio::test]
async fn login_rejects_future_dated_timestamp() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let pid =
        bootstrap_active_labelled(build_router(state.clone()), &pool, "golden", "key_a").await;
    let app = build_router(state);

    let future = now_secs() + 3600;
    let body = login_body(&pool, "golden", AUDIENCE, Some(&pid), None, future);
    let (status, _) = post_json(app, "/auth/login", body).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a future-dated timestamp outside the window must be rejected"
    );
}

// ========================================================================
// Sign-on typ and role separation (SPEC 17.2: both flows share one typ,
// `<audience>/user/login/request/create`; the challenge field tells them apart)
// ========================================================================

/// Sign a login-shaped payload under an arbitrary `typ`, so tests can vary
/// exactly the field the exact-match rule judges.
fn login_body_typ(
    pool: &test_fixtures::Pool,
    signer_name: &str,
    typ: &str,
    pr: &str,
    challenge: Option<&serde_json::Value>,
    now: i64,
) -> String {
    let signer = Kp::of(pool, signer_name);
    let prv = signer.prv();

    let mut pay = coz::Pay::new();
    pay.alg = Some(signer.alg.clone());
    pay.now = Some(now);
    pay.tmb = Some(signer.tmb.clone());
    pay.typ = Some(typ.to_string());
    pay.extra
        .insert("pg".to_string(), serde_json::Value::String(pr.into()));
    if let Some(c) = challenge {
        pay.extra
            .insert("challenge".to_string(), c["pay"]["nonce"].clone());
    }
    let pay_bytes = serde_json::to_vec(&pay).unwrap();
    let (sig, _cad) = test_fixtures::sign_unchecked(&signer.alg, prv, &pay_bytes).expect("sign");
    serde_json::to_string(&cyphr_server_login_request(
        coz::CozJson {
            pay: serde_json::to_value(&pay).unwrap(),
            sig,
        },
        challenge,
    ))
    .unwrap()
}

/// Backs: a sign-on statement is accepted only under exactly the typ it was
/// signed for, `<server audience>/user/login/request/create`. Turns red if the typ
/// match loosens to a prefix/suffix/contains test: a foreign audience, a
/// trailing segment, a leading segment, or no audience then yields a token.
/// The control (exact typ accepted) stops a reject-everything no-op.
/// Characterization (green). End to end: yes.
#[tokio::test]
async fn login_typ_is_matched_exactly() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let pid =
        bootstrap_active_labelled(build_router(state.clone()), &pool, "golden", "key_a").await;

    let exact = format!("{AUDIENCE}/user/login/request/create");
    let (status, json) = post_json(
        build_router(state.clone()),
        "/auth/login",
        login_body_typ(&pool, "golden", &exact, &pid, None, now_secs()),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "control: exact typ accepted: {json:?}"
    );

    for typ in [
        "evil.example/user/login/request/create".to_string(),
        format!("{AUDIENCE}/user/login/request/create/extra"),
        format!("sub/{AUDIENCE}/user/login/request/create"),
        "/user/login/request/create".to_string(),
        format!("{AUDIENCE}/user/login/request/delete"),
    ] {
        let (status, json) = post_json(
            build_router(state.clone()),
            "/auth/login",
            login_body_typ(&pool, "golden", &typ, &pid, None, now_secs()),
        )
        .await;
        assert!(
            !status.is_success() && json["payload"]["token"].is_null(),
            "typ {typ:?} must not be accepted as this server's login: {status} {json:?}"
        );
    }
}

/// Backs: a statement carrying a challenge is accepted only through
/// challenge-response, once. Turns red if a challenge-bearing statement can
/// be re-presented (a consumed challenge, or one this server never issued)
/// and accepted as a timestamp login because its `now` is in the window.
/// Characterization (green; the flow is chosen by the challenge field's
/// presence). End to end: yes.
#[tokio::test]
async fn cross_flow_challenge_statement_never_passes_as_timestamp() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let pid =
        bootstrap_active_labelled(build_router(state.clone()), &pool, "golden", "key_a").await;
    let typ = format!("{AUDIENCE}/user/login/request/create");

    let (_, cj) = post_json(
        build_router(state.clone()),
        "/auth/challenge",
        String::new(),
    )
    .await;
    let challenge = envelope_payload(&cj)["challenge"].clone();
    let body = login_body_typ(&pool, "golden", &typ, &pid, Some(&challenge), now_secs());

    let (first, _) = post_json(build_router(state.clone()), "/auth/login", body.clone()).await;
    assert_eq!(
        first,
        StatusCode::OK,
        "control: challenge flow succeeds once"
    );
    let (replay, json) = post_json(build_router(state.clone()), "/auth/login", body).await;
    assert_eq!(
        replay,
        StatusCode::UNAUTHORIZED,
        "a consumed challenge statement, in-window, must not pass as a timestamp login: {json:?}"
    );

    let forged = login_body_typ(
        &pool,
        "golden",
        &typ,
        &pid,
        Some(&serde_json::json!({"pay": {"nonce": "never-issued"}, "sig": ""})),
        now_secs(),
    );
    let (status, json) = post_json(build_router(state), "/auth/login", forged).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a timestamp login carrying an unissued challenge must be refused: {json:?}"
    );
}

/// Backs: role separation for the roles that exist in code today (bearer
/// token, naked revoke; the transport binding and pairing have no code yet
/// and are not testable). A statement signed in another role is never a
/// login, and a login is never accepted in another role. Turns red if
/// `/auth/login` accepts a `key/revoke` statement or a server-minted bearer
/// token, or `/revoke` accepts a login (the key then dies). Characterization
/// (green). End to end: yes.
#[tokio::test]
async fn login_role_is_not_interchangeable_with_other_statements() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let pid =
        bootstrap_active_labelled(build_router(state.clone()), &pool, "golden", "key_a").await;
    let login_typ = format!("{AUDIENCE}/user/login/request/create");

    // Other roles presented as a login.
    let revoke_as_login = login_body_typ(
        &pool,
        "golden",
        "cyphr.me/cyphr/key/revoke",
        &pid,
        None,
        now_secs(),
    );
    let (status, json) =
        post_json(build_router(state.clone()), "/auth/login", revoke_as_login).await;
    assert!(
        !status.is_success() && json["payload"]["token"].is_null(),
        "a key/revoke statement must not be accepted as a login: {status} {json:?}"
    );
    let token = common::issue_token(
        state.identity().unwrap(),
        &pid.parse().expect("labelled PG"),
        AUDIENCE,
        &pool
            .get("golden")
            .unwrap()
            .key()
            .unwrap()
            .tmb_tagged()
            .unwrap(),
        &["read"],
        now_secs(),
        300,
    );
    let (status, json) = post_json(build_router(state.clone()), "/auth/login", token).await;
    assert!(
        !status.is_success() && json["payload"]["token"].is_null(),
        "a bearer token must not be accepted as a login: {status} {json:?}"
    );

    // A login presented as a naked revoke (with the key disclosed so only
    // the typ can stop it).
    let golden = Kp::of(&pool, "golden");
    let mut login: serde_json::Value = serde_json::from_str(&login_body_typ(
        &pool,
        "golden",
        &login_typ,
        &pid,
        None,
        now_secs(),
    ))
    .unwrap();
    login["pay"]["rvk"] = serde_json::json!(now_secs());
    login.as_object_mut().unwrap().insert(
        "key".to_string(),
        serde_json::json!({ "alg": golden.alg, "pub": b64(&golden.pubb) }),
    );
    let (status, json) = post_json(build_router(state.clone()), "/revoke", login.to_string()).await;
    assert!(
        !status.is_success(),
        "a login must not act as a naked revoke: {status} {json:?}"
    );

    // Control: the key is still alive and the login role still works.
    let (status, json) = post_json(
        build_router(state),
        "/auth/login",
        login_body_typ(&pool, "golden", &login_typ, &pid, None, now_secs()),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the golden key must not be dead: {json:?}"
    );
}

// ========================================================================
// Principal-id spelling at the login edge
// ========================================================================

/// The label a bare digest was printed under, read off its width here in
/// the test only (the code under test must never do this).
fn labelled(genesis: &str, bare: &str) -> String {
    let hash = match bare.len() {
        43 => "SHA-256",
        64 => "SHA-384",
        86 => "SHA-512",
        n => panic!("{genesis}: unexpected digest length {n}"),
    };
    format!("{hash}:{bare}")
}

/// Over the pool's principals (each a different genesis key, so a different
/// digest): a login claiming its principal by the labelled `ALG:digest` is
/// accepted, and the token subject is that same labelled id, which parses
/// and prints back unchanged.
///
/// End to end: yes.
#[tokio::test]
async fn login_claims_the_labelled_id_and_the_subject_is_that_id() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    for (genesis, key) in [("golden", "key_a"), ("alice", "key_b")] {
        let bare =
            bootstrap_active_with_key(build_router(state.clone()), &pool, genesis, key).await;
        let id = labelled(genesis, &bare);

        let ok = login_body(&pool, genesis, AUDIENCE, Some(&id), None, now_secs());
        let (status, json) = post_json(build_router(state.clone()), "/auth/login", ok).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "{genesis}: labelled login: {json:?}"
        );
        let token = envelope_payload(&json)["token"].as_str().expect("token");
        let claims = state
            .identity()
            .as_ref()
            .unwrap()
            .verify_token(token, AUDIENCE, now_secs())
            .expect("issued token verifies");
        let subject = claims.pg().to_string();
        let parsed: cyphr::PrincipalGenesis = subject
            .parse()
            .unwrap_or_else(|e| panic!("{genesis}: subject {subject:?} is not a labelled id: {e}"));
        assert_eq!(parsed.to_string(), subject, "{genesis}: Display round trip");
        assert_eq!(subject, id, "{genesis}: the subject is the id logged in");
    }
}

/// A login claiming the bare digest is refused, whatever the principal,
/// with an error that shows the labelled form; no token is issued and no
/// width is guessed.
///
/// End to end: yes.
#[tokio::test]
async fn login_refuses_a_bare_id_and_shows_the_labelled_form() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    for (genesis, key) in [("golden", "key_a"), ("alice", "key_b")] {
        let bare =
            bootstrap_active_with_key(build_router(state.clone()), &pool, genesis, key).await;
        let refused = login_body(&pool, genesis, AUDIENCE, Some(&bare), None, now_secs());
        let (status, json) = post_json(build_router(state.clone()), "/auth/login", refused).await;
        assert!(
            status.is_client_error(),
            "{genesis}: a bare claim must be refused, got {status}: {json:?}"
        );
        assert!(
            json.to_string().contains("unlabelled principal id"),
            "{genesis}: the refusal must show the labelled form: {json:?}"
        );
    }
}
