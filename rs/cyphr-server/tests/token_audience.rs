//! A bearer token names the app it was minted for (SPEC 17.4): the `aud`
//! claim is the audience the login signed, which the server has already
//! verified is its own. A token of another audience, or naming none, never
//! opens a session here.
//!
//! The server is configured with one audience; every token it mints names
//! it and every token it accepts must.
//!
//! Run: `cd rs && cargo test -p cyphr-server --test token_audience`

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::{envelope_payload, load_pool, post_json, push_body};
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_server::config::ServerConfig;
use cyphr_server::{AppState, build_router};

const AUDIENCE: &str = "cyphr.me";

fn wall_clock() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs() as i64
}

/// A keyed server serving logins for `AUDIENCE`, with `golden`'s principal
/// pushed; returns the state and the principal id.
async fn server_with_principal() -> (Arc<AppState>, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = common::write_signing_key(dir.path());
    let config = ServerConfig {
        data_dir: dir.path().join("data"),
        signing_key_path: Some(key_path),
        audience: Some(AUDIENCE.to_string()),
        ..Default::default()
    };
    std::mem::forget(dir);
    let state = Arc::new(common::app_state(config).expect("open AppState"));

    let pool = load_pool();
    let golden = pool.get("golden").expect("golden in pool");
    let mut principal = cyphr::Principal::implicit(golden.key().expect("pool key"))
        .await
        .expect("genesis");
    let blobs = test_fixtures::bundle::genesis_bundle(&mut principal, golden, &[], 1_700_000_000)
        .await
        .expect("genesis commit");
    let pg = test_fixtures::bundle::genesis_id(&blobs).expect("PG");
    let (status, _) = post_json(build_router(state.clone()), "/push", push_body(&pg, &blobs)).await;
    assert_eq!(status, StatusCode::CREATED, "genesis push");
    (state, pg.to_string())
}

/// A real challenge-flow login by `golden`; returns the issued token.
async fn real_login_token(state: &Arc<AppState>, pg: &str) -> String {
    let app = build_router(state.clone());
    let (status, doc) = post_json(app.clone(), "/auth/challenge", String::new()).await;
    assert_eq!(status, StatusCode::OK, "challenge issued: {doc:?}");
    let challenge = envelope_payload(&doc)["challenge"].clone();

    let pool = load_pool();
    let signer = pool.get("golden").expect("golden in pool");
    let prv = Base64UrlUnpadded::decode_vec(signer.prv.as_ref().expect("signer prv"))
        .expect("signer prv b64");
    let pub_key = Base64UrlUnpadded::decode_vec(&signer.pub_key).expect("signer pub b64");
    let mut pay = coz::Pay::new();
    pay.alg = Some(signer.alg.clone());
    pay.now = Some(wall_clock());
    pay.tmb = Some(signer.compute_tmb().expect("signer tmb"));
    pay.typ = Some(format!("{AUDIENCE}/user/login/request/create"));
    pay.extra.insert("pg".into(), pg.into());
    pay.extra
        .insert("challenge".into(), challenge["pay"]["nonce"].clone());
    let pay_bytes = serde_json::to_vec(&pay).expect("pay serializes");
    let (sig, _cad) = coz::sign_json(&pay_bytes, &signer.alg, &prv, &pub_key).expect("sign login");
    let body = serde_json::to_string(&cyphr_net::login::LoginRequest {
        coz: coz::CozJson {
            pay: serde_json::to_value(&pay).expect("pay value"),
            sig,
        },
        challenge: Some(serde_json::from_value(challenge).expect("challenge coz")),
    })
    .expect("request serializes");

    let (status, doc) = post_json(app, "/auth/login", body).await;
    assert_eq!(status, StatusCode::OK, "login succeeds: {doc:?}");
    envelope_payload(&doc)["token"]
        .as_str()
        .expect("token in response")
        .to_string()
}

/// A bearer token the server signed with every other claim valid and `aud`
/// as given (`None` omits it).
fn server_signed(state: &AppState, pg: &str, aud: Option<&str>) -> String {
    let identity = state.identity().expect("keyed server");
    let golden = load_pool()
        .get("golden")
        .expect("golden in pool")
        .compute_tmb()
        .expect("golden tmb");

    let mut pay = coz::Pay::new();
    pay.alg = Some(identity.alg().name().to_string());
    pay.now = Some(wall_clock());
    pay.tmb = identity.alg().compute_thumbprint(identity.pub_key());
    pay.typ = Some(cyphr_net::login::BEARER_TYP.to_string());
    pay.extra.insert("pg".into(), pg.into());
    pay.extra.insert("exp".into(), (wall_clock() + 300).into());
    pay.extra.insert("perms".into(), serde_json::json!([]));
    pay.extra.insert("ltmb".into(), golden.to_b64().into());
    if let Some(aud) = aud {
        pay.extra.insert("aud".into(), aud.into());
    }

    let pay_json = serde_json::to_vec(&pay).expect("pay serializes");
    let (sig, _cad) = identity.sign(&pay_json).expect("server signs");
    serde_json::to_string(&coz::CozJson {
        pay: serde_json::to_value(&pay).expect("pay value"),
        sig,
    })
    .expect("token serializes")
}

async fn session(state: &Arc<AppState>, token: String) -> (StatusCode, serde_json::Value) {
    post_json(build_router(state.clone()), "/auth/session", token).await
}

/// A token a real login issued names the configured audience. Red today:
/// the token carries no `aud`.
#[tokio::test]
#[ignore = "RED(token-names-audience): an issued token carries no `aud` claim"]
async fn issued_token_names_the_audience() {
    let (state, pg) = server_with_principal().await;
    let token = real_login_token(&state, &pg).await;

    let coz: coz::CozJson = serde_json::from_str(&token).expect("token is a coz");
    assert_eq!(
        coz.pay["aud"],
        serde_json::json!(AUDIENCE),
        "the token names the audience its login signed: {}",
        coz.pay
    );
}

/// Control: a server-signed token that is complete and names the configured
/// audience opens a session, so the refusals below are the audience.
#[tokio::test]
async fn token_of_the_configured_audience_opens_a_session() {
    let (state, pg) = server_with_principal().await;
    let (status, json) = session(&state, server_signed(&state, &pg, Some(AUDIENCE))).await;
    assert_eq!(status, StatusCode::OK, "right audience: {json:?}");
}

/// A token otherwise valid but naming another service is refused. Red
/// today: the audience is checked at login only, never on a token.
#[tokio::test]
#[ignore = "RED(token-audience-checked): a token naming another audience opens a session"]
async fn token_of_another_audience_is_refused() {
    let (state, pg) = server_with_principal().await;
    let (status, json) = session(&state, server_signed(&state, &pg, Some("other.example"))).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a token minted for another app must be refused: {json:?}"
    );
}

/// A token naming no audience is refused. Red today: 200.
#[tokio::test]
#[ignore = "RED(token-audience-checked): a token naming no audience opens a session"]
async fn token_without_an_audience_is_refused() {
    let (state, pg) = server_with_principal().await;
    let (status, json) = session(&state, server_signed(&state, &pg, None)).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a token that names no app must be refused: {json:?}"
    );
}
