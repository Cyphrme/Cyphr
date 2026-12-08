//! A login is judged by the server, at the server's time (SPEC 17.2): the
//! `now` a client signs is not a choice of which key state applies.
//! Challenge-response logins carry no window, so the signed `now` is the
//! only date a client can pick there.
//!
//! Run: `cd rs && cargo test -p cyphr-server --test login_server_time`

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::{envelope_payload, post_json, push_body};
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_server::config::ServerConfig;
use cyphr_server::{AppState, build_router};

const AUDIENCE: &str = "cyphr.me";
/// When the principal's genesis commit, holding both keys, is dated.
const T_GENESIS: i64 = 1_700_000_000;

fn login_state() -> Arc<AppState> {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = common::write_signing_key(dir.path());
    let config = ServerConfig {
        data_dir: dir.path().join("data"),
        signing_key_path: Some(key_path),
        audience: Some(AUDIENCE.to_string()),
        ..Default::default()
    };
    std::mem::forget(dir);
    Arc::new(common::app_state(config).expect("open login AppState"))
}

/// A challenge-flow login body signed by `signer_name`, dated `now`.
fn login_body(
    pool: &test_fixtures::Pool,
    signer_name: &str,
    pg: &str,
    challenge: &serde_json::Value,
    now: i64,
) -> String {
    let signer = pool.get(signer_name).expect("signer in pool");
    let prv = Base64UrlUnpadded::decode_vec(signer.prv.as_ref().expect("signer prv"))
        .expect("signer prv b64");
    let pub_key = Base64UrlUnpadded::decode_vec(&signer.pub_key).expect("signer pub b64");

    let mut pay = coz::Pay::new();
    pay.alg = Some(signer.alg.clone());
    pay.now = Some(now);
    pay.tmb = Some(signer.compute_tmb().expect("signer tmb"));
    pay.typ = Some(format!("{AUDIENCE}/user/login/request/create"));
    pay.extra.insert("pg".into(), pg.into());
    pay.extra
        .insert("challenge".into(), challenge["pay"]["nonce"].clone());

    let pay_bytes = serde_json::to_vec(&pay).expect("pay serializes");
    let (sig, _cad) = coz::sign_json(&pay_bytes, &signer.alg, &prv, &pub_key).expect("sign login");
    serde_json::to_string(&cyphr_net::login::LoginRequest {
        coz: coz::CozJson {
            pay: serde_json::to_value(&pay).expect("pay value"),
            sig,
        },
        challenge: Some(serde_json::from_value(challenge.clone()).expect("challenge coz")),
    })
    .expect("request serializes")
}

/// A principal with active `golden` and `key_a`, both from its genesis
/// commit at `T_GENESIS`, through the real push path.
async fn principal_with_two_keys(state: &Arc<AppState>, pool: &test_fixtures::Pool) -> String {
    let key = |name: &str| {
        pool.get(name)
            .expect("key in pool")
            .key()
            .expect("pool key")
    };
    let mut principal = cyphr::Principal::implicit(key("golden"))
        .await
        .expect("genesis");
    let blobs = test_fixtures::bundle::genesis_bundle(
        &mut principal,
        pool.get("golden").expect("golden in pool"),
        &[key("key_a")],
        T_GENESIS,
    )
    .await
    .expect("genesis commit");
    let pg = test_fixtures::bundle::genesis_id(&blobs).expect("PG");
    let (status, _) = post_json(build_router(state.clone()), "/push", push_body(&pg, &blobs)).await;
    assert_eq!(status, StatusCode::CREATED, "genesis push");
    pg.to_string()
}

/// Answer a fresh server challenge with a login by `signer`, dated `now`.
async fn log_in(
    state: &Arc<AppState>,
    pool: &test_fixtures::Pool,
    signer: &str,
    pg: &str,
    now: i64,
) -> (StatusCode, serde_json::Value) {
    let app = build_router(state.clone());
    let (status, doc) = post_json(app.clone(), "/auth/challenge", String::new()).await;
    assert_eq!(status, StatusCode::OK, "challenge issued: {doc:?}");
    let challenge = envelope_payload(&doc)["challenge"].clone();
    post_json(
        app,
        "/auth/login",
        login_body(pool, signer, pg, &challenge, now),
    )
    .await
}

/// Regression pin: a login dated before its key existed still logs in, since
/// whether a key may sign is the server's verdict at the server's time and
/// the signed `now` is no judge of it. It turns red if `authorize_login`
/// judges at the login's own `now`: the key is then unknown at a date before
/// its genesis commit and the login is refused.
///
/// A revoked key's backdated login is not a pin here: a self-revoke enters
/// the engine's death set on receipt and `is_revoked` refuses it, and the
/// server-time judgment refuses it too, so removing either alone changes
/// nothing; a key a chain removes is no longer a key of it at all.
#[tokio::test]
async fn login_dated_before_the_key_existed_is_judged_at_server_time() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let pg = principal_with_two_keys(&state, &pool).await;

    let (status, json) = log_in(&state, &pool, "key_a", &pg, T_GENESIS - 1).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the signed `now` must not decide the key's state: {json:?}"
    );
}

/// Control: the same key with a `now` after its genesis logs in, so the
/// test above fails only for the date and not for a key the server refuses.
#[tokio::test]
async fn active_key_logs_in_with_a_current_now() {
    let state = login_state();
    let pool = test_fixtures::Pool::load_default();
    let pg = principal_with_two_keys(&state, &pool).await;

    let (status, json) = log_in(&state, &pool, "key_a", &pg, T_GENESIS + 1).await;
    assert_eq!(status, StatusCode::OK, "an active key logs in: {json:?}");
}
