//! A spent login challenge stays spent across a restart (SPEC 17.2, option
//! A: "challenge matches the one issued (prevents replay)").
//!
//! The server's record of spent challenges is durable server state, not
//! process memory: a restart must not hand an attacker who captured a login
//! one more use of it while its challenge is still unexpired.
//!
//! Run: `cd rs && cargo test -p cyphr-server --test login_spent_durable`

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

/// A challenge-flow login body signed by `golden`, dated now.
fn login_body(pool: &test_fixtures::Pool, pg: &str, challenge: &serde_json::Value) -> String {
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
    serde_json::to_string(&cyphr_net::login::LoginRequest {
        coz: coz::CozJson {
            pay: serde_json::to_value(&pay).expect("pay value"),
            sig,
        },
        challenge: Some(serde_json::from_value(challenge.clone()).expect("challenge coz")),
    })
    .expect("request serializes")
}

/// One server process over `config`: the state a restart rebuilds.
fn open(config: &ServerConfig) -> Arc<AppState> {
    Arc::new(common::app_state(config.clone()).expect("open AppState"))
}

/// A fresh challenge from `state`.
async fn challenge(state: &Arc<AppState>) -> serde_json::Value {
    let (status, doc) = post_json(
        build_router(state.clone()),
        "/auth/challenge",
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "challenge issued: {doc:?}");
    envelope_payload(&doc)["challenge"].clone()
}

/// Push a principal holding `golden`, returning its id.
async fn push_principal(state: &Arc<AppState>, pool: &test_fixtures::Pool) -> String {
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
        1_700_000_000,
    )
    .await
    .expect("genesis commit");
    let pg = test_fixtures::bundle::genesis_id(&blobs).expect("PG");
    let (status, _) = post_json(build_router(state.clone()), "/push", push_body(&pg, &blobs)).await;
    assert_eq!(status, StatusCode::CREATED, "genesis push");
    pg.to_string()
}

/// A config over a temp dir holding the signing key, so a second `open`
/// is the same server after a restart. The guard keeps the dir alive.
fn config() -> (ServerConfig, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = common::write_signing_key(dir.path());
    let config = ServerConfig {
        data_dir: dir.path().join("data"),
        signing_key_path: Some(key_path),
        audience: Some(AUDIENCE.to_string()),
        ..Default::default()
    };
    (config, dir)
}

/// A login redeemed before a restart cannot be redeemed after it: the body
/// is refused as a replayed challenge. Red today: the spent set is process
/// memory, so the restarted server forgets the nonce and answers 200 with a
/// new token.
#[tokio::test]
#[ignore = "RED(spent-challenge-survives-restart): the spent-challenge set is process memory, a \
            restart forgets it"]
async fn spent_challenge_stays_spent_after_restart() {
    let (config, _dir) = config();
    let pool = load_pool();

    let first = open(&config);
    let pg = push_principal(&first, &pool).await;
    let body = login_body(&pool, &pg, &challenge(&first).await);
    let (status, json) = post_json(build_router(first.clone()), "/auth/login", body.clone()).await;
    assert_eq!(status, StatusCode::OK, "first use succeeds: {json:?}");
    drop(first);

    let second = open(&config);
    let (status, json) = post_json(build_router(second), "/auth/login", body).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a challenge spent before the restart must stay spent: {json:?}"
    );
    assert!(
        json["payload"]["error"]
            .as_str()
            .is_some_and(|e| e.contains("challenge")),
        "the refusal names the challenge: {json:?}"
    );
}

/// Control: after the restart a login on a fresh challenge from the new
/// process succeeds, so the refusal above is the spent record and not a
/// server that refuses every login once restarted.
#[tokio::test]
async fn fresh_challenge_logs_in_after_restart() {
    let (config, _dir) = config();
    let pool = load_pool();

    let first = open(&config);
    let pg = push_principal(&first, &pool).await;
    let body = login_body(&pool, &pg, &challenge(&first).await);
    let (status, json) = post_json(build_router(first.clone()), "/auth/login", body).await;
    assert_eq!(status, StatusCode::OK, "first use succeeds: {json:?}");
    drop(first);

    let second = open(&config);
    let body = login_body(&pool, &pg, &challenge(&second).await);
    let (status, json) = post_json(build_router(second), "/auth/login", body).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a fresh challenge logs in: {json:?}"
    );
}

/// Guards the in-process path while the store changes: replaying the same
/// body inside one process is refused as a replayed challenge. Green today.
#[tokio::test]
async fn spent_challenge_stays_spent_in_one_process() {
    let (config, _dir) = config();
    let pool = load_pool();

    let state = open(&config);
    let pg = push_principal(&state, &pool).await;
    let body = login_body(&pool, &pg, &challenge(&state).await);
    let (status, _) = post_json(build_router(state.clone()), "/auth/login", body.clone()).await;
    assert_eq!(status, StatusCode::OK, "first use succeeds");

    let (status, json) = post_json(build_router(state), "/auth/login", body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "replay refused: {json:?}");
}
