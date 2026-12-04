//! A login is judged by the server, at the server's time (SPEC 17.2): the
//! `now` a client signs is not a choice of which key state applies.
//!
//! A key its own chain revoked must stay refused whatever date the revoked
//! key signs into its login; a backdated `now` from before the revoke may
//! not turn the key back on. Challenge-response logins carry no window, so
//! the signed `now` is the only date a client can pick there.
//!
//! Both tests that exercise the revoked key are regression pins, green
//! today: a key's self-revoke is recorded in the engine's death set on
//! receipt, and the login handler's death-set gate refuses it at server
//! time before the date-dependent `authorize_login` check could accept it.
//!
//! Run: `cd rs && cargo test -p cyphr-server --test login_server_time`

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::{envelope_payload, load_pool, post_json, push_body};
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_server::config::ServerConfig;
use cyphr_server::{AppState, build_router};

const AUDIENCE: &str = "cyphr.me";
/// When `key_a` is self-revoked in-chain. It is created at 1_700_000_000.
const T_REV: i64 = 1_700_000_100;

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

fn wall_clock() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs() as i64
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

/// A `key/revoke` commit self-revoking `signer_name` at `T_REV`, closed by
/// the still-active `golden`.
async fn sign_key_revoke_commit<S: eml::Storage>(
    mut principal: cyphr::Principal<S>,
    pool: &test_fixtures::Pool,
    signer_name: &str,
) -> cyphr::replay::WireBundle {
    let signer = pool.get(signer_name).expect("signer key in pool");
    let pay_vec = serde_json::to_vec(&serde_json::json!({
        "alg": signer.alg,
        "now": T_REV,
        "rvk": T_REV,
        "tmb": signer.compute_tmb_b64().expect("signer tmb"),
        "typ": "cyphr.me/cyphr/key/revoke",
    }))
    .expect("pay serializes");
    let prv = Base64UrlUnpadded::decode_vec(signer.prv.as_ref().expect("signer prv"))
        .expect("signer prv b64");
    let pub_key = Base64UrlUnpadded::decode_vec(&signer.pub_key).expect("signer pub b64");
    let (sig, cad) = coz::sign_json(&pay_vec, &signer.alg, &prv, &pub_key).expect("sign revoke");
    let czd = coz::czd_for_alg(&cad, &sig, &signer.alg).expect("czd");

    let mut scope = principal.begin_commit();
    scope
        .verify_and_apply(&pay_vec, &sig, czd, None)
        .expect("revoke verifies against the starting state");

    let closer = pool.get("golden").expect("golden in pool");
    let closer_prv = Base64UrlUnpadded::decode_vec(closer.prv.as_ref().expect("closer prv"))
        .expect("closer prv b64");
    let closer_pub = Base64UrlUnpadded::decode_vec(&closer.pub_key).expect("closer pub b64");
    let closer_tmb = closer.compute_tmb().expect("closer tmb");
    scope
        .finalize_with_software(
            &cyphr::signer::SoftwareSigner::new(&closer.alg, &closer_prv, &closer_pub, &closer_tmb),
            T_REV,
            "cyphr.me",
        )
        .await
        .expect("commit finalizes");
    let commit = principal.commits().last().expect("the new commit");
    cyphr::replay::WireBundle::of_commit(commit)
}

/// A principal with active `golden` and `key_a`, then `key_a` self-revoked
/// in-chain at `T_REV`, through the real push and commit paths.
async fn principal_with_revoked_key(state: &Arc<AppState>, pool: &test_fixtures::Pool) -> String {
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

    let genesis = state
        .engine
        .resolve_genesis(&pg, &[])
        .await
        .expect("resolve genesis");
    let loaded = state
        .engine
        .load_principal(&pg, genesis)
        .await
        .expect("load principal")
        .detach()
        .await
        .expect("detach principal");
    let revoke = sign_key_revoke_commit(loaded, pool, "key_a").await;
    state
        .engine
        .submit_commit(&pg, None, &revoke)
        .await
        .expect("submit the revoke commit");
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

/// Pin: a revoked key's backdated login (dated before its revoke) is
/// refused, the verdict being the server's and not the signer's date. It
/// turns red if the death-set gate (`is_revoked` in the login handler) is
/// removed: `authorize_login` alone judges the key at the login's own
/// `now`, when it was still active.
#[tokio::test]
async fn revoked_key_cannot_backdate_its_login() {
    let state = login_state();
    let pool = load_pool();
    let pg = principal_with_revoked_key(&state, &pool).await;

    let (status, json) = log_in(&state, &pool, "key_a", &pg, T_REV - 1).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a key revoked in-chain must be refused whatever `now` it signs: {json:?}"
    );
    assert!(
        json["payload"]["token"].is_null(),
        "no token is issued to a revoked key: {json:?}"
    );
}

/// Control: the same backdated `now`, signed by the principal's other,
/// active key, logs in. Without it the test above passes for a server that
/// refuses every backdated login.
#[tokio::test]
async fn active_key_may_log_in_with_the_same_backdated_now() {
    let state = login_state();
    let pool = load_pool();
    let pg = principal_with_revoked_key(&state, &pool).await;

    let (status, json) = log_in(&state, &pool, "golden", &pg, T_REV - 1).await;
    assert_eq!(status, StatusCode::OK, "an active key logs in: {json:?}");
}

/// Pin, metamorphic: the revoked key's verdict is the same for every `now`
/// it signs, before, at and after the revoke and at the wall clock. It turns
/// red at the backdated points if the death-set gate is removed.
#[tokio::test]
async fn revoked_key_verdict_does_not_depend_on_signed_now() {
    let state = login_state();
    let pool = load_pool();
    let pg = principal_with_revoked_key(&state, &pool).await;

    for now in [T_REV - 1, T_REV, T_REV + 1, wall_clock()] {
        let (status, json) = log_in(&state, &pool, "key_a", &pg, now).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "a key revoked at {T_REV} must be refused for signed now={now}: {json:?}"
        );
    }
}
