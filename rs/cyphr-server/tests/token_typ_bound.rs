//! A bearer token is a message the server signed *as a bearer token*: a
//! complete, unexpired message the server signed under any other `typ`
//! never authorizes a session (SPEC 17.4).
//!
//! The forged pay carries every claim a real token does, so `typ` is the
//! only thing that can refuse it.
//!
//! Run: `cd rs && cargo test -p cyphr-server --test token_typ_bound`

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use cyphr_server::config::ServerConfig;
use cyphr_server::{AppState, build_router};

use common::{load_pool, post_json, push_body};

const AUDIENCE: &str = "cyphr.me";

fn wall_clock() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs() as i64
}

/// A keyed server serving logins, with `golden`'s principal pushed; returns
/// the state and the principal id.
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
    let blobs =
        test_fixtures::bundle::genesis_bundle(&mut principal, golden, &[], 1_700_000_000)
            .await
            .expect("genesis commit");
    let pg = test_fixtures::bundle::genesis_id(&blobs).expect("PG");
    let (status, _) = post_json(
        build_router(state.clone()),
        "/push",
        push_body(&pg, &blobs),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "genesis push");
    (state, pg.to_string())
}

/// A server-signed message naming `pg` and the golden key, with every claim
/// a login-issued token carries, under `typ`.
fn server_signed(state: &AppState, pg: &str, typ: &str) -> String {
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
    pay.typ = Some(typ.to_string());
    pay.extra.insert("pg".into(), pg.into());
    pay.extra.insert("exp".into(), (wall_clock() + 300).into());
    pay.extra.insert("perms".into(), serde_json::json!([]));
    pay.extra.insert("ltmb".into(), golden.to_b64().into());
    pay.extra.insert("aud".into(), AUDIENCE.into());

    let pay_json = serde_json::to_vec(&pay).expect("pay serializes");
    let (sig, _cad) = identity.sign(&pay_json).expect("server signs");
    serde_json::to_string(&coz::CozJson {
        pay: serde_json::to_value(&pay).expect("pay value"),
        sig,
    })
    .expect("token serializes")
}

/// Pin for the `typ` check in `verify_token`: a complete server-signed pay
/// under the challenge `typ` is refused as a session and the refusal names
/// the wrong `typ`; the identical pay under the bearer `typ` is accepted,
/// so `typ` alone is why the first is refused. The test goes red if that
/// check is removed (the first answer becomes 200).
#[tokio::test]
async fn server_signed_non_token_never_opens_a_session() {
    let (state, pg) = server_with_principal().await;

    let challenge_typ = format!("{AUDIENCE}{}", cyphr_net::login::CHALLENGE_TYP_SUFFIX);
    let forged = server_signed(&state, &pg, &challenge_typ);
    let (status, json) = post_json(build_router(state.clone()), "/auth/session", forged).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a server-signed non-token must not open a session: {json:?}"
    );
    assert!(
        json["payload"]["error"]
            .as_str()
            .is_some_and(|e| e.contains("wrong `typ`")),
        "the refusal names the wrong `typ`: {json:?}"
    );

    let genuine = server_signed(&state, &pg, cyphr_net::login::BEARER_TYP);
    let (status, json) = post_json(build_router(state), "/auth/session", genuine).await;
    assert_eq!(status, StatusCode::OK, "control, bearer `typ`: {json:?}");
}
