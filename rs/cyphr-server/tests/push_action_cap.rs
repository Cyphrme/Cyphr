//! The per-action size cap on `POST /push`: 64 KiB by default, an operator
//! setting (`[limits] max_action_bytes`), refused before anything is stored.

mod common;

use axum::http::StatusCode;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::replay::WireBundle;
use cyphr_server::config::ServerConfig;

const T: i64 = 1_700_500_000;
const DEFAULT_CAP: usize = 64 * 1024;

/// A data action whose wire blob is exactly `size` bytes (the message is
/// padded to reach it), signed by `golden`.
fn action_of_size(pool: &test_fixtures::Pool, size: usize) -> Vec<u8> {
    let build = |msg: &str| {
        let g = pool.get("golden").expect("golden");
        let mut pay = serde_json::json!({
            "alg": g.alg, "msg": msg, "now": T + 5,
            "tmb": g.compute_tmb_b64().expect("tmb"),
            "typ": "cyphr.me/comment/create",
        });
        pay.as_object_mut().expect("object").sort_keys();
        let pay = serde_json::to_vec(&pay).expect("pay");
        let prv = Base64UrlUnpadded::decode_vec(g.prv.as_ref().expect("prv")).expect("prv");
        let pubb = Base64UrlUnpadded::decode_vec(&g.pub_key).expect("pub");
        let (sig, _) = coz::sign_json(&pay, &g.alg, &prv, &pubb).expect("sign");
        serde_json::to_vec(&serde_json::json!({
            "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay"),
            "sig": Base64UrlUnpadded::encode_string(&sig),
        }))
        .expect("coz")
    };
    let base = build("").len();
    let blob = build(&"x".repeat(size - base));
    assert_eq!(blob.len(), size, "the padded action has the requested size");
    blob
}

fn load(limits: &str) -> (Result<ServerConfig, Box<figment::Error>>, tempfile::TempDir) {
    use figment::Figment;
    use figment::providers::{Format, Serialized, Toml};
    let tmp = tempfile::tempdir().expect("tempdir");
    let config = tmp.path().join("cyphr-server.toml");
    std::fs::write(
        &config,
        format!(
            "listen = \"127.0.0.1:0\"\ndata_dir = {:?}\n\n[limits]\n{limits}\n",
            tmp.path().join("data")
        ),
    )
    .expect("config");
    let loaded = Figment::new()
        .merge(Serialized::defaults(ServerConfig::default()))
        .merge(Toml::file(config))
        .extract::<ServerConfig>()
        .map_err(Box::new);
    (loaded, tmp)
}

/// A server holding the `golden` principal's genesis, with `limits` TOML.
async fn server(limits: &str) -> (common::multi::Instance, cyphr::PrincipalGenesis) {
    let (loaded, tmp) = load(limits);
    assert!(loaded.is_ok(), "the config loads: {:?}", loaded.err());
    let server = common::multi::Instance::from_config(loaded.expect("loaded"), tmp).await;
    let pool = common::load_pool();
    let id = common::golden_principal_id(&pool).await;
    let (status, reply) = server
        .post(
            "/push",
            common::build_genesis_push_body(&pool, &id, T).await,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "genesis: {reply:?}");
    (server, id)
}

/// The principal's stored state: commit count and action count.
async fn stored(server: &common::multi::Instance, id: &cyphr::PrincipalGenesis) -> (u64, u64) {
    let commits = server
        .state
        .engine
        .get_tip(id)
        .await
        .expect("tip")
        .map_or(0, |t| t.commit_count);
    let actions = cyphr_storage::index::Indexer::action_count(server.state.engine.indexer(), id)
        .await
        .expect("action count");
    (commits, actions)
}

async fn push_action(
    server: &common::multi::Instance,
    id: &cyphr::PrincipalGenesis,
    blob: Vec<u8>,
) -> (StatusCode, serde_json::Value) {
    server
        .post(
            "/push",
            common::push_body(id, &WireBundle::actions(vec![blob])),
        )
        .await
}

/// Assert a refusal is `ActionTooLarge` (413) and stored nothing.
async fn assert_refused_too_large(
    server: &common::multi::Instance,
    id: &cyphr::PrincipalGenesis,
    blob: Vec<u8>,
    before: (u64, u64),
) {
    let (status, reply) = push_action(server, id, blob).await;
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "ActionTooLarge: {reply:?}"
    );
    assert!(
        reply.to_string().contains("byte limit"),
        "the body is the ActionTooLarge message: {reply:?}"
    );
    assert_eq!(stored(server, id).await, before, "nothing was stored");
}

/// Pin for the default cap: exactly 64 KiB is accepted, one byte more is
/// refused `ActionTooLarge` with nothing stored.
/// End-to-end: yes. Turns red if the comparison is off by one either way
/// or the refusal comes after storing.
#[tokio::test]
async fn the_default_cap_is_64_kib_exactly() {
    let pool = common::load_pool();
    let (server, id) = server("").await;
    let before = stored(&server, &id).await;
    let (status, reply) = push_action(&server, &id, action_of_size(&pool, DEFAULT_CAP)).await;
    assert!(
        status.is_success(),
        "an action of exactly the cap is accepted: {status} {reply:?}"
    );
    let after_ok = stored(&server, &id).await;
    assert_eq!(
        after_ok,
        (before.0, before.1 + 1),
        "the accepted action is stored"
    );
    assert_refused_too_large(
        &server,
        &id,
        action_of_size(&pool, DEFAULT_CAP + 1),
        after_ok,
    )
    .await;
}

/// Claim: `[limits] max_action_bytes` sets the cap: 2 KiB is refused and
/// 1 KiB accepted under a 1024 cap.
/// End-to-end: yes. Turns red if the key is unknown or has no effect.
#[tokio::test]
#[ignore = "RED(action-cap-is-a-setting): `max_action_bytes` is an unknown limits key, the cap is \
            a constant"]
async fn max_action_bytes_sets_the_cap() {
    let pool = common::load_pool();
    let (server, id) = server("max_action_bytes = 1024").await;
    let before = stored(&server, &id).await;
    assert_refused_too_large(&server, &id, action_of_size(&pool, 2048), before).await;
    let (status, reply) = push_action(&server, &id, action_of_size(&pool, 1024)).await;
    assert!(
        status.is_success(),
        "1 KiB is under a 1024 cap: {status} {reply:?}"
    );
}

/// Claim: a zero cap is refused at config load while a positive one loads,
/// and the refusal names the key.
/// Turns red if the key is unknown (the positive value is refused) or zero
/// is accepted.
#[test]
#[ignore = "RED(action-cap-is-a-setting): `max_action_bytes` is an unknown limits key, so a valid \
            value is refused"]
fn a_zero_action_cap_is_refused_at_config_load() {
    let (positive, _t1) = load("max_action_bytes = 1");
    assert!(
        positive.is_ok(),
        "a positive cap loads: {:?}",
        positive.err()
    );
    let (zero, _t2) = load("max_action_bytes = 0");
    let err = zero.expect_err("a zero cap is refused").to_string();
    assert!(
        err.contains("max_action_bytes"),
        "the refusal names the key: {err}"
    );
}
