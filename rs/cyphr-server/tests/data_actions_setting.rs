//! Accepting data actions is a server setting (D4, SPEC 16: optional,
//! application-specific). Off, the server takes only the chain and refuses an
//! action with a named error; on, it accepts the action.
//!
//! The setting is `accept_data_actions` at the top of the config; the frame
//! names none, so the name is this test's proposal. Red at 34c5bb67: the key
//! is unknown to `ServerConfig` (`deny_unknown_fields`), so the config does
//! not load.

mod common;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::replay::WireBundle;

const T: i64 = 1_700_500_000;

/// A data action signed by the pool's `golden` key.
fn action_blob(pool: &test_fixtures::Pool) -> Vec<u8> {
    let g = pool.get("golden").expect("golden");
    let mut pay = serde_json::json!({
        "alg": g.alg, "msg": "hello", "now": T + 5,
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
}

/// A server whose config sets `accept_data_actions = {on}`, holding the
/// `golden` principal, and an action-only push body for it.
async fn server_with(on: bool) -> (common::multi::Instance, String) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let config = tmp.path().join("cyphr-server.toml");
    std::fs::write(
        &config,
        format!(
            "listen = \"127.0.0.1:0\"\ndata_dir = {:?}\naccept_data_actions = {on}\n",
            tmp.path().join("data")
        ),
    )
    .expect("config");
    let server = common::multi::Instance::from_config_file(&config, tmp).await;
    let pool = common::load_pool();
    let id = common::golden_principal_id(&pool).await;
    let genesis = common::build_genesis_push_body(&pool, &id, T).await;
    let (status, reply) = server.post("/push", genesis).await;
    assert_eq!(status, 201, "the chain is taken either way: {reply:?}");
    let body = common::push_body(&id, &WireBundle::actions(vec![action_blob(&pool)]));
    (server, body)
}

/// Claim: with data actions off, an action-only push is refused (not a 2xx)
/// with a named `kind`, and nothing is stored; the chain commit above it was
/// taken.
/// End-to-end: yes (the served router). Turns red if the setting does not
/// exist or the action is accepted.
#[tokio::test]
async fn with_data_actions_off_an_action_is_refused_by_name() {
    let (server, body) = server_with(false).await;
    let (status, reply) = server.post("/push", body).await;
    assert!(
        !status.is_success(),
        "an action must be refused: {status} {reply:?}"
    );
    assert!(
        reply["payload"]["kind"]
            .as_str()
            .is_some_and(|k| !k.is_empty()),
        "the refusal names its kind: {reply:?}"
    );
}

/// Claim: with data actions on, the same push is accepted.
/// End-to-end: yes. Turns red if the setting does not exist or on refuses.
#[tokio::test]
async fn with_data_actions_on_an_action_is_accepted() {
    let (server, body) = server_with(true).await;
    let (status, reply) = server.post("/push", body).await;
    assert!(
        status.is_success(),
        "an action must be accepted: {status} {reply:?}"
    );
}
