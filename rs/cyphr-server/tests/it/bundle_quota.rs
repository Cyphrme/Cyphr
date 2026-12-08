//! The quota counts accepted writes: a commit counts one, and an action
//! bundle counts one however many actions it holds. A principal one under
//! its quota is accepted a bundle of several actions and refused the next
//! write, and the count is the same after the index is rebuilt from the
//! blobs.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::replay::WireBundle;

const T: i64 = 1_700_500_000;

/// A distinct data action (the message tells them apart) signed by `golden`.
fn action_blob(pool: &test_fixtures::Pool, msg: &str) -> Vec<u8> {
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
}

/// Claim: with `count_quota = 3`, a principal holding one commit and one
/// action bundle (two writes) is accepted a bundle of three actions, which
/// takes it to the quota; the next write is refused with the quota's 4xx,
/// before and after a rebuild of the index.
/// End-to-end: yes (the served stack). Turns red if a bundle counts by its
/// actions (the first bundle would already fill the quota) or not at all.
#[tokio::test]
async fn a_bundle_of_several_actions_counts_one_and_the_count_survives_a_rebuild() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let config = tmp.path().join("cyphr-server.toml");
    std::fs::write(
        &config,
        format!(
            "listen = \"127.0.0.1:0\"\ndata_dir = {:?}\n\n[limits]\ncount_quota = 3\n",
            tmp.path().join("data")
        ),
    )
    .expect("config");
    let server = crate::common::multi::Instance::from_config_file(&config, tmp).await;
    let pool = test_fixtures::Pool::load_default();
    let id = crate::common::golden_principal_id(&pool).await;
    let (status, reply) = server
        .post(
            "/push",
            crate::common::build_genesis_push_body(&pool, &id, T).await,
        )
        .await;
    assert_eq!(status, 201, "{reply:?}");
    let bundle = |msgs: &[&str]| {
        crate::common::push_body(
            &id,
            &WireBundle::actions(msgs.iter().map(|m| action_blob(&pool, m)).collect()),
        )
    };
    let (status, reply) = server.post("/push", bundle(&["a"])).await;
    assert!(
        status.is_success(),
        "one under the quota: {status} {reply:?}"
    );
    let (status, reply) = server.post("/push", bundle(&["b", "c", "d"])).await;
    assert!(
        status.is_success(),
        "a bundle of three actions counts one: {status} {reply:?}"
    );
    let refused =
        |status: axum::http::StatusCode| status.is_client_error() && status != 429 && status != 403;
    let (status, reply) = server.post("/push", bundle(&["e"])).await;
    assert!(refused(status), "at the quota: {status} {reply:?}");

    server
        .state
        .engine
        .rebuild_index_from_scratch()
        .await
        .expect("rebuild");
    let (status, reply) = server.post("/push", bundle(&["f"])).await;
    assert!(
        refused(status),
        "the count is the same after a rebuild: {status} {reply:?}"
    );
}
