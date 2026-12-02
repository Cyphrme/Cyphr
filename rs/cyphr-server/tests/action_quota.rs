//! Data actions count toward a principal's quota (D4). The quota probe counts
//! what the principal holds, commits and actions together, so a principal
//! that reaches `count_quota` by actions alone is refused its next write.
//!
//! Red at 34c5bb67: the probe reads the commit count only, so actions never
//! reach the quota and the third action is accepted.

mod common;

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

/// Claim: with `count_quota = 3`, a principal holding one commit and two
/// actions is at its quota: a third action is refused with the quota's own
/// 4xx (neither a rate 429 nor an admission 403), and the two under the cap
/// were accepted.
/// End-to-end: yes (the served stack). Turns red if actions do not count.
#[tokio::test]
async fn a_principal_at_its_quota_by_actions_is_refused_the_next_write() {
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
    let server = common::multi::Instance::from_config_file(&config, tmp).await;
    let pool = common::load_pool();
    let id = common::golden_principal_id(&pool).await;

    let (status, reply) = server
        .post(
            "/push",
            common::build_genesis_push_body(&pool, &id, T).await,
        )
        .await;
    assert_eq!(
        status, 201,
        "the genesis commit is the first of three: {reply:?}"
    );
    for msg in ["first", "second"] {
        let body = common::push_body(&id, &WireBundle::actions(vec![action_blob(&pool, msg)]));
        let (status, reply) = server.post("/push", body).await;
        assert!(
            status.is_success(),
            "action `{msg}` is under the quota: {status} {reply:?}"
        );
    }

    let body = common::push_body(&id, &WireBundle::actions(vec![action_blob(&pool, "third")]));
    let (status, reply) = server.post("/push", body).await;
    assert!(
        status.is_client_error() && status != 429 && status != 403,
        "a principal at its quota by actions must be refused with the quota's 4xx: {status} \
         {reply:?}"
    );
}
