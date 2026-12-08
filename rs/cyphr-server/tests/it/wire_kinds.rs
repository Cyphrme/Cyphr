//! The wire defects of a push, each with the status and `kind` it is
//! answered with, so moving the canonicalising of a bundle out of the
//! engine and into core decode cannot move a defect to another kind
//! (`docs/specs/http-envelope.md`: a refusal names its kind). Plus the two
//! refusals the move adds: a `keys` entry no coz introduces, and a repeated
//! one.
//!
//! The table's rows come from the existing push tests: `e2e` (empty `txs`,
//! a coz that is no object, text that is no JSON), `now_range` (an
//! out-of-range `now`), `alg_table` (a key of an unsupported `alg`, a pay of
//! one), `push_identity` (a `principal_id` that is not labelled),
//! `refusal_kind` (garbage body, a replayed genesis), `naked_revoke` and
//! `bundle_wire_labels` (the singular `tx` label), `push_signature_flip`
//! (a bad signature is not a wire defect and is not here), and the stated
//! `cad`/`czd` the engine recomputes. Not here, each pinned where it lives:
//! mixed transaction `typ` (`transaction_grouping`, 422 by message) and the
//! quota refusals (`bundle_quota`, `action_quota`).

use axum::http::StatusCode;
use cyphr_server::build_router;
use serde_json::{Value, json};

use crate::common::{build_genesis_push_body, golden_principal_id, keyless_server, post_json};

const NOW: i64 = 1_700_000_100;

/// The status and `kind` of a push of `body` to a fresh keyless server.
async fn pushed(body: String) -> (StatusCode, Option<String>) {
    let (state, _dir) = keyless_server();
    let (status, reply) = post_json(build_router(state), "/push", body).await;
    (status, reply["payload"]["kind"].as_str().map(str::to_owned))
}

/// The standard genesis push body as JSON.
async fn genesis_body() -> Value {
    let pool = test_fixtures::Pool::load_default();
    let id = golden_principal_id(&pool).await;
    serde_json::from_str(&build_genesis_push_body(&pool, &id, NOW).await).expect("push body")
}

/// Pin: each wire defect is answered with the status and kind it has today.
/// A row's `kind` is `None` where the refusal names none.
///
/// Turns red if a defect moves to another status or kind, or is admitted.
#[tokio::test]
async fn every_wire_defect_keeps_its_status_and_kind() {
    type Edit = fn(&mut Value);
    let rows: [(&str, Edit, u16, Option<&str>); 14] = [
        (
            "stated cad is not the pay's",
            |b| b["txs"][0][0]["cad"] = "AAAA".into(),
            400,
            Some("malformed_blob"),
        ),
        (
            "stated czd is not the coz's",
            |b| b["txs"][0][0]["czd"] = "AAAA".into(),
            400,
            Some("malformed_blob"),
        ),
        (
            "cad is no string",
            |b| b["txs"][0][0]["cad"] = 5.into(),
            400,
            Some("malformed_blob"),
        ),
        (
            "coz without a pay",
            |b| {
                b["txs"][0][0].as_object_mut().unwrap().remove("pay");
            },
            400,
            Some("malformed_blob"),
        ),
        (
            "sig is no string",
            |b| b["txs"][0][0]["sig"] = 5.into(),
            400,
            Some("malformed_blob"),
        ),
        (
            "now beyond 2^53 - 1",
            |b| b["txs"][0][0]["pay"]["now"] = i64::MAX.into(),
            400,
            Some("malformed_blob"),
        ),
        (
            "key entry whose tmb no coz introduces (StrayKey)",
            |b| b["keys"][0]["tmb"] = "AAAA".into(),
            400,
            Some("malformed_blob"),
        ),
        (
            "coz is no object",
            |b| b["txs"][0][0] = "!!!not-base64!!!".into(),
            400,
            Some("malformed_body"),
        ),
        (
            "the prohibited `tx` label",
            |b| b["tx"] = json!([]),
            400,
            Some("malformed_body"),
        ),
        (
            "principal_id is not labelled",
            |b| b["principal_id"] = "test".into(),
            400,
            Some("malformed_body"),
        ),
        (
            "key entry without a pub",
            |b| {
                b["keys"][0].as_object_mut().unwrap().remove("pub");
            },
            400,
            Some("malformed_body"),
        ),
        ("empty txs", |b| b["txs"] = json!([]), 400, None),
        (
            "no txs",
            |b| {
                b.as_object_mut().unwrap().remove("txs");
            },
            400,
            None,
        ),
        (
            "key of an unsupported alg",
            |b| b["keys"][0]["alg"] = "RS256".into(),
            422,
            Some("protocol"),
        ),
    ];
    for (name, edit, status, kind) in rows {
        let mut body = genesis_body().await;
        edit(&mut body);
        let got = pushed(body.to_string()).await;
        assert_eq!(
            (got.0.as_u16(), got.1),
            (status, kind.map(str::to_owned)),
            "defect `{name}` is answered with its own status and kind"
        );
    }

    for (name, raw) in [("not JSON", "not json"), ("garbage", "garbage")] {
        assert_eq!(
            pushed(raw.to_owned()).await,
            (StatusCode::BAD_REQUEST, Some("malformed_body".to_owned())),
            "defect `{name}`"
        );
    }

    let (state, _dir) = keyless_server();
    let app = build_router(state);
    let body = genesis_body().await.to_string();
    let (status, _) = post_json(app.clone(), "/push", body.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "premise: the genesis lands");
    let (status, reply) = post_json(app, "/push", body).await;
    assert_eq!(
        (status, reply["payload"]["kind"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("coz_reuse")),
        "defect `a replayed genesis`"
    );
}

/// An entry for a key no coz of the genesis introduces, well formed (its
/// `tmb` is its `pub`'s thumbprint).
fn stray_entry() -> Value {
    let pool = test_fixtures::Pool::load_default();
    let k = pool.get("carol").expect("carol");
    json!({"alg": k.alg, "pub": k.pub_key, "tmb": k.compute_tmb_b64().expect("tmb")})
}

/// Claim: a push whose `keys` holds an entry no coz introduces, or one key
/// twice, is refused 400 `malformed_blob` and nothing lands: the server is
/// stricter than the emitter, and an unnamed key is no key of the commit.
/// Control: the plain push lands.
///
/// Turns red while the engine drops such entries and admits the commit.
#[tokio::test]
async fn a_key_no_coz_introduces_and_a_repeated_key_are_refused() {
    assert_eq!(
        pushed(genesis_body().await.to_string()).await.0,
        StatusCode::CREATED,
        "control"
    );

    let mut stray = genesis_body().await;
    stray["keys"].as_array_mut().unwrap().push(stray_entry());
    assert_eq!(
        pushed(stray.to_string()).await,
        (StatusCode::BAD_REQUEST, Some("malformed_blob".to_owned())),
        "a keys entry no coz introduces"
    );

    let mut twice = genesis_body().await;
    let first = twice["keys"][0].clone();
    twice["keys"].as_array_mut().unwrap().push(first);
    assert_eq!(
        pushed(twice.to_string()).await,
        (StatusCode::BAD_REQUEST, Some("malformed_blob".to_owned())),
        "a key entry repeated"
    );
}

/// Claim: a coz whose stated `cad` is not its pay's is refused at the
/// server edge as a 400 `malformed_blob`, the kind it has today, after the
/// check moves into core decode.
#[tokio::test]
async fn a_wrong_cad_is_still_a_malformed_blob() {
    let mut body = genesis_body().await;
    body["txs"][0][0]["cad"] = "AAAA".into();
    assert_eq!(
        pushed(body.to_string()).await,
        (StatusCode::BAD_REQUEST, Some("malformed_blob".to_owned()))
    );
}
