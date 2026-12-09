//! Oversize and `now`-less revokes: the first accepted revoke stands and nothing else is recorded.

use std::sync::Arc;

use axum::http::StatusCode;
use cyphr_server::{AppState, build_router};
use test_fixtures::Pool;
use test_fixtures::kit::Kp;

use crate::common;
use crate::support::{
    RVK, RecordJson as _, assert_rejected, bootstrap_golden_key_a, bootstrap_via_push,
    followup_push_body, fresh_keyed_state, keyed_state_at, login_status, now_secs, post_push,
    post_revoke, self_revoke_coz, sign_coz_disclosed, tmb_b64,
};

// ========================================================================
// 13 -- HARDENING R-size: bound the revoke coz to coz's RVK_MAX_SIZE
// ========================================================================
/// A self-signed naked revoke whose body exceeds coz's `RVK_MAX_SIZE` (2048
/// bytes) is rejected. The oversize is real payload the signature covers (a
/// large `pad` field), so it is a semantically valid revoke that only the size
/// bound rejects -- never a parse or signature failure.
///
/// Behavior: green on both servers (the `RVK_MAX_SIZE` bound over the serialized
/// payload is unchanged); the revoke discloses key_a's key so it reaches the
/// size check.
#[tokio::test]
async fn oversize_naked_revoke_is_rejected() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();
    bootstrap_golden_key_a(&state, &pool).await;

    let signer = Kp::of(&pool, "key_a");
    // Pad well past RVK_MAX_SIZE (but far under any default transport limit),
    // so the body exceeds the bound at both the payload and the wire level.
    let pad = "A".repeat(coz::RVK_MAX_SIZE * 2);
    let pay = serde_json::json!({
        "alg": signer.alg,
        "now": RVK,
        "pad": pad,
        "rvk": RVK,
        "tmb": tmb_b64(&pool, "key_a"),
        "typ": "cyphr.me/cyphr/key/revoke",
    });
    let coz = sign_coz_disclosed(&pool, "key_a", pay, "key_a");
    assert!(
        coz.to_string().len() > coz::RVK_MAX_SIZE,
        "the test body must exceed RVK_MAX_SIZE to exercise the bound"
    );

    let (status, json) = post_revoke(&state, coz).await;
    assert_rejected(
        status,
        &json,
        "revoke body exceeding RVK_MAX_SIZE (2048 bytes)",
    );
}

// ========================================================================
// 14 -- HARDENING R2: the death record is durable across a store reopen
// ========================================================================
/// Backs "first accepted stands" in the death set (the spec author on
/// #203: a key's cutoff is the witness's receipt of its revoke, and Coz
/// valid revokes are always accepted): `key_a` is revoked, then revoked
/// again with an earlier `rvk` and `now`. Both are accepted; `/revoked`
/// keeps serving the first, since a revoke's own `rvk` decides nothing.
/// Turns red if a later revoke replaces the held one, as the earlier
/// least-`rvk` rule did.
#[tokio::test]
async fn the_first_accepted_revoke_stands() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();
    bootstrap_golden_key_a(&state, &pool).await;
    let first = self_revoke_coz(&pool, "key_a", serde_json::json!(RVK + 10));
    let (status, json) = post_revoke(&state, first.clone()).await;
    assert!(status.is_success(), "first: {status} {json:?}");
    let earlier = self_revoke_coz(&pool, "key_a", serde_json::json!(RVK));
    let (status, json) = post_revoke(&state, earlier).await;
    assert!(
        status.is_success(),
        "a later revoke is accepted: {status} {json:?}"
    );

    let (status, json) = common::get_json(
        build_router(state.clone()),
        &format!("/revoked?tmbs={}", common::labelled_pool_key("key_a")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json:?}");
    assert_eq!(
        common::envelope_payload(&json)["revoked"],
        serde_json::json!([first]),
        "the first accepted revoke is the one served"
    );
}

// ========================================================================
// One validity rule, one store
// ========================================================================
/// A self-revoke of `key_a` whose payload carries `extra` fields and no
/// `now`, signed and disclosed by `key_a`.
fn revoke_without_now(pool: &Pool, extra: serde_json::Value) -> serde_json::Value {
    let signer = Kp::of(pool, "key_a");
    let mut pay = serde_json::json!({
        "alg": signer.alg,
        "rvk": RVK,
        "tmb": tmb_b64(pool, "key_a"),
        "typ": "cyphr.me/cyphr/key/revoke",
    });
    pay.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    sign_coz_disclosed(pool, "key_a", pay, "key_a")
}

/// A naked revoke is valid iff it is Coz-valid (spec author on
/// #203: "Coz valid revokes are always accepted"), and `now` is not part of
/// that: the cutoff is this node's receipt time. A revoke with no `now` was
/// accepted by the route but refused by the engine, which left the key dead
/// for login but not for push admission. Turns red if any store refuses it:
/// the key must be dead for login and for a push dated after receipt, and
/// stay so after a restart and rebuild (the engine's record, not the death
/// set, carries admission).
#[tokio::test]
async fn revoke_without_now_is_dead_everywhere() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = common::write_signing_key(dir.path());
    let data_dir = dir.path().join("data");
    let pool = test_fixtures::Pool::load_default();
    let state = keyed_state_at(&data_dir, &key_path);
    let pid = common::golden_principal_id(&pool).await;
    let pid = &pid;
    bootstrap_via_push(&state, &pool, pid, "golden", "key_a", RVK).await;

    let (status, json) =
        post_revoke(&state, revoke_without_now(&pool, serde_json::json!({}))).await;
    assert!(
        status.is_success(),
        "no `now` is Coz-valid: {status} {json:?}"
    );

    let after_receipt = now_secs() + 60;
    let refused = |s: StatusCode| s == StatusCode::UNAUTHORIZED || s == StatusCode::FORBIDDEN;
    let push = |state: Arc<AppState>| {
        let (pool, pid) = (&pool, &pid);
        async move {
            let body = followup_push_body(
                pool,
                pid,
                "golden",
                "key_a",
                RVK,
                "key_a",
                "carol",
                after_receipt,
            )
            .await;
            post_push(&state, body).await
        }
    };

    assert_eq!(
        login_status(&state, &pool, "key_a", pid).await,
        StatusCode::UNAUTHORIZED
    );
    let (status, json) = push(state.clone()).await;
    assert!(refused(status), "push by the dead key: {status} {json:?}");

    drop(state);
    let state = keyed_state_at(&data_dir, &key_path);
    state
        .engine
        .rebuild_index_from_scratch()
        .await
        .expect("rebuild");
    let (status, json) = push(state.clone()).await;
    assert!(refused(status), "after rebuild: {status} {json:?}");
}

/// An over-size revoke (the Coz limit, `coz::RVK_MAX_SIZE`) is
/// refused by every path: the route refused it but gossip ingest and the
/// engine accepted it. Turns red if the engine records it (it then rides
/// out through `/revoked` and kills the key at admission), or if the route
/// leaves a trace of it.
#[tokio::test]
async fn oversize_revoke_is_recorded_nowhere() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();
    bootstrap_golden_key_a(&state, &pool).await;

    let over = coz::RVK_MAX_SIZE + 1000;
    let coz = revoke_without_now(
        &pool,
        // `now` present, so only the size can make the engine refuse.
        serde_json::json!({ "now": RVK, "pad": "A".repeat(over) }),
    );
    let (status, json) = post_revoke(&state, coz.clone()).await;
    assert_rejected(status, &json, "over-size revoke at /revoke");

    // The engine alone, as gossip and witness sync reach it.
    let engine = state.engine.record_revoke_json(&coz, now_secs()).await;
    assert!(engine.is_err(), "the engine must refuse it too: {engine:?}");

    let (_, json) = common::get_json(
        build_router(state.clone()),
        &format!("/revoked?tmbs={}", common::labelled_pool_key("key_a")),
    )
    .await;
    assert_eq!(
        common::envelope_payload(&json)["revoked"],
        serde_json::json!([])
    );
    assert_eq!(
        login_status(
            &state,
            &pool,
            "key_a",
            &common::golden_principal_id(&pool).await
        )
        .await,
        StatusCode::OK,
        "a refused revoke kills nothing"
    );
}
