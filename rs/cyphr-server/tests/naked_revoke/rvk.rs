//! The `rvk` and `typ` gates, the ceiling on a held key, and idempotent re-revoke.

use std::sync::Arc;

use axum::http::StatusCode;
use cyphr_server::config::ServerConfig;
use test_fixtures::kit::Kp;

use crate::common;
use crate::support::{
    AUDIENCE, RVK, assert_rejected, bootstrap_golden_key_a, fresh_keyed_state, post_revoke,
    self_revoke_coz, sign_coz_disclosed,
};

// ========================================================================
// 3 -- Reject malformed / mis-signed / unknown revokes, each a distinct 4xx
// ========================================================================
/// Each out-of-range `rvk` (zero, negative, ≥ 2^53-1, non-integer) is a
/// distinct rejection: `rvk` must be a positive integer below 2^53-1.
///
/// Behavior: green on both servers (the `rvk` bound is unchanged); the revoke
/// discloses its key so it reaches the `rvk` check.
#[tokio::test]
async fn rejects_malformed_rvk() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();
    bootstrap_golden_key_a(&state, &pool).await;

    let cases = [
        ("rvk = 0", serde_json::json!(0)),
        ("rvk negative", serde_json::json!(-1)),
        ("rvk >= 2^53-1", serde_json::json!(9_007_199_254_740_992i64)),
        ("rvk non-integer", serde_json::json!(1.5)),
    ];
    for (case, rvk) in cases {
        let coz = self_revoke_coz(&pool, "key_a", rvk);
        let (status, json) = post_revoke(&state, coz).await;
        assert_rejected(status, &json, case);
    }
}

/// A coz whose `typ` is not `key/revoke` is not a naked revoke and is rejected,
/// even when it discloses a valid key.
///
/// Behavior: green on both servers (the `typ` gate is unchanged).
#[tokio::test]
async fn rejects_wrong_typ() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();
    bootstrap_golden_key_a(&state, &pool).await;

    let signer = Kp::of(&pool, "key_a");
    let pay = serde_json::json!({
        "alg": signer.alg,
        "now": RVK,
        "rvk": RVK,
        "tmb": signer.tmb.to_b64(),
        "typ": "cyphr.me/cyphr/key/create",
    });
    let coz = sign_coz_disclosed(&pool, "key_a", pay, "key_a");
    let (status, json) = post_revoke(&state, coz).await;
    assert_rejected(status, &json, "typ is not key/revoke");
}

/// The operator's quota bounds revokes of keys nobody here holds, never the
/// revoke of a held key (SPEC 6.4): with `[limits] max_dead_keys = 1` and the
/// set filled by an unseen key's revoke, the self-revoke of a key a pushed
/// principal holds is still recorded and the key is dead, while a second
/// unseen key's revoke is refused `507` and stays alive. Turns red if the
/// ceiling denies the held key's emergency revoke, or does not bound unseen
/// keys. End-to-end: yes (`/push`, `/revoke` over HTTP).
#[tokio::test]
async fn the_ceiling_never_refuses_a_held_keys_revoke() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = common::write_signing_key(dir.path());
    let mut config = ServerConfig {
        data_dir: dir.path().join("data"),
        signing_key_path: Some(key_path),
        audience: Some(AUDIENCE.to_string()),
        ..Default::default()
    };
    config.limits.max_dead_keys = std::num::NonZeroU64::MIN;
    let state = Arc::new(common::app_state(config).expect("open keyed AppState"));
    let pool = test_fixtures::Pool::load_default();
    bootstrap_golden_key_a(&state, &pool).await;
    let tmb = |name: &str| {
        pool.get(name)
            .expect("pool key")
            .compute_tmb()
            .expect("tmb")
    };

    let (status, json) = post_revoke(
        &state,
        self_revoke_coz(&pool, "alice", serde_json::json!(RVK)),
    )
    .await;
    assert!(
        status.is_success(),
        "an unseen key fills the set: {status} {json:?}"
    );

    let (status, json) = post_revoke(
        &state,
        self_revoke_coz(&pool, "key_a", serde_json::json!(RVK)),
    )
    .await;
    assert!(
        status.is_success(),
        "a held key's revoke is recorded past the ceiling: {status} {json:?}"
    );
    assert!(
        state
            .engine
            .is_revoked(&tmb("key_a").to_b64())
            .await
            .expect("death set"),
        "the held key is dead"
    );

    let (status, json) = post_revoke(
        &state,
        self_revoke_coz(&pool, "bob", serde_json::json!(RVK)),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::INSUFFICIENT_STORAGE,
        "a second unseen key past the ceiling is refused: {json:?}"
    );
    assert!(
        !state
            .engine
            .is_revoked(&tmb("bob").to_b64())
            .await
            .expect("death set"),
        "the refused revoke recorded nothing"
    );
}

// ========================================================================
// 4 -- Pre-signed and idempotent acceptance (timestamp not validated)
// ========================================================================
/// A pre-signed revoke with `rvk`=1 is accepted: the confirmed model requires
/// only that `rvk` be a positive integer below 2^53-1 and does NOT validate
/// the timestamp value.
///
/// Behavior: green on both servers (timestamp still unvalidated).
#[tokio::test]
async fn accepts_presigned_rvk_one() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();
    bootstrap_golden_key_a(&state, &pool).await;

    let coz = self_revoke_coz(&pool, "key_a", serde_json::json!(1));
    let (status, json) = post_revoke(&state, coz).await;
    assert!(
        status.is_success(),
        "a pre-signed rvk=1 revoke must be accepted (timestamp not validated), got {status}: \
         {json:?}"
    );
}

/// Re-revoking an already-dead key is an accepted no-op: `record` is
/// idempotent by thumbprint.
///
/// Behavior: green on both servers (idempotent record is unchanged).
#[tokio::test]
async fn idempotent_re_revoke() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();
    bootstrap_golden_key_a(&state, &pool).await;

    let first = self_revoke_coz(&pool, "key_a", serde_json::json!(RVK));
    let (s1, j1) = post_revoke(&state, first).await;
    assert!(
        s1.is_success(),
        "first revoke must be accepted, got {s1}: {j1:?}"
    );

    let second = self_revoke_coz(&pool, "key_a", serde_json::json!(RVK));
    let (s2, j2) = post_revoke(&state, second).await;
    assert!(
        s2.is_success(),
        "re-revoking an already-dead key must be an accepted no-op, got {s2}: {j2:?}"
    );
}
