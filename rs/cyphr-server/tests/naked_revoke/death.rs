//! What a revoke does after it lands: restart, login, push, siblings, other principals.

use std::sync::Arc;

use axum::http::StatusCode;
use cyphr::PrincipalGenesis;
use cyphr_server::{AppState, build_router};
use test_fixtures::kit::{Kp, b64};

use crate::common;
use crate::support::{
    RVK, bootstrap_golden_key_a, bootstrap_via_push, followup_push_body, fresh_keyed_state,
    keyed_state_at, login_body, login_status, now_secs, post_push, post_revoke, self_revoke_coz,
    tmb_b64,
};

// ========================================================================
// 5 -- Durability: the death record survives an AppState rebuild AND a reindex
// ========================================================================
/// After a naked revoke, the resulting refusal survives BOTH a full `AppState`
/// rebuild over the same data dir (a restart) AND an in-process engine
/// `rebuild_index_from_scratch` -- proving the death record is durable and is NOT held in the
/// rebuildable index. Observed through the login gate: the revoked key stays
/// refused across both.
///
/// Behavior: green on both servers (durability is unchanged); the accept
/// precondition uses the disclosed-key shape.
#[tokio::test]
async fn death_record_survives_restart_and_reindex() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = common::write_signing_key(dir.path());
    let data_dir = dir.path().join("data");
    let pool = test_fixtures::Pool::load_default();

    let state1 = keyed_state_at(&data_dir, &key_path);
    let pid = bootstrap_golden_key_a(&state1, &pool).await;
    let pid = &pid;
    // Pre-revoke sanity: key_a logs in fine.
    assert_eq!(
        login_status(&state1, &pool, "key_a", pid).await,
        StatusCode::OK,
        "key_a must log in before the naked revoke (empirical baseline)"
    );

    let coz = self_revoke_coz(&pool, "key_a", serde_json::json!(RVK));
    let (rstatus, rjson) = post_revoke(&state1, coz).await;
    assert!(
        rstatus.is_success(),
        "the naked revoke must be accepted before durability can be tested, got {rstatus}: \
         {rjson:?}"
    );
    drop(state1);

    // Restart: a brand-new AppState over the same on-disk data dir.
    let state2 = keyed_state_at(&data_dir, &key_path);
    // Reindex in-process: rebuilds the index from blobs. A record kept only in
    // the rebuildable index would be wiped here.
    state2
        .engine
        .rebuild_index_from_scratch()
        .await
        .expect("engine rebuild");

    assert_eq!(
        login_status(&state2, &pool, "key_a", pid).await,
        StatusCode::UNAUTHORIZED,
        "the naked-revoked key must stay refused across a restart and a reindex"
    );
}

// ========================================================================
// 6 -- Login refusal + key-scoping: the dead key is refused, siblings survive
// ========================================================================
/// After a self-signed naked revoke of `key_a`, `key_a` is refused at login
/// while `golden` (untouched, still active on-chain) still logs in -- the
/// refusal is scoped to the revoked key, not the whole principal.
///
/// Behavior: green on both servers (login refusal + key-scoping unchanged).
// @docket: signon-disowned-key :: scripts/docket-run signon-disowned-key
#[tokio::test]
async fn revoked_key_refused_at_login_sibling_survives() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();
    let pid = bootstrap_golden_key_a(&state, &pool).await;
    let pid = &pid;

    // Baseline: key_a logs in before any revoke.
    assert_eq!(
        login_status(&state, &pool, "key_a", pid).await,
        StatusCode::OK,
        "key_a must log in before the naked revoke (empirical baseline)"
    );

    let coz = self_revoke_coz(&pool, "key_a", serde_json::json!(RVK));
    let (rstatus, rjson) = post_revoke(&state, coz).await;
    assert!(
        rstatus.is_success(),
        "the naked revoke must be accepted, got {rstatus}: {rjson:?}"
    );

    assert_eq!(
        login_status(&state, &pool, "key_a", pid).await,
        StatusCode::UNAUTHORIZED,
        "the naked-revoked key_a must be refused at login"
    );
    assert_eq!(
        login_status(&state, &pool, "golden", pid).await,
        StatusCode::OK,
        "an untouched sibling key of the same principal must still log in (refusal is key-scoped)"
    );
}

/// A login that names a challenge's nonce but returns no challenge (or the
/// reverse) is refused as a bad challenge, and only after the naked-revoke
/// gate: a revoked key with such a login is still reported as revoked.
///
/// Turns red if the freshness check moves ahead of the death-set gate, or a
/// half-stated challenge is read as a timestamp login. End to end: yes.
#[tokio::test]
async fn a_half_stated_challenge_is_refused_after_the_revoke_gate() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();
    let pid = bootstrap_golden_key_a(&state, &pool).await;

    // Signed with no nonce, but returning a challenge (unsigned member).
    let challenge_only = |name: &str| {
        let mut body: serde_json::Value =
            serde_json::from_str(&login_body(&pool, name, &pid.to_string(), now_secs()))
                .expect("login json");
        body["challenge"] = serde_json::json!({"pay": {"nonce": "n"}, "sig": ""});
        body.to_string()
    };
    let message = |body: String| {
        let state = state.clone();
        async move {
            let (status, json) = common::post_json(build_router(state), "/auth/login", body).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{json:?}");
            json.to_string()
        }
    };
    assert!(
        message(challenge_only("key_a")).await.contains("challenge"),
        "control: a live key's half-stated challenge is a bad challenge"
    );

    let coz = self_revoke_coz(&pool, "key_a", serde_json::json!(RVK));
    let (rstatus, _) = post_revoke(&state, coz).await;
    assert!(rstatus.is_success());
    assert!(
        message(challenge_only("key_a"))
            .await
            .contains("naked-revoked"),
        "the revoke gate answers before the freshness check"
    );
}

// ========================================================================
// 7 -- Global death across capabilities: the dead key is refused at PUSH too
// ========================================================================
/// After revoking `key_a`, a `/push` whose follow-up commit is SIGNED BY
/// `key_a` is refused -- the death is global across capabilities, not just
/// login. The refusal is a distinct auth-shaped rejection (401/403), never a
/// 2xx accept and never a 409 conflict (which would be a false green from a
/// stale-predecessor collision rather than the death gate).
///
/// Behavior: green on both servers (the push death gate is unchanged); the
/// accept precondition uses the disclosed-key shape.
#[tokio::test]
async fn revoked_key_refused_at_push() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();
    let pid = common::golden_principal_id(&pool).await;
    let pid = &pid;
    bootstrap_via_push(&state, &pool, pid, "golden", "key_a", RVK).await;

    let coz = self_revoke_coz(&pool, "key_a", serde_json::json!(RVK));
    let (rstatus, rjson) = post_revoke(&state, coz).await;
    assert!(
        rstatus.is_success(),
        "the naked revoke must be accepted before the push gate can be tested, got {rstatus}: \
         {rjson:?}"
    );

    // A follow-up commit signed by the now-dead key_a, dated after this
    // server received the revoke: the receipt time is the cutoff (#203).
    let after_receipt = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
        + 60;
    let body = followup_push_body(
        &pool,
        pid,
        "golden",
        "key_a",
        RVK,
        "key_a",
        "carol",
        after_receipt,
    )
    .await;
    let (status, json) = post_push(&state, body).await;
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN,
        "a push signed by a globally-dead key must be refused (401/403), not accepted and not a \
         409 conflict, got {status}: {json:?}"
    );
    let err = json["payload"]["error"]
        .as_str()
        .or_else(|| json["error"].as_str())
        .unwrap_or("");
    assert!(
        !err.is_empty(),
        "the push refusal must name its cause in an {{\"error\": …}} body, got {json:?}"
    );
}

/// A sibling key still pushes after another key of the principal is revoked:
/// only the dead `key_a` is refused, so `golden` authors a follow-up commit
/// normally. The push-side dual of the login key-scoping test; it pins that a
/// push death-check must not over-reach past the revoked thumbprint.
///
/// Behavior: green on both servers (push death-check is key-scoped, unchanged).
#[tokio::test]
async fn sibling_key_still_pushes_after_revoke() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();
    let pid = common::golden_principal_id(&pool).await;
    let pid = &pid;
    bootstrap_via_push(&state, &pool, pid, "golden", "key_a", RVK).await;

    let coz = self_revoke_coz(&pool, "key_a", serde_json::json!(RVK));
    let (rstatus, rjson) = post_revoke(&state, coz).await;
    assert!(
        rstatus.is_success(),
        "the naked revoke must be accepted first, got {rstatus}: {rjson:?}"
    );

    // A follow-up commit signed by the still-live golden.
    let body = followup_push_body(
        &pool,
        pid,
        "golden",
        "key_a",
        RVK,
        "golden",
        "carol",
        RVK + 100,
    )
    .await;
    let (status, json) = post_push(&state, body).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "a push signed by a live sibling key must still succeed after another key is revoked: \
         {json:?}"
    );
}

// ========================================================================
// 8 -- Global death across principals: one revoke kills the key everywhere
// ========================================================================
/// A key is dead GLOBALLY by thumbprint: one naked revoke (which names no
/// principal) refuses the key on EVERY principal that holds it, and each
/// principal's other keys keep working. `key_a` is added to two independent
/// principals (distinct genesis keys `golden` and `bob`); revoking it once
/// refuses `key_a` on both, while `golden` and `bob` still log in.
///
/// This is the decisive test between the confirmed global model and the
/// superseded principal-scoped one: a per-principal death-set would refuse
/// `key_a` on only the (unnamed) principal, leaving the other's `key_a` live.
///
/// Behavior: green on both servers (global-by-thumbprint death unchanged).
#[tokio::test]
async fn revoked_key_dead_globally_across_principals() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();
    let pid1 = common::genesis_push_id(&pool, "golden", "key_a").await;
    let pid2 = common::genesis_push_id(&pool, "bob", "key_a").await;
    let (pid1, pid2) = (&pid1, &pid2);

    // Two independent principals, distinct genesis keys, both holding key_a.
    bootstrap_via_push(&state, &pool, pid1, "golden", "key_a", RVK).await;
    bootstrap_via_push(&state, &pool, pid2, "bob", "key_a", RVK).await;

    // Baseline: key_a logs in on both principals before the revoke.
    assert_eq!(
        login_status(&state, &pool, "key_a", pid1).await,
        StatusCode::OK,
        "key_a must log in on pid1 before the revoke (empirical baseline)"
    );
    assert_eq!(
        login_status(&state, &pool, "key_a", pid2).await,
        StatusCode::OK,
        "key_a must log in on pid2 before the revoke (empirical baseline)"
    );

    // One revoke, naming no principal.
    let coz = self_revoke_coz(&pool, "key_a", serde_json::json!(RVK));
    let (rstatus, rjson) = post_revoke(&state, coz).await;
    assert!(
        rstatus.is_success(),
        "the naked revoke must be accepted, got {rstatus}: {rjson:?}"
    );

    // key_a is now refused on BOTH principals -- global death.
    assert_eq!(
        login_status(&state, &pool, "key_a", pid1).await,
        StatusCode::UNAUTHORIZED,
        "key_a must be refused on pid1 after the global revoke"
    );
    assert_eq!(
        login_status(&state, &pool, "key_a", pid2).await,
        StatusCode::UNAUTHORIZED,
        "key_a must be refused on pid2 after the global revoke (global-by-thumbprint)"
    );

    // Each principal's genesis key is untouched.
    assert_eq!(
        login_status(&state, &pool, "golden", pid1).await,
        StatusCode::OK,
        "pid1's golden key must still log in (only key_a died)"
    );
    assert_eq!(
        login_status(&state, &pool, "bob", pid2).await,
        StatusCode::OK,
        "pid2's bob key must still log in (only key_a died)"
    );
}

// ========================================================================
// 9 -- PR is unchanged: a naked revoke mutates no chain root (§6.4)
// ========================================================================
/// The principal's tip roots (`pr`, `sr`, `ar`, `cr`, `commit_count`) are
/// byte-identical before and after a naked revoke -- an uncommitted naked
/// revoke does not mutate PR.
///
/// Behavior: green on both servers (a naked revoke still mutates no PR); the
/// accept assertion (bound to the PR-unchanged property so the property is not
/// proven vacuously) uses the disclosed-key shape.
#[tokio::test]
async fn naked_revoke_does_not_mutate_pr() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();
    let pid = bootstrap_golden_key_a(&state, &pool).await;
    let pid = &pid;

    let tip_before = tip_roots(&state, pid).await;

    let coz = self_revoke_coz(&pool, "key_a", serde_json::json!(RVK));
    let (rstatus, rjson) = post_revoke(&state, coz).await;
    assert!(
        rstatus.is_success(),
        "the naked revoke must be applied for PR-unchanged to be non-vacuous, got {rstatus}: \
         {rjson:?}"
    );

    let tip_after = tip_roots(&state, pid).await;
    assert_eq!(
        tip_before, tip_after,
        "a naked revoke must not mutate any chain root (§6.4)"
    );
}

/// The tip roots that a naked revoke must leave untouched.
async fn tip_roots(state: &Arc<AppState>, pid: &PrincipalGenesis) -> serde_json::Value {
    let (status, json) =
        common::get_json(build_router(state.clone()), &format!("/tip?pg={pid}")).await;
    assert_eq!(status, StatusCode::OK, "tip must be readable: {json:?}");
    let p = common::envelope_payload(&json);
    serde_json::json!({
        "pr": p["pr"], "sr": p["sr"], "ar": p["ar"], "cr": p["cr"],
        "commit_count": p["commit_count"],
    })
}

// ========================================================================
// 10 -- A keyless server accepts and interprets a naked revoke
// ========================================================================
/// A keyless server (no signing identity of its own) still accepts and
/// interprets a naked revoke: verification is against the disclosed key, the
/// engine's global key index (presence), and the death-set, none of which needs
/// the server's signing identity. Observed directly at the endpoint (2xx),
/// since a keyless server has no login route configured.
///
/// Behavior: green on both servers (a keyless server still interprets a revoke).
#[tokio::test]
async fn keyless_server_accepts_naked_revoke() {
    let (state, _dir) = common::keyless_server();
    let pool = test_fixtures::Pool::load_default();
    bootstrap_golden_key_a(&state, &pool).await;

    let coz = self_revoke_coz(&pool, "key_a", serde_json::json!(RVK));
    let (status, json) = post_revoke(&state, coz).await;
    assert!(
        status.is_success(),
        "a keyless server must still accept and interpret a naked revoke, got {status}: {json:?}"
    );
}

// ========================================================================
// 11 -- The committed golden vector round-trips through the ingest path
// ========================================================================
/// The pinned golden naked-revoke coz (self-signed by `key_a`, disclosing
/// `key_a`'s key, valid `rvk`) is accepted by the ingest path. A silent drift in
/// the wire shape the server accepts breaks this loudly. The fixture is
/// committed alongside this suite at `tests/golden/naked_revoke_valid.json`, in
/// the disclosed-key request shape; its signature verifies against `key_a` and
/// its disclosed `pub` hashes to its `tmb`.
///
/// Behavior: green on both servers -- the merged server ignores the disclosed
/// `keys` and resolves `key_a` from the index; the reworked server binds and
/// verifies against the disclosed `keys`.
#[tokio::test]
async fn golden_naked_revoke_vector_is_accepted() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();
    bootstrap_golden_key_a(&state, &pool).await;

    let coz: serde_json::Value =
        serde_json::from_str(&golden("naked_revoke_valid.json")).expect("parse golden vector");
    // The fixture is self-consistent: a self-signed key/revoke naming key_a and
    // disclosing key_a's key.
    assert_eq!(coz["pay"]["typ"], "cyphr.me/cyphr/key/revoke");
    assert_eq!(
        coz["pay"]["tmb"].as_str(),
        Some(tmb_b64(&pool, "key_a").as_str()),
        "the golden fixture must name key_a's thumbprint (self-signed)"
    );
    assert_eq!(
        coz["keys"][0]["pub"].as_str(),
        Some(b64(&Kp::of(&pool, "key_a").pubb).as_str()),
        "the golden fixture must disclose key_a's real public key"
    );

    let (status, json) = post_revoke(&state, coz).await;
    assert!(
        status.is_success(),
        "the golden naked-revoke vector must round-trip through ingest, got {status}: {json:?}"
    );
}

/// Read a committed golden vector, flat and crate-local (mirrors
/// `tests/envelope_vectors.rs`, NOT `common::load_golden`, which resolves the
/// workspace-root `tests/golden/<category>/<name>` principal-fixture shape).
fn golden(name: &str) -> String {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}
