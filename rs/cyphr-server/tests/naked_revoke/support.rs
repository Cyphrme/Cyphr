//! Keyed states, signed revokes and request builders shared by the naked-revoke tests.

use std::path::Path;
use std::sync::Arc;

use axum::http::StatusCode;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::PrincipalGenesis;
use cyphr_server::config::ServerConfig;
use cyphr_server::{AppState, build_router};
use tempfile::TempDir;
use test_fixtures::Pool;
use test_fixtures::kit::{Kp, b64};

use crate::common;

/// The engine's `note_revoke` fed the JSON envelope these tests
/// build, parsed by the core's own reader first, as a route does.
pub(crate) trait RecordJson {
    async fn record_revoke_json(
        &self,
        envelope: &serde_json::Value,
        wrt: i64,
    ) -> Result<(), cyphr_storage::engine::EngineError>;
}

/// The naked-revoke endpoint (see the module-level contract).
pub(crate) const REVOKE_URI: &str = "/revoke";

/// The audience keyed states name so their login route accepts logins.
pub(crate) const AUDIENCE: &str = "cyphr.me";

/// A fixed, valid `rvk`/`now` (positive, well under 2^53-1): the timestamp a
/// naked revoke declares. Reused so signatures are reproducible across a test.
pub(crate) const RVK: i64 = 1_700_000_000;

// ========================================================================
// State + bootstrap helpers
// ========================================================================
/// A keyed `AppState` (fresh Ed25519 signing identity, an audience) over
/// `data_dir`, reusing the signing key at `key_path`. Reusing the same
/// `key_path` across constructions is what lets the restart test rebuild the
/// *same* server over the same data dir.
pub(crate) fn keyed_state_at(data_dir: &Path, key_path: &Path) -> Arc<AppState> {
    let config = ServerConfig {
        data_dir: data_dir.to_path_buf(),
        signing_key_path: Some(key_path.to_path_buf()),
        audience: Some(AUDIENCE.to_string()),
        ..Default::default()
    };
    Arc::new(common::app_state(config).expect("open keyed AppState"))
}

/// A fresh keyed state plus the `TempDir` backing it. Hold the guard for the
/// test's lifetime (dropping it deletes the on-disk store).
pub(crate) fn fresh_keyed_state() -> (Arc<AppState>, TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = common::write_signing_key(dir.path());
    let state = keyed_state_at(&dir.path().join("data"), &key_path);
    (state, dir)
}

/// Bootstrap a principal with genesis `golden` plus an added active key
/// `key_a`, both active, through the real `/push` wire path -- so `golden`
/// and `key_a` are genuinely active keys of this exact principal AND indexed
/// globally. Returns the principal's genesis-derived id (SPEC 3.1).
pub(crate) async fn bootstrap_golden_key_a(state: &Arc<AppState>, pool: &Pool) -> PrincipalGenesis {
    let pid = common::golden_principal_id(pool).await;
    let body = common::build_genesis_push_body(pool, &pid, RVK).await;
    let (status, json) = common::post_json(build_router(state.clone()), "/push", body).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "bootstrap push must create the principal: {json:?}"
    );
    pid
}

// ========================================================================
// Coz + request builders (disclosed-key shape)
// ========================================================================
/// Sign `pay` with pool key `signer_name` and return the base64url signature.
pub(crate) fn sign_pay(pool: &Pool, signer_name: &str, pay: &serde_json::Value) -> String {
    let signer = Kp::of(pool, signer_name);
    let prv = signer.prv();
    let pay_vec = serde_json::to_vec(pay).expect("serialize pay");
    // Below the range-checked coz signer, which refuses an out-of-range `rvk`: tests
    // here sign malformed pays so the verifier's refusal is what they pin.
    let (sig, _cad) =
        test_fixtures::sign_unchecked(&signer.alg, prv, &pay_vec).expect("signing supported");
    Base64UrlUnpadded::encode_string(&sig)
}

/// The disclosed `{ "alg", "pub" }` key block for pool key `name` -- the
/// REQUIRED `keys` field of a disclosed-key naked revoke, in the wire shape the
/// server parses (`pub` is the base64url public key).
pub(crate) fn disclosed_key(pool: &Pool, name: &str) -> serde_json::Value {
    let k = Kp::of(pool, name);
    serde_json::json!({ "alg": k.alg, "pub": b64(&k.pubb) })
}

/// Wrap a custom `pay` signed by `signer_name` as a bare `{pay, sig}` body --
/// the pre-disclosure shape that discloses NO key.
pub(crate) fn sign_coz(
    pool: &Pool,
    signer_name: &str,
    pay: serde_json::Value,
) -> serde_json::Value {
    let sig = sign_pay(pool, signer_name, &pay);
    serde_json::json!({ "pay": pay, "sig": sig })
}

/// As [`sign_coz`], additionally disclosing `disclosed_name`'s `{alg, pub}` as
/// the REQUIRED `keys` field -- the disclosed-key request shape.
pub(crate) fn sign_coz_disclosed(
    pool: &Pool,
    signer_name: &str,
    pay: serde_json::Value,
    disclosed_name: &str,
) -> serde_json::Value {
    let mut body = sign_coz(pool, signer_name, pay);
    body.as_object_mut().unwrap().insert(
        "keys".to_string(),
        serde_json::json!([disclosed_key(pool, disclosed_name)]),
    );
    body
}

/// A `key/revoke` request naming `named_tmb_b64` as the revoked key, signed by
/// `signer_name`. `disclosed` selects the `keys` field: `Some(name)` discloses
/// that pool key's `{alg, pub}` (the required disclosed-key shape); `None`
/// omits `keys` entirely (the bare shape the model must reject).
///
/// The three axes -- named `tmb`, signing key, disclosed key -- are independent
/// so the forge and availability tests can drive each rejection path in
/// isolation: bind fails when the disclosed key does not hash to the named
/// `tmb`; the signature check fails when the signer is not the disclosed key.
pub(crate) fn revoke_body(
    pool: &Pool,
    named_tmb_b64: &str,
    signer_name: &str,
    disclosed: Option<&str>,
    rvk: serde_json::Value,
) -> serde_json::Value {
    let signer = Kp::of(pool, signer_name);
    let pay = serde_json::json!({
        "alg": signer.alg,
        "now": rvk,
        "rvk": rvk,
        "tmb": named_tmb_b64,
        "typ": "cyphr.me/cyphr/key/revoke",
    });
    match disclosed {
        Some(name) => sign_coz_disclosed(pool, signer_name, pay, name),
        None => sign_coz(pool, signer_name, pay),
    }
}

/// A valid self-signed naked revoke: `signer_name` revokes *itself* (`pay.tmb`
/// is the signer's own thumbprint) AND discloses its own key -- the confirmed
/// §6.4 self-revoke shape. `rvk` overridable to exercise the malformed-`rvk`
/// matrix and the pre-signed `rvk`=1 case.
pub(crate) fn self_revoke_coz(
    pool: &Pool,
    signer_name: &str,
    rvk: serde_json::Value,
) -> serde_json::Value {
    let tmb = tmb_b64(pool, signer_name);
    revoke_body(pool, &tmb, signer_name, Some(signer_name), rvk)
}

/// The base64url thumbprint of pool key `name`.
pub(crate) fn tmb_b64(pool: &Pool, name: &str) -> String {
    pool.get(name)
        .expect("key in pool")
        .compute_tmb_b64()
        .expect("tmb")
}

/// POST a naked-revoke body to `/revoke` and return the status + parsed body.
pub(crate) async fn post_revoke(
    state: &Arc<AppState>,
    coz: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    common::post_json(build_router(state.clone()), REVOKE_URI, coz.to_string()).await
}

/// Assert the response is a distinct client-error rejection with a described
/// cause -- never a 2xx accept, a 5xx fault, or an empty route/parse miss.
pub(crate) fn assert_rejected(status: StatusCode, json: &serde_json::Value, case: &str) {
    assert!(
        status.is_client_error(),
        "{case}: must be a 4xx rejection (not a 2xx accept, not a 5xx fault), got {status}: \
         {json:?}"
    );
    let err = json["payload"]["error"]
        .as_str()
        .or_else(|| json["error"].as_str())
        .unwrap_or("");
    assert!(
        !err.is_empty(),
        "{case}: rejection must name its cause in an {{\"error\": …}} body, got {json:?}"
    );
}

// ========================================================================
// Login helpers (timestamp flow; ported from tests/login.rs, a separate
// integration crate that cannot be imported)
// ========================================================================
/// Current wall-clock Unix seconds, so a signed login `now` lands in-window.
pub(crate) fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// A signed timestamp-flow login body for `signer_name` claiming principal
/// `claimed_pr`, naming `AUDIENCE`.
pub(crate) fn login_body(pool: &Pool, signer_name: &str, claimed_pr: &str, now: i64) -> String {
    let signer = Kp::of(pool, signer_name);
    let prv = signer.prv();
    let tmb = signer.tmb.clone();

    let mut pay = coz::Pay::new();
    pay.alg = Some(signer.alg.clone());
    pay.now = Some(now);
    pay.tmb = Some(tmb);
    pay.typ = Some(format!("{AUDIENCE}/user/login/request/create"));
    pay.extra.insert(
        "pg".to_string(),
        serde_json::Value::String(claimed_pr.into()),
    );

    let pay_bytes = serde_json::to_vec(&pay).unwrap();
    let (sig, _cad) =
        test_fixtures::sign_unchecked(&signer.alg, prv, &pay_bytes).expect("sign login");
    serde_json::to_string(&coz::CozJson {
        pay: serde_json::to_value(&pay).unwrap(),
        sig,
    })
    .unwrap()
}

/// POST a login for `signer` claiming `pid` and return only the status.
pub(crate) async fn login_status(
    state: &Arc<AppState>,
    pool: &Pool,
    signer: &str,
    pid: &PrincipalGenesis,
) -> StatusCode {
    let body = login_body(pool, signer, &pid.to_string(), now_secs());
    let (status, _) = common::post_json(build_router(state.clone()), "/auth/login", body).await;
    status
}

// ========================================================================
// Push helpers (a follow-up commit signed by a named key, so a *dead* signing
// key can be exercised at the push gate).
// ========================================================================
/// Bootstrap `pid` over real HTTP with its genesis commit (SPEC 5.1), in
/// which `genesis_name` creates itself and `added_name`. `pid` must be that
/// genesis's PG (`common::genesis_push_id`).
pub(crate) async fn bootstrap_via_push(
    state: &Arc<AppState>,
    pool: &Pool,
    pid: &PrincipalGenesis,
    genesis_name: &str,
    added_name: &str,
    now: i64,
) {
    let body = common::build_genesis_push_body_with(pool, genesis_name, added_name, pid, now).await;
    let (status, json) = common::post_json(build_router(state.clone()), "/push", body).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "genesis bootstrap push for {pid} must succeed: {json:?}"
    );
}

/// Build a follow-up push body for the existing `pid` (bootstrapped by
/// [`bootstrap_via_push`] with `genesis_name` + `genesis_added` at
/// `genesis_now`): a fresh "add `added_name`" commit signed by
/// `signer_name`, chained onto the genesis commit. The signing key
/// `signer_name` is the one the push gate must death-check.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn followup_push_body(
    pool: &Pool,
    pid: &PrincipalGenesis,
    genesis_name: &str,
    genesis_added: &str,
    genesis_now: i64,
    signer_name: &str,
    added_name: &str,
    now: i64,
) -> String {
    let principal =
        common::genesis_pushed_principal(pool, genesis_name, genesis_added, genesis_now).await;
    let bundle =
        common::sign_key_create_commit(principal, pool, signer_name, added_name, now).await;
    common::push_body(pid, &bundle)
}

pub(crate) async fn post_push(
    state: &Arc<AppState>,
    body: String,
) -> (StatusCode, serde_json::Value) {
    common::post_json(build_router(state.clone()), "/push", body).await
}
