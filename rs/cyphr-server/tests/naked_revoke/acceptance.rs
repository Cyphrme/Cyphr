//! A self-signed naked revoke is accepted; keyless, singular and forged bodies are not.

use axum::http::StatusCode;
use test_fixtures::Pool;

use crate::common;
use crate::support::{
    RVK, RecordJson, assert_rejected, bootstrap_golden_key_a, fresh_keyed_state, login_status,
    post_revoke, revoke_body, self_revoke_coz, tmb_b64,
};

impl<B, I, S> RecordJson for cyphr_storage::engine::StorageEngine<B, I, S>
where
    B: cyphr_storage::blob::BlobStore,
    I: cyphr_storage::index::Indexer + cyphr_storage::index::IndexerWrite,
    S: cyphr::eml::Storage,
{
    async fn record_revoke_json(
        &self,
        envelope: &serde_json::Value,
        wrt: i64,
    ) -> Result<(), cyphr_storage::engine::EngineError> {
        let bytes = serde_json::to_vec(envelope).expect("an envelope serializes");
        let revoke = cyphr::revoke::parse_naked_revoke(&bytes)
            .and_then(cyphr::revoke::ParsedRevoke::verify)
            .map_err(|e| cyphr_storage::engine::EngineError::InvalidInput(e.to_string()))?;
        self.note_revoke(revoke.tmb(), &bytes, cyphr::revoke::Cutoff(wrt))
            .await
    }
}

/// A self-signed naked revoke that discloses NO key -- the pre-disclosure bare
/// `{pay, sig}` shape. Otherwise valid (correct self-signature, valid `rvk`);
/// the disclosed-key model must reject it for lacking the required `keys`.
fn self_revoke_coz_bare(
    pool: &Pool,
    signer_name: &str,
    rvk: serde_json::Value,
) -> serde_json::Value {
    let tmb = tmb_b64(pool, signer_name);
    revoke_body(pool, &tmb, signer_name, None, rvk)
}

// ========================================================================
// 1 -- Accept a valid self-signed naked revoke (self-signed-only accepts)
// ========================================================================
/// A well-formed self-signed `key/revoke` disclosing its own key, with a valid
/// `rvk`, is accepted (2xx). Its response names `revoked_tmb` and carries
/// neither the deleted `principal_id` nor the deleted `kind`.
///
/// Behavior: preserved by the disclosed-key rework -- a valid self-signed
/// revoke stays accepted (green on both the merged and reworked server), now
/// carrying its disclosed key. The load-bearing behavioral change is exercised
/// by the poisoned-index and keyless-body tests below.
#[tokio::test]
async fn accepts_valid_self_signed_naked_revoke() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();
    bootstrap_golden_key_a(&state, &pool).await;

    let coz = self_revoke_coz(&pool, "key_a", serde_json::json!(RVK));
    let (status, json) = post_revoke(&state, coz).await;
    assert!(
        status.is_success(),
        "a valid self-signed naked revoke must be accepted (2xx), got {status}: {json:?}"
    );

    let payload = common::envelope_payload(&json);
    assert_eq!(
        payload["revoked_tmb"].as_str(),
        Some(tmb_b64(&pool, "key_a").as_str()),
        "the accept response must name the revoked key's thumbprint: {json:?}"
    );
    assert!(
        payload.get("principal_id").is_none(),
        "the response must not carry the deleted principal_id field: {json:?}"
    );
    assert!(
        payload.get("kind").is_none(),
        "the response must not carry the deleted self/third-party kind field: {json:?}"
    );
}

// ========================================================================
// 2 -- The disclosed-key defenses: keyless body, forge paths, availability
// ========================================================================
/// A revoke body that discloses NO `keys` is rejected (the disclosed key is
/// REQUIRED under the reworked model): a bare `{pay, sig}`, otherwise a valid
/// self-signed revoke, must be refused for lacking the disclosed key.
///
/// Red baseline (merged, index-based server): the bare `{pay, sig}` IS the shape
/// the merged handler accepts -- it resolves `tmb -> pub` through the index and
/// verifies the self-signature -- so this otherwise-valid revoke is ACCEPTED
/// (2xx). `assert_rejected` therefore fails against the merged server: the
/// requirement to disclose the key is the missing behavior.
#[tokio::test]
async fn keyless_revoke_body_is_rejected() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();
    bootstrap_golden_key_a(&state, &pool).await;

    let coz = self_revoke_coz_bare(&pool, "key_a", serde_json::json!(RVK));
    let (status, json) = post_revoke(&state, coz).await;
    assert_rejected(
        status,
        &json,
        "naked revoke body that discloses no public key",
    );
}

/// SPEC 4.6.1 prohibits the singular `key`: an otherwise valid self-signed
/// revoke that carries `key` beside `keys` is refused (400), because the route
/// hands the body to core's rule as received.
#[tokio::test]
async fn singular_key_beside_keys_is_rejected() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();
    bootstrap_golden_key_a(&state, &pool).await;

    let mut coz = self_revoke_coz(&pool, "key_a", serde_json::json!(RVK));
    coz["key"] = coz["keys"][0].clone();
    let (status, json) = post_revoke(&state, coz).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "key beside keys: {json:?}");
}

/// FORGE STAYS CLOSED (bind path): a revoke naming the victim's `tmb` but
/// disclosing a NON-victim key (`H(disclosed) != victim tmb`) is rejected, and
/// the victim key stays alive. The attacker `alice` discloses her own key and
/// signs with it, naming the victim `key_a`'s thumbprint.
///
/// Behavior: green on both servers, but by DIFFERENT paths -- the reworked
/// server rejects at the BIND (`H(alice pub) != key_a tmb`, 400) before any
/// signature check; the merged server ignores the disclosed key, resolves
/// `key_a`'s real pub from the (unpoisoned) index, and rejects when alice's
/// signature fails against it (401). This pins that the bind alone refuses a
/// mismatched disclosed key.
#[tokio::test]
async fn forge_disclosing_non_victim_key_is_rejected() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();
    let pid = bootstrap_golden_key_a(&state, &pool).await;
    let pid = &pid;

    let coz = revoke_body(
        &pool,
        &tmb_b64(&pool, "key_a"),
        "alice",
        Some("alice"),
        serde_json::json!(RVK),
    );
    let (status, json) = post_revoke(&state, coz).await;
    assert_rejected(
        status,
        &json,
        "revoke naming the victim tmb but disclosing a non-victim key",
    );

    // The victim's real key is untouched.
    assert_eq!(
        login_status(&state, &pool, "key_a", pid).await,
        StatusCode::OK,
        "the victim key must stay alive after the mismatched-disclosure forge is rejected"
    );
}

/// FORGE STAYS CLOSED (signature path): a revoke disclosing the victim's REAL
/// key (public, so anyone can present it) but signed by an ATTACKER key is
/// rejected, and the victim key stays alive. `golden` (a valid sibling key of
/// the same principal) signs a revoke naming `key_a` and discloses `key_a`'s
/// real pub -- the disclosure binds, but the signature does not verify against
/// it. This single signature check IS the self-signed-only rule; even a sibling
/// key cannot revoke another.
///
/// Behavior: green on both servers (the merged server rejects the non-self
/// signature against the honest indexed pub; the reworked server rejects it
/// against the disclosed pub, 401). Pins that binding the disclosure does not
/// weaken the self-signed-only requirement.
#[tokio::test]
async fn forge_disclosing_victim_key_signed_by_other_is_rejected() {
    let (state, _dir) = fresh_keyed_state();
    let pool = test_fixtures::Pool::load_default();
    let pid = bootstrap_golden_key_a(&state, &pool).await;
    let pid = &pid;

    let coz = revoke_body(
        &pool,
        &tmb_b64(&pool, "key_a"),
        "golden",
        Some("key_a"),
        serde_json::json!(RVK),
    );
    let (status, json) = post_revoke(&state, coz).await;
    assert_rejected(
        status,
        &json,
        "revoke disclosing the victim key but signed by a different key",
    );

    assert_eq!(
        login_status(&state, &pool, "key_a", pid).await,
        StatusCode::OK,
        "the victim key must stay alive after the wrong-signer forge is rejected"
    );
}
