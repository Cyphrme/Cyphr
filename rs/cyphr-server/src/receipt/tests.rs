//! Tests that need the private state of the attestation path.
//!
//! Each drives a signing function with a tip no HTTP request can hand it
//! (a tip that went stale between two reads, a corrupted `commit_count`),
//! so none can be an integration test; each is the regression test of the
//! defect its doc names.

use std::sync::Arc;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use tempfile::TempDir;

use super::{sign_patch_envelope, sign_tip_attestation};
use crate::AppState;
use crate::auth::principal::ServerPrincipal;
use crate::config::ServerConfig;

/// A keyed, bootstrapped [`AppState`] -- mirrors
/// `tests/common/mod.rs::attestor_server()`, duplicated here (rather
/// than reused) because that helper lives in a separate
/// integration-test crate and cannot see `sign_tip_attestation`,
/// which is private to this module.
async fn attestor_state() -> (Arc<AppState>, TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = dir.path().join("signing-key.json");
    let kp = coz::Alg::Ed25519.generate_keypair();
    let file = serde_json::json!({
        "alg": kp.alg.name(),
        "pub_key": Base64UrlUnpadded::encode_string(&kp.pub_bytes),
        "v": 1,
        "prv_key": Base64UrlUnpadded::encode_string(&kp.prv_bytes),
    });
    std::fs::write(&key_path, serde_json::to_vec(&file).unwrap()).unwrap();

    let config = ServerConfig {
        data_dir: dir.path().join("data"),
        signing_key_path: Some(key_path.clone()),
        ..Default::default()
    };
    let mut state = crate::open_roomy(config).expect("keyed AppState opens");
    let identity = state.identity().cloned().expect("keyed state has identity");

    // `state.attestor_identity()` (what `sign_tip_attestation` gates
    // on) requires BOTH `identity` and `principal` to be `Some` --
    // bootstrap the server's own principal purely to satisfy that
    // gate. The fixture tip each test below actually signs comes from
    // a SEPARATE, purpose-built genesis push (`push_test_genesis`),
    // not the server's own chain, so it goes through the same
    // blob-only genesis read (`submit_commit` with no `Genesis`) a
    // real client request does.
    let sp = ServerPrincipal::create(&state.engine, identity, &key_path)
        .await
        .expect("bootstrap the server principal");
    state.establish(Arc::new(sp)).expect("keyed");

    (Arc::new(state), dir)
}

/// Push a minimal, data-free genesis commit for a fresh principal
/// through the engine directly -- a genesis key that creates itself and
/// one further key, then signs the `principal/create` and
/// `commit/create` (SPEC 5.1), every `key/create` disclosing its key
/// so `submit_commit` reads the genesis from the blobs alone. Mirrors
/// `tests/common/mod.rs::build_genesis_push_body`'s wire shape,
/// duplicated here (with freshly generated keypairs rather than the
/// shared `test_fixtures` pool) because that helper lives in the
/// separate integration-test crate this unit-test module cannot depend
/// on.
///
/// Returns the principal id the genesis derives (its PG, SPEC 5.1), the
/// only id the engine accepts for this commit.
async fn push_test_genesis(state: &AppState, now: i64) -> cyphr::PrincipalGenesis {
    push_test_genesis_full(state, now).await.principal_id
}

/// A pushed genesis, with the live principal and the key that can sign
/// its next commit.
struct PushedGenesis {
    principal_id: cyphr::PrincipalGenesis,
    principal: cyphr::Principal,
    golden_kp: coz::KeyPair,
}

async fn push_test_genesis_full(state: &AppState, now: i64) -> PushedGenesis {
    let key_of = |kp: &coz::KeyPair| {
        let tmb = kp
            .alg
            .compute_thumbprint(&kp.pub_bytes)
            .expect("thumbprint");
        let key = cyphr::Key::new(kp.alg.name().to_string(), tmb.clone(), kp.pub_bytes.clone())
            .expect("key binds its tmb");
        (key, tmb)
    };
    let golden_kp = coz::Alg::Ed25519.generate_keypair();
    let (golden_key, golden_tmb) = key_of(&golden_kp);
    let (new_key, _) = key_of(&coz::Alg::Ed25519.generate_keypair());

    let mut principal = cyphr::Principal::implicit(golden_key)
        .await
        .expect("genesis");
    principal
        .commit_genesis(
            &cyphr::signer::SoftwareSigner::new(
                golden_kp.alg.name(),
                &golden_kp.prv_bytes,
                &golden_kp.pub_bytes,
                &golden_tmb,
            ),
            &[new_key],
            now,
            "cyphr.me",
        )
        .await
        .expect("genesis commits");
    let bundle = test_fixtures::bundle::last_commit_bundle(&principal).expect("bundle");
    let principal_id = test_fixtures::bundle::genesis_id(&bundle).expect("genesis PG");

    state
        .engine
        .submit_commit(
            &principal_id,
            None,
            &bundle.decode_commit().expect("a commit"),
        )
        .await
        .expect("genesis push succeeds");
    PushedGenesis {
        principal_id,
        principal,
        golden_kp,
    }
}

/// Push a second commit (`key/create` of a fresh key, signed by the
/// genesis key) onto a [`PushedGenesis`], moving the index tip.
async fn push_second_commit(state: &AppState, g: PushedGenesis, now: i64) {
    let PushedGenesis {
        principal_id,
        mut principal,
        golden_kp,
        ..
    } = g;
    let new_kp = coz::Alg::Ed25519.generate_keypair();
    let new_tmb = new_kp
        .alg
        .compute_thumbprint(&new_kp.pub_bytes)
        .expect("thumbprint");
    let golden_tmb = golden_kp
        .alg
        .compute_thumbprint(&golden_kp.pub_bytes)
        .expect("thumbprint");
    let mut fields = serde_json::Map::new();
    fields.insert(
        "id".into(),
        Base64UrlUnpadded::encode_string(new_tmb.as_bytes()).into(),
    );
    let draft = cyphr::CozDraft::new(
        "cyphr.me/cyphr/key/create",
        now,
        fields,
        cyphr::PayEncoding::Canonical,
    );
    let golden = cyphr::signer::SoftwareSigner::new(
        golden_kp.alg.name(),
        &golden_kp.prv_bytes,
        &golden_kp.pub_bytes,
        &golden_tmb,
    );
    let new_key = cyphr::Key::new(
        new_kp.alg.name().to_string(),
        new_tmb.clone(),
        new_kp.pub_bytes.clone(),
    )
    .expect("key binds its tmb")
    .with_first_seen(now);
    let mut scope = principal.begin_commit();
    scope
        .sign_apply(&draft, &golden, Some(new_key))
        .await
        .expect("key/create signs and verifies");
    scope
        .finalize_with_software(&golden, now, "cyphr.me")
        .await
        .expect("second commit finalizes");
    let bundle = test_fixtures::bundle::last_commit_bundle(&principal).expect("bundle");
    state
        .engine
        .submit_commit(
            &principal_id,
            None,
            &bundle.decode_commit().expect("a commit"),
        )
        .await
        .expect("second push succeeds");
}

/// Regression: an attestation derived its roots from the principal's current
/// chain, so a stale tip was answered with a newer commit's roots or a 500.
/// (Fixed in 814cc6f6.)
/// An attestation is of the commit the tip names, whatever
/// has landed since it was read -- the race `GET /tip` and `GET /patch`
/// have between reading the index tip and deriving its roots. Roots are
/// derived at the commit, never from the principal's current chain, so
/// a stale tip attests itself (sequence 0, its own roots), is not a 500,
/// and is never answered with a newer commit's roots. Red where the
/// attestation moves to the newer tip (the retry the budget loop did).
#[tokio::test]
async fn a_stale_tip_attests_the_commit_it_names() {
    let (state, _dir) = attestor_state().await;
    let g = push_test_genesis_full(&state, 1_700_300_000).await;
    let principal_id = g.principal_id.clone();
    let t1 = state
        .engine
        .get_tip(&principal_id)
        .await
        .expect("get_tip")
        .expect("tip");
    push_second_commit(&state, g, 1_700_300_100).await;
    let t2 = state
        .engine
        .get_tip(&principal_id)
        .await
        .expect("get_tip")
        .expect("tip");
    assert_ne!(
        t1.commit_id, t2.commit_id,
        "the second commit moved the tip"
    );

    let attested = sign_tip_attestation(&state, &t1)
        .await
        .expect("a stale tip is attested, not a 500")
        .expect("keyed server signs");
    assert_eq!(attested.pay["commit_id"], serde_json::json!(t1.commit_id));
    assert_eq!(attested.pay["sequence"], serde_json::json!(0));
    assert_eq!(attested.pay["roots"]["pr"], serde_json::json!(t1.pr));
    assert_ne!(t1.pr, t2.pr, "the newer commit has other roots");
}

/// Regression: `/patch` compared the attested tip with a tip read after the
/// entries, so a commit landing between the two reads signed an envelope
/// whose entries ended at the older commit (fixed in 79e221ae). `/patch` signs only a range that
/// reaches the attested tip. The
/// tip is read after the entries, so a commit landing between the two
/// reads leaves entries ending at the older commit while the tip is
/// newer. Red when such a response is signed anyway.
#[tokio::test]
async fn patch_envelope_unsigned_when_a_commit_lands_after_the_entries() {
    let (state, _dir) = attestor_state().await;
    let g = push_test_genesis_full(&state, 1_700_400_000).await;
    let principal_id = g.principal_id.clone();
    let served = state
        .engine
        .get_patch(&principal_id, None, None)
        .await
        .expect("get_patch");
    let served_end = served.entries.last().map(|e| e.commit.commit_id.clone());
    push_second_commit(&state, g, 1_700_400_100).await;
    let later = state
        .engine
        .get_tip(&principal_id)
        .await
        .expect("get_tip")
        .expect("tip");
    assert_ne!(served_end.as_ref(), Some(&later.commit_id));

    let coz = sign_patch_envelope(
        &state,
        &later,
        &principal_id,
        false,
        served_end.as_ref(),
        None,
    )
    .await;
    assert!(coz.is_none(), "entries end before the attested tip");

    // Control: a range that does reach the tip is signed.
    let full = state
        .engine
        .get_patch(&principal_id, None, None)
        .await
        .expect("get_patch");
    let end = full.entries.last().map(|e| e.commit.commit_id.clone());
    let coz = sign_patch_envelope(&state, &later, &principal_id, false, end.as_ref(), None).await;
    assert!(coz.is_some(), "a range reaching the tip is attested");
}

/// Regression: the same defect for an anchored request that serves no
/// entries. Such a request is signed only when the
/// anchor is the attested tip. Red when it is signed against a tip that
/// moved past the anchor.
#[tokio::test]
async fn patch_envelope_empty_range_signs_only_at_the_anchor() {
    let (state, _dir) = attestor_state().await;
    let g = push_test_genesis_full(&state, 1_700_500_000).await;
    let principal_id = g.principal_id.clone();
    let t1 = state
        .engine
        .get_tip(&principal_id)
        .await
        .expect("get_tip")
        .expect("tip");
    let after_t1 = t1.commit_count;
    push_second_commit(&state, g, 1_700_500_100).await;
    let t2 = state
        .engine
        .get_tip(&principal_id)
        .await
        .expect("get_tip")
        .expect("tip");

    // Nothing served after t1, but the tip is t2: the empty range does
    // not reach it.
    let stale = sign_patch_envelope(&state, &t2, &principal_id, false, None, Some(after_t1)).await;
    assert!(stale.is_none(), "anchor t1 is not the attested tip t2");

    // Caught up: the anchor is the attested tip.
    let fresh = sign_patch_envelope(
        &state,
        &t2,
        &principal_id,
        false,
        None,
        Some(t2.commit_count),
    )
    .await;
    assert!(fresh.is_some(), "anchor at the tip is attested");
}

/// RED: a [`TipState`] reporting `commit_count == 0` -- unreachable
/// via the real commit-ingestion path today, but nothing in the TYPE
/// enforces that, which is exactly #98/#156's complaint -- must never
/// let `sign_tip_attestation` sign a receipt at all, and must never
/// panic doing so.
///
/// Once the subtraction is checked, this test passes either
/// because the call returns an explicit error or because it falls
/// back to unsigned (`Ok(None)`) -- either is an acceptable "typed
/// absence"; the exact representation is left open, and only signing a
/// receipt at all is disallowed.
///
/// Driven through `tokio::spawn` (not an in-place `.await`) so a
/// debug-mode overflow panic is CAUGHT as a `JoinError` rather than
/// aborting the test process outright -- this must fail loudly under
/// plain `cargo test` (the debug profile most contributors run), not
/// only under `--release`, binding both consequences the issues name
/// (a debug panic and a release-mode `u64::MAX` wrap) under one
/// property.
#[tokio::test]
async fn sign_tip_attestation_zero_commit_count_never_wraps_or_panics() {
    let (state, _dir) = attestor_state().await;
    let principal_id = push_test_genesis(&state, 1_700_200_100).await;

    let real_tip = state
        .engine
        .get_tip(&principal_id)
        .await
        .expect("get_tip")
        .expect("a real tip exists after the genesis push");

    // A hand-corrupted copy of a REAL, otherwise-consistent tip: every
    // root still matches what `attested_roots` re-derives from the
    // chain (so its index-disagreement check does not fail before the
    // subtraction runs), with only `commit_count` forced to the
    // claimed-unreachable value.
    let mut corrupted = real_tip.clone();
    corrupted.commit_count = 0;

    let state_for_task = Arc::clone(&state);
    let outcome =
        tokio::spawn(async move { sign_tip_attestation(&state_for_task, &corrupted).await }).await;

    match outcome {
        Err(join_err) => {
            panic!("commit_count == 0 must not panic (a debug-mode u64 underflow trap): {join_err}")
        },
        Ok(Ok(Some(signed))) => {
            let sequence = signed.pay["sequence"].clone();
            panic!(
                "commit_count == 0 must never produce a signed receipt at all (a typed absence is \
                 required, not a value) -- got a signed sequence claim: {sequence}"
            );
        },
        Ok(Ok(None)) | Ok(Err(_)) => {
            // Acceptable: refused to sign, one way or the other -- the
            // exact representation is left open.
        },
    }
}
