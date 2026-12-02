//! A principal that merely lists the server's public key is not the server's
//! principal. Adding a key needs no proof of possession, so anyone can add
//! the server's public key to a principal of their own; the server finds its
//! own principal as the one whose chain its key has closed a commit of.
//!
//! Red before: `ServerPrincipal::find` took every principal with the key
//! active, so a foreign principal listing it was found as the server (stored
//! first) or made the boot ambiguous (stored after).

use axum::http::StatusCode;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::PrincipalGenesis;
use cyphr::replay::WireBundle;
use cyphr_server::auth::ServerIdentity;
use cyphr_server::auth::principal::ServerPrincipal;
use cyphr_server::build_router;

mod common;

use common::{
    build_genesis_push_body, genesis_pushed_principal, golden_principal_id, keyed_appstate,
    load_pool, post_json, push_body, write_signing_key,
};

const T: i64 = 1_700_000_000;

/// A commit on `principal` in which pool key `golden` adds the server's
/// public key, which the server never signed.
async fn golden_adds(
    mut principal: cyphr::Principal,
    pool: &test_fixtures::Pool,
    server: &ServerIdentity,
    now: i64,
) -> WireBundle {
    let signer = pool.get("golden").expect("golden");
    let new_key = server.signing_key().expect("a key").with_first_seen(now);
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": signer.alg,
        "id": new_key.tmb().to_b64(),
        "now": now,
        "tmb": signer.compute_tmb_b64().expect("tmb"),
        "typ": "cyphr.me/cyphr/key/create",
    }))
    .expect("pay");
    let prv = Base64UrlUnpadded::decode_vec(signer.prv.as_ref().expect("prv")).expect("prv");
    let pubb = Base64UrlUnpadded::decode_vec(&signer.pub_key).expect("pub");
    let (sig, cad) = coz::sign_json(&pay, &signer.alg, &prv, &pubb).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &signer.alg).expect("czd");
    let mut scope = principal.begin_commit();
    scope
        .verify_and_apply(&pay, &sig, czd, Some(new_key))
        .expect("applies");
    let tmb = coz::Thumbprint::from_bytes(
        Base64UrlUnpadded::decode_vec(&signer.compute_tmb_b64().expect("tmb")).expect("tmb"),
    );
    scope
        .finalize_with_software(
            &cyphr::signer::SoftwareSigner::new(&signer.alg, &prv, &pubb, &tmb),
            now,
            "cyphr.me",
        )
        .await
        .expect("finalizes");
    test_fixtures::bundle::last_commit_bundle(&principal).expect("bundle")
}

/// Push the foreign principal (genesis, then the commit listing the server's
/// key) to `state`'s router.
async fn push_foreign(
    state: &std::sync::Arc<cyphr_server::AppState>,
    server: &ServerIdentity,
) -> PrincipalGenesis {
    let pool = load_pool();
    let id = golden_principal_id(&pool).await;
    let app = build_router(state.clone());
    let (status, reply) = post_json(
        app.clone(),
        "/push",
        build_genesis_push_body(&pool, &id, T).await,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reply:?}");
    let principal = genesis_pushed_principal(&pool, "golden", "key_a", T).await;
    let bundle = golden_adds(principal, &pool, server, T + 10).await;
    let (status, reply) = post_json(app, "/push", push_body(&id, &bundle)).await;
    assert_eq!(status, StatusCode::CREATED, "{reply:?}");
    id
}

/// Claim: whether the foreign principal is stored before the server first
/// boots or after it, the server's principal is its own, the same one at
/// every restart.
/// End-to-end: yes (real engine, a push of the foreign chain). Turns red if a
/// principal that lists the key is taken as the server or blocks the boot.
#[tokio::test]
async fn a_principal_that_lists_the_key_is_not_the_server() {
    for foreign_first in [true, false] {
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = write_signing_key(dir.path());
        let data = dir.path().join("data");
        let boot = || async {
            let state = std::sync::Arc::new(keyed_appstate(&data, &key_path));
            let identity = state.identity().cloned().expect("keyed");
            (state, identity)
        };
        let (state, identity) = boot().await;
        let foreign = if foreign_first {
            Some(push_foreign(&state, &identity).await)
        } else {
            None
        };
        let first = ServerPrincipal::bootstrap(&state.engine, identity.clone(), &key_path)
            .await
            .expect("the server bootstraps beside a foreign listing");
        let foreign = match foreign {
            Some(f) => f,
            None => push_foreign(&state, &identity).await,
        };
        assert_ne!(
            first.pg(),
            &foreign,
            "the foreign principal is not the server"
        );
        drop((state, identity));

        let (state, identity) = boot().await;
        let again = ServerPrincipal::bootstrap(&state.engine, identity, &key_path)
            .await
            .expect("a restart finds the server's own principal");
        assert_eq!(again.pg(), first.pg(), "the same principal at a restart");
    }
}
