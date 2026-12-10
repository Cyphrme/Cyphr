//! Adversarial sweep (AS1) of the server routes: attacks reproduced end to
//! end over TCP, each a red test owned by the node that fixes it.

use std::sync::{Arc, Mutex};

use axum::response::IntoResponse as _;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::replay::WireBundle;
use cyphr_server::config::{ServerConfig, ServerMode};
use test_fixtures::kit::wall_clock;
use tower::ServiceExt as _;

/// `statement` (`{kind, coz: {pay, sig}}`) re-signed by the authority's own key with its
/// `now` moved to `now`: the statement the authority signed at `now`.
fn signed_at(statement: &mut serde_json::Value, key_file: &std::path::Path, now: i64) {
    let key: serde_json::Value =
        serde_json::from_slice(&std::fs::read(key_file).expect("key file")).expect("key json");
    let alg = key["alg"].as_str().expect("alg").to_owned();
    let prv = Base64UrlUnpadded::decode_vec(key["prv_key"].as_str().expect("prv")).expect("prv");
    let coz = &mut statement["coz"];
    coz["pay"]["now"] = now.into();
    let pay = serde_json::to_vec(&coz["pay"]).expect("pay");
    let (sig, _) = test_fixtures::sign_unchecked(&alg, &prv, &pay).expect("sign");
    coz["sig"] = Base64UrlUnpadded::encode_string(&sig).into();
}

/// A stand-in for the network between a witness and its authority: it
/// answers the `/patch` of principal `id` with the body it is told to
/// replay, once there is one, and every other request (the witness pins the
/// authority through `/server` and its chain) with the authority itself.
async fn replayer(
    body: Arc<Mutex<Option<serde_json::Value>>>,
    authority: axum::Router,
    id: String,
) -> (String, tokio::task::JoinHandle<()>) {
    let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
        let body = body.lock().expect("body").clone();
        let authority = authority.clone();
        let for_id =
            req.uri().path() == "/patch" && req.uri().query().is_some_and(|q| q.contains(&id));
        async move {
            match body {
                Some(body) if for_id => axum::Json(body).into_response(),
                _ => authority.oneshot(req).await.into_response(),
            }
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    (url, handle)
}

async fn push(
    app: &axum::Router,
    id: &cyphr::PrincipalGenesis,
    bundle: &WireBundle,
) -> axum::http::StatusCode {
    crate::common::post_json(app.clone(), "/push", crate::common::push_body(id, bundle))
        .await
        .0
}

/// Claim (docs/specs/receipts.md: the tip report "is the freshness
/// attestation over that chain"): a witness refuses a signed tip report
/// the authority made long ago as the authority's current word. The report
/// signs its `now`, but nothing binds it to the request or to a time the
/// witness checks, so whoever carries the link can replay an old genuine
/// `/patch` and withhold every commit made since: the witness answers
/// `UpToDate` while the authority holds a commit it lacks.
///
/// Here the authority signed the replayed report an hour before the sync.
/// Regression for #152. Turns red while the witness accepts it as current
/// or refuses it for another reason than `Pin(Skewed)`.
/// End to end: yes (an attestor over TCP, the witness's real sync, a relay
/// replaying the authority's genuine signed body).
#[tokio::test]
async fn witness_refuses_an_hour_old_tip_report() {
    let (astate, _identity, adir) = crate::common::attestor_server().await;
    let app = cyphr_server::build_app_router(astate.clone()).expect("authority router");
    let pool = test_fixtures::Pool::load_default();
    let now = wall_clock();
    let id = crate::common::genesis_push_id(&pool, "golden", "key_a").await;
    let mut p = crate::common::genesis_pushed_principal(&pool, "golden", "key_a", now).await;
    let genesis = WireBundle::of_commit(p.commits().next().expect("genesis"));
    let first = crate::common::key_commit_by(&mut p, "golden", "key_b", now + 1).await;
    for b in [&genesis, &first] {
        assert!(push(&app, &id, b).await.is_success(), "authority takes it");
    }
    let (_, fresh) = crate::common::get_json(app.clone(), &format!("/patch?pg={id}")).await;
    let body = Arc::new(Mutex::new(None));
    let (url, relay) = replayer(
        body.clone(),
        app.clone(),
        id.to_string().replace(':', "%3A"),
    )
    .await;

    let wdir = tempfile::tempdir().expect("witness dir");
    let witness = Arc::new(
        crate::common::app_state(ServerConfig {
            mode: ServerMode::Witness,
            data_dir: wdir.path().join("data"),
            gossip: crate::common::plain_gossip(url),
            ..Default::default()
        })
        .expect("witness"),
    );
    let synced = cyphr_server::gossip::try_fetch_from_peers(&witness, &id).await;
    assert!(synced.is_ok(), "the relayed genuine body syncs: {synced:?}");

    // The authority moves on; the relay replays its hour-old word.
    let second = crate::common::key_commit_by(&mut p, "golden", "alice", now + 2).await;
    assert!(push(&app, &id, &second).await.is_success());
    let mut stale = fresh;
    signed_at(
        &mut stale["statement"],
        &adir.path().join("signing-key.json"),
        now - 3600,
    );
    *body.lock().expect("body") = Some(stale);
    let replayed = cyphr_server::gossip::try_fetch_from_peers(&witness, &id).await;
    relay.abort();
    let held = witness
        .engine
        .get_tip(&id)
        .await
        .expect("tip")
        .expect("held");
    assert!(
        matches!(
            replayed,
            Err(cyphr_server::gossip::FetchFault::Peer(
                cyphr_net::PeerFailure::Pin(cyphr_net::gossip::PinError::Skewed { .. })
            ))
        ),
        "an hour-old report was not refused as skewed: {replayed:?}, witness at {} of 3 commits",
        held.commit_count
    );
}
