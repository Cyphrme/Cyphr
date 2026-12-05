//! A gossip round pulls a principal whose commit is signed by a key of an
//! embedded principal (SPEC 10.3, 10.5, 10.7) and stores the embedded
//! principal's chain beside it, as the CLI verifier does. Two in-process
//! servers: the first holds B then A, the second holds only A's first two
//! commits.

use std::sync::Arc;

use axum::http::StatusCode;
use cyphr_net::HttpConnector;
use cyphr_server::gossip::{Gossip, Peer};
use cyphr_server::{AppState, build_router};

mod common;

use common::{
    attestor_server, build_bundle, envelope_payload, fixture_principal_id, get_json,
    keyless_server, load_golden, post_json, push_body,
};

/// Serve `state` on an ephemeral local port; its base URL.
async fn serve(state: &Arc<AppState>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let app = build_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    format!("http://{addr}")
}

async fn tip_of(
    app: &axum::Router,
    id: &cyphr::PrincipalGenesis,
) -> (StatusCode, serde_json::Value) {
    let (status, body) = get_json(
        app.clone(),
        &format!("/tip?pg={}", id.to_string().replace(':', "%3A")),
    )
    .await;
    let payload = if status == StatusCode::OK {
        envelope_payload(&body).clone()
    } else {
        serde_json::Value::Null
    };
    (status, payload)
}

/// Claim (SPEC 10.3, 10.7, the gossip round as a verifier): server 2 holds
/// A's genesis and its embedding commit; one round against server 1, which
/// holds B and all of A, stores A's commit signed by a key of B, so A's tip
/// is the vector's PR, and stores B's chain, the embedded record the round
/// replayed through.
///
/// Turns red because the round pulls with no tip source: the B-signed
/// commit fails to replay as an unknown key, so A stays at its second
/// commit and B is never stored. Two in-process routers, one round.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "RED(gossip-stores-embedded-record): the round pulls with no tip source, so the \
            B-signed commit is an unknown key"]
async fn a_round_stores_an_embedded_signed_commit_and_the_embedded_chain() {
    let fixture = load_golden("embedding", "embedded_member_signs_for_principal");
    let id = fixture_principal_id(&fixture);
    let peer_lines = fixture["peer"]["commits"].as_array().expect("peer").clone();
    let peer_id =
        test_fixtures::bundle::genesis_id(&build_bundle(&peer_lines[0])).expect("peer pg");
    let commits = fixture["commits"].as_array().expect("commits");

    let (first, _identity, _dir1) = attestor_server().await;
    let app1 = build_router(first.clone());
    for line in &peer_lines {
        let (status, body) = post_json(
            app1.clone(),
            "/push",
            push_body(&peer_id, &build_bundle(line)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "peer: {body:?}");
    }
    for (i, commit) in commits.iter().enumerate() {
        let (status, body) =
            post_json(app1.clone(), "/push", push_body(&id, &build_bundle(commit))).await;
        assert_eq!(status, StatusCode::CREATED, "commit {i}: {body:?}");
    }
    let url = serve(&first).await;

    let (second, _dir2) = keyless_server();
    let app2 = build_router(second.clone());
    for commit in &commits[..2] {
        let (status, body) =
            post_json(app2.clone(), "/push", push_body(&id, &build_bundle(commit))).await;
        assert_eq!(status, StatusCode::CREATED, "A's own commits: {body:?}");
    }

    let connector =
        HttpConnector::with_client(second.http_client.clone(), &url, true).expect("connector");
    Gossip::default()
        .round(&second, &[Peer::new(url.clone(), connector)])
        .await;

    let (status, a_tip) = tip_of(&app2, &id).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        a_tip["pr"], fixture["expected"]["pr"],
        "the round stored A's B-signed commit: {a_tip}"
    );
    let (status, _) = tip_of(&app2, &peer_id).await;
    assert_eq!(status, StatusCode::OK, "B's chain is stored beside A");
}
