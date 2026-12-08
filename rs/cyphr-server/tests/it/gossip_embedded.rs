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

use crate::common::{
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

/// Claim (`[limits] max_embed_located`, SPEC 10.7): a round locates at most
/// `max_embed_located` embedded principals. On the depth-two vector (A
/// embeds B, B embeds C, A's last commit is signed by a key of C) a cap of
/// 1 locates B and not C, so A's C-signed commit is not stored, while the
/// default cap stores it. Same peer, same pulls.
///
/// Turns red if the configured cap does not reach the round (A's tip then
/// advances under a cap of 1).
/// End to end: yes (two in-process servers, one round each).
#[tokio::test(flavor = "multi_thread")]
async fn max_embed_located_bounds_what_a_round_locates() {
    let fixture = load_golden("embedding", "embedded_depth_two_grant");
    let id = fixture_principal_id(&fixture);
    let commits = fixture["commits"].as_array().expect("commits");
    let members: Vec<Vec<serde_json::Value>> = [&fixture["peer"], &fixture["peer"]["peer"]]
        .iter()
        .rev()
        .map(|m| m["commits"].as_array().expect("member").clone())
        .collect();

    let (first, _identity, _dir1) = attestor_server().await;
    let app1 = build_router(first.clone());
    for lines in &members {
        let member = test_fixtures::bundle::genesis_id(&build_bundle(&lines[0])).expect("pg");
        for line in lines {
            let (status, body) = post_json(
                app1.clone(),
                "/push",
                push_body(&member, &build_bundle(line)),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "member: {body:?}");
        }
    }
    for (i, commit) in commits.iter().enumerate() {
        let (status, body) =
            post_json(app1.clone(), "/push", push_body(&id, &build_bundle(commit))).await;
        assert_eq!(status, StatusCode::CREATED, "commit {i}: {body:?}");
    }
    let url = serve(&first).await;

    let default_cap = cyphr_server::config::ServerConfig::default()
        .limits
        .max_embed_located;
    let mut tips = Vec::new();
    for cap in [1, default_cap.get()] {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = cyphr_server::config::ServerConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        config.limits.max_embed_located = std::num::NonZeroU64::new(cap).expect("nonzero");
        let second = Arc::new(crate::common::app_state(config).expect("open AppState"));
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
        let (status, tip) = tip_of(&app2, &id).await;
        assert_eq!(status, StatusCode::OK);
        tips.push(tip["pr"].clone());
    }

    assert_eq!(
        tips[0], commits[1]["pr"],
        "a cap of 1 does not locate C: A stays at its second commit"
    );
    assert_eq!(
        tips[1], fixture["expected"]["pr"],
        "the default cap stores A's C-signed commit"
    );
}
