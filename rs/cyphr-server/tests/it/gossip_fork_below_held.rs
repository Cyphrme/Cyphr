//! A pull from a peer in Error whose fork point lies below the commits the
//! holder already has.
//!
//! An Error peer anchors only its common chain and serves each branch whole
//! from the fork point, so a holder with commits at or above that point is
//! handed the branch it already holds and, comparing only that, never sees
//! the rival. The pull must then compare the peer's whole chain.

use std::sync::Arc;

use axum::http::StatusCode;
use cyphr::replay::WireBundle;
use cyphr_net::HttpConnector;
use cyphr_server::gossip::{Gossip, Peer};
use cyphr_server::{AppState, build_router};

use crate::common::{key_commit_by, post_json};

const T: i64 = 1_700_700_000;

/// A line over `base`: one commit per name, each extending the last, signed
/// by `golden`.
async fn line(base: &cyphr::Principal, names: &[&str], now: i64) -> Vec<WireBundle> {
    let mut p = base.fork().await.expect("fork");
    let mut out = Vec::new();
    for (i, name) in names.iter().enumerate() {
        out.push(key_commit_by(&mut p, "golden", name, now + i as i64).await);
    }
    out
}

/// Push `bundle`, returning the status. A commit that forks the principal is
/// kept as a rival and answered 409; callers say which they expect.
async fn push(app: &axum::Router, id: &cyphr::PrincipalGenesis, bundle: &WireBundle) -> StatusCode {
    post_json(app.clone(), "/push", crate::common::push_body(id, bundle))
        .await
        .0
}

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

/// (is Error, fork point height).
async fn verdict(state: &Arc<AppState>, id: &cyphr::PrincipalGenesis) -> (bool, Option<u64>) {
    let a = state.engine.assess(id).await.expect("assess");
    (
        a.consensus == cyphr_storage::engine::Consensus::Error,
        a.fork_point.map(|f| f.height),
    )
}

/// The holder is Active on line A, four commits; the keyed peer holds A and
/// a rival line B from commit 2, so it is in Error with its fork point at 2,
/// below the holder's count. One round must make the holder Error at the
/// same fork point. Red without the whole-chain comparison: the holder is
/// handed A again and stays Active.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_in_error_below_the_held_commits_is_still_compared() {
    let pool = test_fixtures::Pool::load_default();
    let g = pool.get("golden").expect("golden");
    let mut chain = cyphr::Principal::implicit(g.key().expect("golden"))
        .await
        .expect("implicit");
    let genesis = test_fixtures::bundle::genesis_bundle(&mut chain, g, &[], T)
        .await
        .expect("genesis");
    let id = test_fixtures::bundle::genesis_id(&genesis).expect("genesis id");
    let c1 = key_commit_by(&mut chain, "golden", "key_a", T + 1).await;
    let prefix = [genesis, c1];
    let a = line(&chain, &["alice", "bob"], T + 100).await;
    let b = line(&chain, &["carol", "diana_es384"], T + 200).await;

    // Both servers are keyed, as every gossip participant's peer is.
    let (peer, _peer_identity, _peer_dir) = crate::common::attestor_server().await;
    let (holder, _holder_identity, _holder_dir) = crate::common::attestor_server().await;
    let (papp, happ) = (build_router(peer.clone()), build_router(holder.clone()));
    for bundle in prefix.iter().chain(&a) {
        assert_eq!(push(&papp, &id, bundle).await, StatusCode::CREATED);
        assert_eq!(push(&happ, &id, bundle).await, StatusCode::CREATED);
    }
    // The rival's root forks the peer's chain: kept, and answered 409.
    assert_eq!(push(&papp, &id, &b[0]).await, StatusCode::CONFLICT);
    push(&papp, &id, &b[1]).await;
    let (peer_error, peer_fork) = verdict(&peer, &id).await;
    assert!(peer_error, "premise: the peer holds two extended branches");
    assert_eq!(peer_fork, Some(2), "premise: the fork is at commit 2");
    assert_eq!(
        verdict(&holder, &id).await,
        (false, None),
        "premise: the holder is Active on line A"
    );

    let url = serve(&peer).await;
    let connector =
        HttpConnector::with_client(holder.http_client.clone(), &url, true).expect("connector");
    Gossip::default()
        .round(&holder, &[Peer::new(url, connector)])
        .await;

    assert_eq!(
        verdict(&holder, &id).await,
        (true, Some(2)),
        "the holder reads the peer's fork"
    );
}
