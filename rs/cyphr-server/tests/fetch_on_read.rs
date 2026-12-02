//! Fetch-on-read fires on a read miss only (REWEIGH 13). A read of a
//! principal the node holds makes no request to any peer (the gossip timer is
//! what keeps held principals current); a read of one it does not hold asks
//! the peers. A counting peer shows which.
//!
//! Red at 34c5bb67: a read of a held principal runs a gossip round for it, so
//! the peer is asked.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use cyphr_server::config::{GossipConfig, ServerConfig};
use cyphr_server::{AppState, build_router};

mod common;

use common::{build_genesis_push_body_with, genesis_push_id, get_json, load_pool, post_json};

const T: i64 = 1_700_000_000;

async fn count(State(n): State<Arc<AtomicUsize>>, req: Request, next: Next) -> Response {
    n.fetch_add(1, Ordering::SeqCst);
    next.run(req).await
}

fn tip_target(id: &cyphr::PrincipalGenesis) -> String {
    format!("/tip?pg={}", id.to_string().replace(':', "%3A"))
}

/// Claim: with `fetch_on_read` on and a peer configured, `GET /tip` for a
/// principal the node holds makes no request to the peer, and for one it does
/// not hold makes at least one and is answered from the fetch.
/// End-to-end: yes (two servers, a counting front on the peer). Turns red if
/// a read of a held principal reaches the peer.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_asks_the_peers_on_a_miss_and_never_for_a_principal_it_holds() {
    let pool = load_pool();
    let held = genesis_push_id(&pool, "golden", "key_a").await;
    let missing = genesis_push_id(&pool, "alice", "bob").await;
    let held_body = build_genesis_push_body_with(&pool, "golden", "key_a", &held, T).await;
    let missing_body = build_genesis_push_body_with(&pool, "alice", "bob", &missing, T + 1).await;

    // The peer: keyed, so it can be pinned, behind a front that counts.
    let (peer, _identity, _peer_dir) = common::attestor_server().await;
    let requests = Arc::new(AtomicUsize::new(0));
    let peer_app = build_router(peer).layer(axum::middleware::from_fn_with_state(
        requests.clone(),
        count,
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let served = peer_app.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, served).await;
    });
    for body in [&held_body, &missing_body] {
        let (status, reply) = post_json(peer_app.clone(), "/push", body.clone()).await;
        assert_eq!(status, StatusCode::CREATED, "{reply:?}");
    }

    // The node: holds one of the two, and fetches on read from the peer.
    let dir = tempfile::tempdir().expect("tempdir");
    let node = Arc::new(
        AppState::new(ServerConfig {
            data_dir: dir.path().join("data"),
            gossip: GossipConfig {
                peers: vec![url],
                fetch_on_read: Some(true),
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("node state"),
    );
    let app = build_router(node);
    let (status, reply) = post_json(app.clone(), "/push", held_body).await;
    assert_eq!(status, StatusCode::CREATED, "{reply:?}");

    let before = requests.load(Ordering::SeqCst);
    let (status, reply) = get_json(app.clone(), &tip_target(&held)).await;
    assert_eq!(status, StatusCode::OK, "{reply:?}");
    assert_eq!(
        requests.load(Ordering::SeqCst),
        before,
        "a read of a held principal makes no request to a peer"
    );

    let (status, reply) = get_json(app, &tip_target(&missing)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a read miss is answered from the fetch: {reply:?}"
    );
    assert!(
        requests.load(Ordering::SeqCst) > before,
        "a read miss asks the peers"
    );
}
