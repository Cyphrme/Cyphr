//! Removing a gossip pin is an explicit operator command. A peer URL is pinned
//! on first use; when it begins answering as another principal the round
//! refuses it (`IdentityChanged`) and keeps refusing it until the pin is
//! removed with `cyphr-server unpin <URL>`, after which the next round pins
//! it anew and takes what it holds.
//!
//! The command's name and shape are this test's proposal (the frame leaves
//! them to the worker). Red at 34c5bb67: there is no `unpin` subcommand, so
//! the step after the refusal cannot run. The refusal before it is the
//! control (`gossip_pin.rs` covers it in full).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use clap::Parser;
use cyphr::PrincipalGenesis;
use cyphr_net::{ChannelBinding, ConnectError, Connector, Request};
use cyphr_server::config::{Cli, resolve_config};
use cyphr_server::{AppState, build_router};
use http_body_util::BodyExt;
use tower::ServiceExt;

#[path = "../../cyphr-net/tests/common/mod.rs"]
mod common;
#[path = "../../cyphr-net/tests/common/gossip.rs"]
mod gossip;
#[path = "common/mod.rs"]
mod server_common;

use gossip::Signed;
use server_common::{
    build_genesis_push_body, build_second_commit_push_body, golden_principal_id, load_pool,
    post_json,
};

const T0: i64 = 1_700_000_000;

struct RouterConnector(Router);

impl Connector for RouterConnector {
    fn channel_binding(&self) -> Option<&ChannelBinding> {
        None
    }

    async fn exchange(&self, request: &Request) -> Result<Vec<u8>, ConnectError> {
        let req = axum::http::Request::builder()
            .uri(&request.target)
            .body(axum::body::Body::empty())
            .map_err(|e| ConnectError::Unreachable(e.to_string()))?;
        let Ok(resp) = self.0.clone().oneshot(req).await;
        let status = resp.status();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| ConnectError::Unreachable(e.to_string()))?
            .to_bytes();
        if !status.is_success() {
            return Err(ConnectError::NonSuccess(status.as_u16()));
        }
        Ok(bytes.to_vec())
    }
}

type Front = &'static Signed<'static, RouterConnector>;

/// One URL answered by whichever front is current.
struct Switch {
    fronts: Vec<Front>,
    current: AtomicUsize,
}

async fn answer(
    axum::extract::State(switch): axum::extract::State<Arc<Switch>>,
    uri: axum::http::Uri,
) -> (StatusCode, Vec<u8>) {
    let front = switch.fronts[switch.current.load(Ordering::SeqCst)];
    let target = uri.path_and_query().map_or("/", |p| p.as_str()).to_owned();
    match front.exchange(&Request::get(target)).await {
        Ok(body) => (StatusCode::OK, body),
        Err(ConnectError::NonSuccess(s)) => (
            StatusCode::from_u16(s).unwrap_or(StatusCode::BAD_GATEWAY),
            Vec::new(),
        ),
        Err(_) => (StatusCode::BAD_GATEWAY, Vec::new()),
    }
}

async fn serve(switch: Arc<Switch>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let app = Router::new().fallback(answer).with_state(switch);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn wall_clock() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs(),
    )
    .expect("fits")
}

async fn keyless_holding(dir: &std::path::Path, bodies: &[String]) -> (Arc<AppState>, Router) {
    let config = cyphr_server::config::ServerConfig {
        data_dir: dir.join("data"),
        ..Default::default()
    };
    let state = Arc::new(server_common::app_state(config).expect("state"));
    let app = build_router(state.clone());
    for body in bodies {
        let (status, json) = post_json(app.clone(), "/push", body.clone()).await;
        assert_eq!(status, StatusCode::CREATED, "{json:?}");
    }
    (state, app)
}

/// A server whose gossip timer follows `url`, as `serve --gossip-peer` does.
fn follower(dir: &std::path::Path, url: &str) -> Arc<AppState> {
    let data = dir.join("data");
    let cli = Cli::try_parse_from([
        "cyphr-server",
        "serve",
        "--data-dir",
        data.to_str().expect("utf-8"),
        "--gossip-peer",
        url,
        "--gossip-interval-secs",
        "1",
        "--allow-cleartext-upstream",
    ])
    .expect("valid args");
    Arc::new(server_common::app_state(resolve_config(&cli).expect("config")).expect("state"))
}

fn rounds(state: &AppState) -> u64 {
    state
        .metrics
        .render(0)
        .lines()
        .find_map(|l| l.strip_prefix("cyphr_gossip_rounds_total "))
        .and_then(|n| n.trim().parse().ok())
        .expect("the rounds counter")
}

async fn after_rounds(state: &AppState, n: u64) {
    let target = rounds(state) + n;
    tokio::time::timeout(Duration::from_secs(30), async {
        while rounds(state) < target {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("gossip rounds keep running");
}

async fn tip(state: &AppState, id: &PrincipalGenesis) -> Option<String> {
    state
        .engine
        .get_tip(id)
        .await
        .expect("tip")
        .map(|t| t.commit_id)
}

/// Claim: a URL that changed principal is refused round after round (the
/// control); after `unpin <URL>` on the stopped server, its next rounds pin
/// the new principal and ingest what it holds.
/// End-to-end: yes (real engine, the operator command as a process). Turns
/// red if no command removes the pin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unpin_lets_a_peer_that_changed_principal_be_pinned_anew() {
    let pool = load_pool();
    let id = golden_principal_id(&pool).await;
    let genesis_only = build_genesis_push_body(&pool, &id, T0).await;
    let both = build_second_commit_push_body(&pool, &id, T0, T0 + 10).await;
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().expect("dir")).collect();
    let (_, app_a) = keyless_holding(dirs[0].path(), std::slice::from_ref(&genesis_only)).await;
    let (peer_b, app_b) =
        keyless_holding(dirs[1].path(), &[genesis_only.clone(), both.clone()]).await;
    let (first, second) = (
        Box::leak(Box::new(
            Signed::new(Box::leak(Box::new(RouterConnector(app_a)))).await,
        )),
        Box::leak(Box::new(
            Signed::new(Box::leak(Box::new(RouterConnector(app_b)))).await,
        )),
    );
    for f in [&*first, &*second] {
        f.date(wall_clock());
    }
    let switch = Arc::new(Switch {
        fronts: vec![&*first, &*second],
        current: AtomicUsize::new(0),
    });
    let url = serve(switch.clone()).await;
    let tip_b = tip(&peer_b, &id).await.expect("peer b holds the principal");

    let state = follower(dirs[2].path(), &url);
    let (status, json) = post_json(build_router(state.clone()), "/push", genesis_only).await;
    assert_eq!(status, StatusCode::CREATED, "{json:?}");
    let before = tip(&state, &id).await;
    let timer = cyphr_server::gossip::spawn(&state).expect("a peer is configured");
    after_rounds(&state, 1).await;
    switch.current.store(1, Ordering::SeqCst);
    after_rounds(&state, 3).await;
    assert_eq!(
        tip(&state, &id).await,
        before,
        "premise: the changed peer is refused"
    );
    timer.abort();
    let _ = timer.await;
    drop(state);

    std::fs::write(
        dirs[2].path().join("none.toml"),
        format!("[limits]\n{}\n", server_common::ROOMY_STORAGE),
    )
    .expect("empty config");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_cyphr-server"))
        .arg("--config")
        .arg(dirs[2].path().join("none.toml"))
        .args(["unpin", "--data-dir"])
        .arg(dirs[2].path().join("data"))
        .arg(&url)
        .output()
        .expect("run cyphr-server unpin");
    assert!(
        out.status.success(),
        "unpin {url}: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let state = follower(dirs[2].path(), &url);
    let _timer = cyphr_server::gossip::spawn(&state).expect("a peer is configured");
    after_rounds(&state, 2).await;
    assert_eq!(
        tip(&state, &id).await,
        Some(tip_b),
        "after the pin is removed the new principal is pinned and its chain taken"
    );
}
