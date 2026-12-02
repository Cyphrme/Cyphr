//! Server gossip pins each configured URL through `cyphr_net::gossip::pin`
//! and refuses a peer it cannot pin for the round (FIX-FRAME 2.5, test 3):
//! a URL whose `/server` changes principal is `IdentityChanged`, a peer
//! serving a chain shorter than the one pinned is `RolledBack`. Each refusal
//! is logged at error level naming the URL, and nothing is ingested from the
//! peer that round.
//!
//! The peers are real servers on real sockets behind a `Signed` front (the
//! net crate's signed identity over an honest mirror), reached at one URL
//! that a test re-points; the verifier is a server run by its own gossip
//! timer, configured as `serve --gossip-peer URL` is.
//!
//! Red at 56ecf8e5: `cyphr-server` does not build there. Built, today's
//! gossip does not pin: it would ingest `c1` from the new principal and from
//! the rolled-back chain, and log nothing at error level.

use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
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

use common::{Chain, kp};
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

// ---- the error-level log, captured --------------------------------------

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Captured;

    fn make_writer(&'a self) -> Captured {
        self.clone()
    }
}

/// The process's one subscriber, installed on first use: gossip runs on the
/// runtime's worker threads, which a thread-local default would miss.
fn log() -> &'static Captured {
    static LOG: OnceLock<Captured> = OnceLock::new();
    LOG.get_or_init(|| {
        let captured = Captured::default();
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(captured.clone())
            .init();
        captured
    })
}

/// The error-level lines that name `url` and carry `what`.
fn errors_naming(url: &str, what: &str) -> Vec<String> {
    let text = String::from_utf8_lossy(&log().0.lock().expect("log")).into_owned();
    text.lines()
        .filter(|l| l.contains("ERROR") && l.contains(url) && l.contains(what))
        .map(str::to_owned)
        .collect()
}

// ---- the servers ---------------------------------------------------------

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
async fn follower(dir: &std::path::Path, url: &str, bodies: &[String]) -> Arc<AppState> {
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
    let state =
        Arc::new(server_common::app_state(resolve_config(&cli).expect("config")).expect("state"));
    let app = build_router(state.clone());
    for body in bodies {
        let (status, json) = post_json(app.clone(), "/push", body.clone()).await;
        assert_eq!(status, StatusCode::CREATED, "{json:?}");
    }
    state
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

struct Rig {
    id: PrincipalGenesis,
    genesis_only: String,
    both: String,
}

async fn rig() -> Rig {
    let pool = load_pool();
    let id = golden_principal_id(&pool).await;
    Rig {
        genesis_only: build_genesis_push_body(&pool, &id, T0).await,
        both: build_second_commit_push_body(&pool, &id, T0, T0 + 10).await,
        id,
    }
}

/// A URL whose `/server` changes principal: the round refuses it with
/// `IdentityChanged`, logs at error level, and ingests nothing from it. The
/// control: a verifier that had never pinned the URL takes the same data.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_changes_principal_is_refused_and_nothing_is_ingested() {
    log();
    let r = rig().await;
    let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().expect("dir")).collect();
    let (_, app_a) = keyless_holding(dirs[0].path(), std::slice::from_ref(&r.genesis_only)).await;
    let (peer_b, app_b) =
        keyless_holding(dirs[1].path(), &[r.genesis_only.clone(), r.both.clone()]).await;
    let (first, second) = (
        Box::leak(Box::new(
            Signed::new(Box::leak(Box::new(RouterConnector(app_a)))).await,
        )),
        Box::leak(Box::new(
            Signed::new(Box::leak(Box::new(RouterConnector(app_b)))).await,
        )),
    );
    assert_ne!(first.pg(), second.pg(), "two principals");
    for f in [&*first, &*second] {
        f.date(wall_clock());
    }
    let switch = Arc::new(Switch {
        fronts: vec![&*first, &*second],
        current: AtomicUsize::new(0),
    });
    let url = serve(switch.clone()).await;

    let tip_b = tip(&peer_b, &r.id)
        .await
        .expect("peer b holds the principal");
    let state = follower(dirs[2].path(), &url, std::slice::from_ref(&r.genesis_only)).await;
    let before = tip(&state, &r.id).await;
    let _timer = cyphr_server::gossip::spawn(&state).expect("a peer is configured");
    after_rounds(&state, 1).await;
    assert_eq!(
        tip(&state, &r.id).await,
        before,
        "the first peer holds no more"
    );

    switch.current.store(1, Ordering::SeqCst);
    after_rounds(&state, 3).await;
    assert_eq!(
        tip(&state, &r.id).await,
        before,
        "nothing ingested from the new principal"
    );
    assert!(
        !errors_naming(&url, "is not the principal pinned").is_empty(),
        "the refusal is an error-level line naming the URL"
    );

    let fresh = follower(dirs[3].path(), &url, std::slice::from_ref(&r.genesis_only)).await;
    let _timer = cyphr_server::gossip::spawn(&fresh).expect("a peer is configured");
    after_rounds(&fresh, 2).await;
    assert_eq!(
        tip(&fresh, &r.id).await,
        Some(tip_b),
        "a verifier with no pin takes it"
    );
}

/// A peer serving a chain shorter than the position pinned is `RolledBack`:
/// logged at error level, nothing ingested.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_serving_a_rolled_back_chain_is_refused_and_nothing_is_ingested() {
    log();
    let r = rig().await;
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().expect("dir")).collect();
    let (_, app_a) = keyless_holding(dirs[0].path(), std::slice::from_ref(&r.genesis_only)).await;
    let (_, app_b) =
        keyless_holding(dirs[1].path(), &[r.genesis_only.clone(), r.both.clone()]).await;
    let (genesis, device) = (kp(), kp());
    let mut chain = Chain::new(&genesis).await;
    let grown = chain.commit(&device, T0 + 100).await;
    let (long, short) = (chain.patch(&[grown]), chain.patch(&[]));
    let (first, second) = (
        Box::leak(Box::new(Signed::with_own(
            Box::leak(Box::new(RouterConnector(app_a))),
            genesis.duplicate(),
            long,
        ))),
        Box::leak(Box::new(Signed::with_own(
            Box::leak(Box::new(RouterConnector(app_b))),
            genesis,
            short,
        ))),
    );
    assert_eq!(first.pg(), second.pg(), "one principal, a shorter chain");
    for f in [&*first, &*second] {
        f.date(wall_clock());
    }
    let switch = Arc::new(Switch {
        fronts: vec![&*first, &*second],
        current: AtomicUsize::new(0),
    });
    let url = serve(switch.clone()).await;

    let state = follower(dirs[2].path(), &url, std::slice::from_ref(&r.genesis_only)).await;
    let before = tip(&state, &r.id).await;
    let _timer = cyphr_server::gossip::spawn(&state).expect("a peer is configured");
    after_rounds(&state, 1).await;

    switch.current.store(1, Ordering::SeqCst);
    after_rounds(&state, 3).await;
    assert_eq!(
        tip(&state, &r.id).await,
        before,
        "nothing ingested from a rolled-back peer"
    );
    assert!(
        !errors_naming(&url, "fewer than the").is_empty(),
        "the refusal is an error-level line naming the URL"
    );
}
