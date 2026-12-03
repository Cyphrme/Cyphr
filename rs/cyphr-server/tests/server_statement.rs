//! `GET /server` is what a pin is learned from, so a keyed server states its
//! genesis, in either mode, as a statement signed through the response
//! envelope (FIX-FRAME 2.5, test 1). A keyless server's answer is unchanged.
//!
//! Red at 56ecf8e5: `cyphr-server` does not build there (21 adoption
//! errors). Once it builds, the answer is `Envelope::unsigned` and a witness
//! carries no genesis (`routes.rs:1312,1340`), so each test below fails on
//! its first assertion, `statement.kind == "signed"` or `payload.genesis`.

use std::sync::Arc;

use axum::Router;
use cyphr_net::gossip::{PeerAddr, PinError, pin};
use cyphr_net::{ChannelBinding, ConnectError, Connector, Request};
use cyphr_server::auth::principal::ServerPrincipal;
use cyphr_server::config::{ServerConfig, ServerMode};
use cyphr_server::{AppState, build_router};
use http_body_util::BodyExt;
use tower::ServiceExt;

// The net crate's fixtures, whose `gossip.rs` expects them as `crate::common`.
#[path = "../../cyphr-net/tests/common/mod.rs"]
mod common;
#[path = "../../cyphr-net/tests/common/gossip.rs"]
mod gossip;
#[path = "common/mod.rs"]
mod server_common;

use gossip::MemPins;

async fn get_json(app: Router, uri: &str) -> (u16, serde_json::Value) {
    let req = axum::http::Request::builder()
        .uri(uri)
        .body(axum::body::Body::empty())
        .expect("request");
    let Ok(resp) = app.oneshot(req).await;
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, serde_json::from_slice(&bytes).expect("json"))
}

fn write_signing_key(dir: &std::path::Path) -> std::path::PathBuf {
    use coz::base64ct::{Base64UrlUnpadded, Encoding};
    let path = dir.join("signing-key.json");
    let kp = coz::Alg::Ed25519.generate_keypair();
    let file = serde_json::json!({
        "alg": kp.alg.name(),
        "pub_key": Base64UrlUnpadded::encode_string(&kp.pub_bytes),
        "v": 1,
        "prv_key": Base64UrlUnpadded::encode_string(&kp.prv_bytes),
    });
    std::fs::write(&path, serde_json::to_vec(&file).expect("json")).expect("write key");
    path
}

/// The carrier over the in-process router.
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

fn wall_clock() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs(),
    )
    .expect("fits")
}

/// A keyed, bootstrapped server in `mode`.
async fn keyed(mode: ServerMode) -> (Arc<AppState>, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = write_signing_key(dir.path());
    let config = ServerConfig {
        mode,
        data_dir: dir.path().join("data"),
        signing_key_path: Some(key_path.clone()),
        ..Default::default()
    };
    let mut state = server_common::app_state(config).expect("keyed state");
    let identity = state.identity().cloned().expect("keyed state has identity");
    let principal = ServerPrincipal::bootstrap(&state.engine, identity, &key_path)
        .await
        .expect("bootstrap");
    state.establish(Arc::new(principal)).expect("keyed");
    (Arc::new(state), dir)
}

async fn statement_is_signed_by_the_genesis_stated(mode: ServerMode) {
    let (state, _dir) = keyed(mode).await;
    let pg = state
        .principal()
        .as_ref()
        .expect("principal")
        .pg()
        .to_string();
    let app = build_router(state.clone());
    let (_, body) = get_json(app.clone(), "/server").await;

    assert_eq!(body["statement"]["kind"], "signed", "{body}");
    let pay = &body["statement"]["coz"]["pay"];
    assert_eq!(pay["typ"], "cyphr-server/receipt/server", "{body}");
    assert_eq!(pay["pg"], pg, "the statement's pg is the server's: {body}");
    assert!(
        pay.get("genesis").is_none(),
        "the hint is outside the signature: {body}"
    );

    let genesis = &body["payload"]["genesis"];
    for field in ["alg", "pub", "tmb", "first_seen"] {
        assert!(genesis.get(field).is_some(), "genesis.{field}: {body}");
    }
    // The hint re-derives the signed pg: an Ed25519 implicit genesis is named
    // by its key's SHA-512 thumbprint.
    assert_eq!(
        format!("SHA-512:{}", genesis["tmb"].as_str().expect("tmb")),
        pg,
        "payload.genesis re-derives the pg: {body}"
    );

    let store = MemPins::default();
    let peer = pin(
        &PeerAddr("https://server.example".into()),
        &RouterConnector(app),
        &store,
        wall_clock,
    )
    .await
    .expect("pin against the running server succeeds");
    assert_eq!(peer.pg.to_string(), pg);
}

#[tokio::test]
async fn an_attestor_states_its_genesis_in_a_signed_statement() {
    statement_is_signed_by_the_genesis_stated(ServerMode::Service).await;
}

#[tokio::test]
async fn a_keyed_witness_states_its_genesis_in_a_signed_statement() {
    statement_is_signed_by_the_genesis_stated(ServerMode::Witness).await;
}

#[tokio::test]
async fn a_keyless_server_answers_unsigned_and_pin_says_so() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = ServerConfig {
        data_dir: dir.path().join("data"),
        ..Default::default()
    };
    let app = build_router(Arc::new(
        server_common::app_state(config).expect("keyless state"),
    ));
    let (_, body) = get_json(app.clone(), "/server").await;
    assert_eq!(body["statement"]["kind"], "unsigned", "{body}");
    assert_eq!(body["payload"]["tier"], "repository", "{body}");
    assert!(body["payload"].get("genesis").is_none(), "{body}");

    let err = pin(
        &PeerAddr("https://server.example".into()),
        &RouterConnector(app),
        &MemPins::default(),
        wall_clock,
    )
    .await
    .expect_err("a keyless server has no principal to pin");
    assert!(matches!(err, PinError::Unsigned { .. }), "{err:?}");
}
