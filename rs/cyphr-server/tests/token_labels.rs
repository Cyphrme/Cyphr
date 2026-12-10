//! A bearer token's `ltmb` (the login key's thumbprint) and `cb` (the
//! channel's handshake hash) are digests carried alone inside a coz whose
//! `alg` is the server's, so each names its own algorithm: `ltmb` is
//! `<ALG>:<b64ut>` in the login key's hash family, `cb` is
//! `BLAKE2s:<b64ut>` (the Noise suite's hash). A bare digest is refused,
//! never guessed.
//!
//! Forged tokens are the real login's token with one claim replaced and
//! re-signed by the server, so every other claim is whatever the server
//! issues today and the one variable is the claim under test.
//!
//! Run: `cd rs && cargo test -p cyphr-server --test token_labels`

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::signer::SoftwareSigner;
use cyphr_net::transport::NoiseConnector;
use cyphr_net::{ChannelBinding, ConnectError, Connector, PeerChain, Request};
use cyphr_server::config::ServerConfig;
use cyphr_server::transport::serve_noise;
use cyphr_server::{AppState, build_router};
use http_body_util::BodyExt;
use test_fixtures::kit::Kp;
use tower::ServiceExt;

mod common;

use common::{get_json, post_json, push_body, write_signing_key};

const AUDIENCE: &str = "cyphr.me";
const ES256_KEY: &str = "golden";
const ED25519_KEY: &str = "eve_ed25519";
/// The label spelling of the Noise suite's hash; moves in one place.
const CHANNEL_LABEL: &str = "BLAKE2s";

struct Rig {
    state: Arc<AppState>,
    addr: SocketAddr,
    pgs: Vec<(&'static str, cyphr::PrincipalGenesis)>,
    _dir: tempfile::TempDir,
}

impl Rig {
    fn pg(&self, key: &str) -> &cyphr::PrincipalGenesis {
        &self.pgs.iter().find(|(k, _)| *k == key).expect("pushed").1
    }
}

/// A keyed server (login audience set, Noise listener up) with one principal
/// per key in `keys` pushed.
async fn rig(keys: &[&'static str]) -> Rig {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = write_signing_key(dir.path());
    let config = ServerConfig {
        data_dir: dir.path().join("data"),
        signing_key_path: Some(key_path.clone()),
        audience: Some(AUDIENCE.to_string()),
        ..Default::default()
    };
    let mut state = common::app_state(config).expect("open AppState");
    common::establish_server_principal(&mut state, &key_path).await;
    let state = Arc::new(state);

    let pool = test_fixtures::Pool::load_default();
    let mut pgs = Vec::new();
    for name in keys {
        let key = Kp::of(&pool, name);
        let mut principal = cyphr::Principal::implicit(key.key())
            .await
            .expect("genesis");
        let blobs = test_fixtures::bundle::genesis_bundle(&mut principal, &key, &[], 1_700_000_000)
            .await
            .expect("genesis commit");
        let pg = test_fixtures::bundle::genesis_id(&blobs).expect("PG");
        let (status, resp) =
            post_json(build_router(state.clone()), "/push", push_body(&pg, &blobs)).await;
        assert_eq!(status, StatusCode::CREATED, "{resp:?}");
        pgs.push((*name, pg));
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let served = state.clone();
    tokio::spawn(async move {
        _ = serve_noise(listener, served).await;
    });
    Rig {
        state,
        addr,
        pgs,
        _dir: dir,
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
}

fn signer(name: &str) -> SoftwareSigner {
    test_fixtures::kit::Kp::pool(name).signer()
}

/// The login request the key signs, committing to `channel` when given.
/// The request is built by the client library, so its `h` is whatever form
/// the library emits.
async fn login_body(name: &str, pg: &cyphr::PrincipalGenesis, channel: Option<&[u8]>) -> String {
    let request = cyphr_net::login::sign_request(&signer(name), AUDIENCE, pg, now(), None, channel)
        .await
        .expect("sign login");
    serde_json::to_string(&request).expect("login json")
}

fn token_of(login: &serde_json::Value) -> String {
    login["payload"]["token"]
        .as_str()
        .expect("login answers a token")
        .to_owned()
}

async fn http_token(rig: &Rig, name: &str) -> String {
    let body = login_body(name, rig.pg(name), None).await;
    let (status, login) = post_json(build_router(rig.state.clone()), "/auth/login", body).await;
    assert_eq!(status, StatusCode::OK, "{login}");
    token_of(&login)
}

/// `token` with its claim `field` set to `value` (removed for `None`), every
/// other claim as issued, re-signed by the server.
fn forged(state: &AppState, token: &str, field: &str, value: Option<String>) -> String {
    forged_value(state, token, field, value.map(Into::into))
}

/// [`forged`] for a claim that is not a string.
fn forged_value(
    state: &AppState,
    token: &str,
    field: &str,
    value: Option<serde_json::Value>,
) -> String {
    let coz: coz::CozJson = serde_json::from_str(token).expect("token is a coz");
    let mut pay = coz.pay.as_object().expect("pay is an object").clone();
    match value {
        Some(v) => pay.insert(field.to_string(), v),
        None => pay.shift_remove(field),
    };
    // The signer owns these; the rest is the token as issued, in its order.
    let typ = pay.shift_remove("typ").expect("typ");
    let now = pay
        .shift_remove("now")
        .and_then(|n| n.as_i64())
        .expect("now");
    pay.shift_remove("alg");
    pay.shift_remove("tmb");
    let signed = cyphr::CozDraft::new(
        typ.as_str().expect("typ is text"),
        now,
        pay,
        cyphr::PayEncoding::AsBuilt,
    )
    .sign_now(state.identity().expect("keyed server").signer())
    .expect("server signs");
    String::from_utf8(signed.to_wire()).expect("token is text")
}

fn claim(token: &str, field: &str) -> String {
    let coz: coz::CozJson = serde_json::from_str(token).expect("token is a coz");
    coz.pay[field].as_str().unwrap_or_default().to_string()
}

fn labelled(label: &str, bytes: &[u8]) -> String {
    format!("{label}:{}", Base64UrlUnpadded::encode_string(bytes))
}

async fn http_session(state: &Arc<AppState>, token: String) -> (StatusCode, serde_json::Value) {
    post_json(build_router(state.clone()), "/auth/session", token).await
}

/// Claim: a login by an ES256 key and by an Ed25519 key issues a token whose
/// `ltmb` is `<ALG>:<b64ut>` of the key's thumbprint in the key's own hash
/// family (SHA-256 and SHA-512), and `/auth/session` reports `tmb` in the
/// same form. Red while both are the bare b64ut.
#[tokio::test]
async fn the_login_key_claim_is_labelled_in_the_keys_hash_family() {
    let rig = rig(&[ES256_KEY, ED25519_KEY]).await;
    for (name, label, width) in [(ES256_KEY, "SHA-256", 32), (ED25519_KEY, "SHA-512", 64)] {
        let tmb = test_fixtures::Pool::load_default()
            .get(name)
            .expect("key")
            .compute_tmb()
            .expect("tmb");
        assert_eq!(tmb.as_bytes().len(), width, "{name}: hash family width");
        let want = labelled(label, tmb.as_bytes());

        let token = http_token(&rig, name).await;
        assert_eq!(claim(&token, "ltmb"), want, "{name}: token ltmb");

        let (status, answer) = http_session(&rig.state, token).await;
        assert_eq!(status, StatusCode::OK, "{name}: {answer}");
        assert_eq!(answer["payload"]["tmb"], want, "{name}: session tmb");
    }
}

/// Claim: a server-signed token that is otherwise the real login's carries
/// a bare `ltmb`, a label of another hash family than the key's width, or
/// another key's digest is refused 401 at `/auth/session`; the correctly
/// labelled one is 200 (control: the label alone is the difference). Red
/// while a bare `ltmb` opens a session.
#[tokio::test]
async fn a_bare_or_misdirected_login_key_claim_is_refused() {
    let rig = rig(&[ES256_KEY]).await;
    let token = http_token(&rig, ES256_KEY).await;
    let tmb = test_fixtures::Pool::load_default()
        .get(ES256_KEY)
        .expect("key")
        .compute_tmb()
        .expect("tmb");
    let other = test_fixtures::Pool::load_default()
        .get(ED25519_KEY)
        .expect("key")
        .compute_tmb()
        .expect("tmb");

    let refused: Vec<(&str, String)> = vec![
        ("bare", Base64UrlUnpadded::encode_string(tmb.as_bytes())),
        ("wrong family label", labelled("SHA-512", tmb.as_bytes())),
        ("lowercase label", labelled("sha-256", tmb.as_bytes())),
        (
            "another key's digest",
            labelled("SHA-256", &other.as_bytes()[..32]),
        ),
    ];
    for (what, value) in refused {
        let t = forged(&rig.state, &token, "ltmb", Some(value));
        let (status, body) = http_session(&rig.state, t).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{what} ltmb: {body}");
    }

    let good = forged(
        &rig.state,
        &token,
        "ltmb",
        Some(labelled("SHA-256", tmb.as_bytes())),
    );
    let (status, body) = http_session(&rig.state, good).await;
    assert_eq!(status, StatusCode::OK, "the labelled ltmb opens: {body}");
}

/// Claim: a permission named twice in a token's `perms` is refused 401 at
/// `/auth/session`, not de-duplicated and accepted; the same permissions
/// each named once open (control: the repeat is the only difference). The
/// token is the real login's with `perms` replaced and re-signed by the
/// server.
///
/// Turns red if: a repeated permission opens a session.
#[tokio::test]
async fn a_repeated_permission_is_refused() {
    let rig = rig(&[ES256_KEY]).await;
    let token = http_token(&rig, ES256_KEY).await;
    for (what, perms, status) in [
        ("distinct", serde_json::json!(["read", "write"]), 200),
        ("repeated", serde_json::json!(["read", "read"]), 401),
    ] {
        let t = forged_value(&rig.state, &token, "perms", Some(perms));
        let (got, body) = http_session(&rig.state, t).await;
        assert_eq!(got.as_u16(), status, "{what} perms: {body}");
    }
}

// ---- cb over a Noise session -------------------------------------------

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

async fn noise_session(rig: &Rig, name: &str) -> NoiseConnector {
    let app = build_router(rig.state.clone());
    let (_, discovery) = get_json(app.clone(), "/server").await;
    let d = &discovery["payload"];
    let g = &d["genesis"];
    let b64 = |v: &serde_json::Value| Base64UrlUnpadded::decode_vec(v.as_str().expect("b64"));
    let genesis = cyphr::Key::new(
        g["alg"].as_str().expect("alg").to_string(),
        coz::Thumbprint::from_bytes(b64(&g["tmb"]).expect("tmb")),
        b64(&g["pub"]).expect("pub"),
    )
    .expect("key binds its tmb")
    .with_first_seen(g["first_seen"].as_i64().expect("first_seen"));
    let mut held = PeerChain::pin(
        &d["pg"].as_str().expect("pg").parse().expect("labelled pg"),
        genesis,
    )
    .await;
    held.follow(&RouterConnector(app))
        .await
        .expect("follow the server chain");
    NoiseConnector::connect(addr_of(rig), &mut held, &signer(name), rig.pg(name))
        .await
        .expect("an authenticated session")
}

fn addr_of(rig: &Rig) -> SocketAddr {
    rig.addr
}

async fn over_noise(conn: &NoiseConnector, request: Request) -> (u16, serde_json::Value) {
    match conn.exchange(&request).await {
        Ok(bytes) => (200, serde_json::from_slice(&bytes).expect("json")),
        Err(ConnectError::NonSuccess(status)) => (status, serde_json::Value::Null),
        Err(other) => panic!("transport failed: {other}"),
    }
}

/// Claim: a token minted over a Noise session carries `cb` as
/// `BLAKE2s:<b64ut>` of that session's handshake hash, opens a session on
/// its own channel, and is refused there when the claim is bare, carries
/// another algorithm's label, or names a different digest. Red
/// while `cb` is the bare b64ut and a bare one is accepted.
#[tokio::test]
async fn the_channel_claim_is_labelled_and_a_bare_one_is_refused() {
    let rig = rig(&[ES256_KEY]).await;
    let conn = noise_session(&rig, ES256_KEY).await;
    let h = conn.channel_binding().expect("binding").as_bytes().to_vec();
    let body = login_body(ES256_KEY, rig.pg(ES256_KEY), Some(&h)).await;
    let (status, login) = over_noise(&conn, Request::post("/auth/login", body.into_bytes())).await;
    assert_eq!(status, 200, "{login}");
    let token = token_of(&login);

    let present = |t: String| Request::post("/auth/session", t.into_bytes());
    let want = labelled(CHANNEL_LABEL, &h);
    let mut other = h.clone();
    other[0] ^= 1;
    let refused: Vec<(&str, String)> = vec![
        ("bare", Base64UrlUnpadded::encode_string(&h)),
        ("wrong label", labelled("SHA-256", &h)),
        ("another digest", labelled(CHANNEL_LABEL, &other)),
    ];
    for (what, value) in refused {
        let t = forged(&rig.state, &token, "cb", Some(value));
        let (status, _) = over_noise(&conn, present(t)).await;
        assert_eq!(status, 401, "{what} cb must be refused");
    }

    let (status, answer) = over_noise(&conn, present(token.clone())).await;
    assert_eq!(
        status, 200,
        "the control opens on its own channel: {answer}"
    );
    assert_eq!(claim(&token, "cb"), want, "the issued channel claim");
}
