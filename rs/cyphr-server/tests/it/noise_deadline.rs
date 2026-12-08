//! One deadline per transport: the Noise carrier ends an exchange that
//! stalls at `request_timeout_secs`, as the HTTP listener does. Before, the
//! only bound on a Noise request was a fixed 120 s idle wait, and the HTTP
//! side had a second, router-level deadline on top of the listener's.
//!
//! The HTTP half (lower and upper time bounds) stays in
//! `listener_timeouts.rs`. A client that sends a head and stalls is
//! disconnected within about one second, not after the idle timeout.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use cyphr_net::transport::{Channel, Role, assemble_statement, decode_ack, statement_pay};
use test_fixtures::spawn::SpawnTied;

/// A keyed server with the transport on and a one-second request deadline.
struct Server {
    child: std::process::Child,
    transport: std::net::SocketAddr,
    _dir: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start() -> Server {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("server.toml");
    std::fs::write(
        &config,
        format!(
            "[limits]\n{}\nrequest_timeout_secs = 1\n",
            crate::common::ROOMY_STORAGE
        ),
    )
    .expect("config");
    let key = crate::common::write_signing_key(dir.path());
    crate::common::ops::ensure_server_init(&dir.path().join("data"), &key);
    let mut child = Command::new(env!("CARGO_BIN_EXE_cyphr-server"))
        .arg("--config")
        .arg(&config)
        .args([
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--transport-listen",
            "127.0.0.1:0",
        ])
        .arg("--data-dir")
        .arg(dir.path().join("data"))
        .arg("--signing-key-path")
        .arg(&key)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn_tied()
        .expect("spawn cyphr-server");
    let mut lines = BufReader::new(child.stdout.take().expect("piped")).lines();
    let transport = loop {
        let line = lines
            .next()
            .expect("the server exited before announcing its transport")
            .expect("stdout");
        if let Some(addr) = line.strip_prefix("transport listening on ") {
            break addr.trim().parse().expect("a socket address");
        }
    };
    std::thread::spawn(move || lines.for_each(drop));
    Server {
        child,
        transport,
        _dir: dir,
    }
}

/// An authenticated session as a Level 1 principal (its id is its key's
/// thumbprint; the statement carries the key sidecar).
async fn authenticated(addr: std::net::SocketAddr) -> Channel<tokio::net::TcpStream> {
    let kp = coz::Alg::Ed25519.generate_keypair();
    let tmb = kp.alg.compute_thumbprint(&kp.pub_bytes).expect("tmb");
    let pg = cyphr::PrincipalGenesis::from_digest(cyphr::HashAlg::Sha512, tmb.as_bytes().to_vec())
        .expect("a digest width");
    let mut channel =
        Channel::initiate(tokio::net::TcpStream::connect(addr).await.expect("connect"))
            .await
            .expect("handshake");
    let h = channel.handshake_hash().to_vec();
    channel.recv_one().await.expect("the server's statement");
    let alg = kp.alg.name();
    let pay = statement_pay(alg, &tmb, &pg, Role::Initiator, &h, 1_700_000_000).expect("pay");
    let (sig, _) = coz::sign_json(&pay, alg, &kp.prv_bytes, &kp.pub_bytes).expect("sign");
    channel
        .send_one(
            &assemble_statement(&pay, &sig, Some((alg, &kp.pub_bytes, &tmb))).expect("statement"),
        )
        .await
        .expect("send the statement");
    decode_ack(&channel.recv_one().await.expect("ack")).expect("the server accepts a Level 1 key");
    channel
}

/// Claim: a client that authenticates, sends the first chunk of a request
/// whose declared length is larger, and then stalls is cut off at the
/// request deadline: not before it (the lower bound) and well before the
/// old 120 s idle wait (the upper bound).
/// End-to-end: yes (the real binary over a socket). Turns red if the Noise
/// session outlives `request_timeout_secs`.
#[tokio::test]
async fn a_stalled_noise_exchange_ends_at_the_request_timeout() {
    let server = start();
    let mut channel = authenticated(server.transport).await;
    let mut head = 100_000u32.to_be_bytes().to_vec();
    head.extend_from_slice(b"GET /serv");
    channel.send_one(&head).await.expect("a partial request");

    let started = Instant::now();
    let ended = tokio::time::timeout(Duration::from_secs(5), channel.recv_one()).await;
    let after = started.elapsed();
    assert!(
        ended.is_ok(),
        "the stalled exchange is still open {after:?} after it began, with a 1 s request timeout"
    );
    assert!(
        after >= Duration::from_millis(800),
        "the exchange ended early, at {after:?}, before the request timeout"
    );
}
