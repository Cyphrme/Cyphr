//! The quota probe never turns a store fault into a count (`rate_limit.rs`
//! used to read a failed probe as 0, which fails open). A fault refuses the
//! write; a count under the cap lets it through.
//!
//! API this test assumes (the frame says only "a fault must surface as an
//! error that refuses the write"): `CountProbe`'s future yields
//! `Result<u64, E>` with `E` built from a `&str`. Red at 34c5bb67: that does
//! not compile, because the probe's future yields a bare `u64`.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, Response, StatusCode};
use cyphr_server::config::LimitsConfig;
use cyphr_server::rate_limit::{self, CountProbe};
use tower::{Layer, Service, ServiceExt};

const BODY: &str = r#"{"principal_id":"SHA-256:jhNcGzDHW0GmtGhlH3Kd_NfJpFIoHDeqK-PfJ3FmO9E"}"#;

/// Push `BODY` through the quota layer over an inner service that counts the
/// calls that reach it; returns the status and the inner call count.
async fn push_through(probe: CountProbe) -> (StatusCode, usize) {
    let reached = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&reached);
    let inner = tower::service_fn(move |_req: Request<Body>| {
        seen.fetch_add(1, Ordering::SeqCst);
        async { Ok::<_, Infallible>(Response::builder().status(201).body(Body::empty()).unwrap()) }
    });
    let mut svc = rate_limit::layer(&LimitsConfig::default(), probe).layer(inner);
    let mut req = Request::post("/push")
        .header("content-type", "application/json")
        .body(Body::from(BODY))
        .expect("request");
    req.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:9".parse::<SocketAddr>().expect("addr"),
    ));
    let resp = svc
        .ready()
        .await
        .expect("ready")
        .call(req)
        .await
        .expect("infallible");
    (resp.status(), reached.load(Ordering::SeqCst))
}

/// Claim: a probe that reports a store fault refuses the write (a 5xx, the
/// inner handler never reached), and a probe that counts 0 passes it. The
/// second half is the control: the layer is not simply refusing.
/// Unit-level, at the layer's public seam, because no engine fault can be
/// aimed at the probe alone. Turns red if a fault reads as a count.
#[tokio::test]
async fn a_store_fault_refuses_the_write_and_a_zero_count_passes_it() {
    let faulty: CountProbe = Arc::new(|_id| Box::pin(async { Err("injected store fault".into()) }));
    let (status, reached) = push_through(faulty).await;
    assert!(
        status.is_server_error(),
        "a probe fault is an error answer, got {status}"
    );
    assert_eq!(reached, 0, "the write must not reach the handler");

    let counting: CountProbe = Arc::new(|_id| Box::pin(async { Ok(0) }));
    let (status, reached) = push_through(counting).await;
    assert_eq!(
        (status, reached),
        (StatusCode::CREATED, 1),
        "an honest count passes"
    );
}
