//! The gossip round and the operator commands walk the stored principals a
//! page at a time and still visit every one, with more principals than any
//! page holds. Both used to load the whole set (`list_principals`) into
//! memory, which grows with data held.
//!
//! This is a regression, not a red test: `list_principals` returns every
//! principal, so both assertions hold at 34c5bb67. The defect (the whole set
//! in memory) is not observable from outside; the gate `paged-principals` in
//! `scripts/one-rule-gate` is what is red there.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use cyphr_net::HttpConnector;
use cyphr_server::config::ServerConfig;
use cyphr_server::gossip::{Gossip, Peer};
use cyphr_server::{AppState, build_router, ops};
use test_fixtures::pool::NumberedKeys;

mod common;

use common::{post_json, push_body};

/// More than two pages of 256, the page size the storage engine's own walks
/// use; a larger page in the server only makes the claim easier.
const PRINCIPALS: u32 = 520;
const T: i64 = 1_700_000_000;

type Seen = Arc<Mutex<BTreeSet<String>>>;

/// Record every `pg` the peer is asked about.
async fn record(State(seen): State<Seen>, req: Request, next: Next) -> Response {
    let pg = req
        .uri()
        .query()
        .into_iter()
        .flat_map(|q| q.split('&'))
        .find_map(|kv| kv.strip_prefix("pg="))
        .map(|v| v.replace("%3A", ":"));
    if let Some(pg) = pg {
        seen.lock().expect("seen").insert(pg);
    }
    next.run(req).await
}

/// Claim: after a round over `PRINCIPALS` stored principals, the peer was
/// asked about every one of them; and `backup` reports every one. A page that
/// drops or repeats a boundary principal turns one of the two red.
/// End-to-end: yes (a keyed peer behind a recording front, the real engine
/// and `ops::snapshot::backup`).
#[tokio::test(flavor = "multi_thread")]
async fn a_round_and_a_backup_visit_every_principal_past_one_page() {
    let keys = NumberedKeys {
        seed: "principal-pages".into(),
        count: PRINCIPALS * 2,
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let config = ServerConfig {
        data_dir: dir.path().join("data"),
        ..Default::default()
    };
    let state = Arc::new(AppState::new(config.clone()).expect("state"));
    let app = build_router(state.clone());
    let mut ids = BTreeSet::new();
    for n in 0..PRINCIPALS {
        let (first, second) = (
            keys.key(2 * n).expect("key"),
            keys.key(2 * n + 1).expect("key"),
        );
        let mut principal = cyphr::Principal::implicit(first.key().expect("key"))
            .await
            .expect("implicit");
        let bundle = test_fixtures::bundle::genesis_bundle(
            &mut principal,
            &first,
            &[second.key().expect("key")],
            T + i64::from(n),
        )
        .await
        .expect("genesis");
        let id = test_fixtures::bundle::genesis_id(&bundle).expect("genesis id");
        let (status, reply) = post_json(app.clone(), "/push", push_body(&id, &bundle)).await;
        assert!(status.is_success(), "principal {n}: {status} {reply:?}");
        ids.insert(id.to_string());
    }
    assert_eq!(
        ids.len(),
        PRINCIPALS as usize,
        "premise: distinct principals"
    );

    // The peer: keyed (so it can be pinned), holding none of them.
    let (peer, _identity, _peer_dir) = common::attestor_server().await;
    let seen = Seen::default();
    let front =
        build_router(peer).layer(axum::middleware::from_fn_with_state(seen.clone(), record));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move {
        let _ = axum::serve(listener, front).await;
    });
    let peers = [Peer::new(
        url.clone(),
        HttpConnector::with_client(state.http_client.clone(), &url, true).expect("connector"),
    )];
    Gossip::default().round(&state, &peers).await;
    let asked = seen.lock().expect("seen").clone();
    let missed: Vec<_> = ids.difference(&asked).take(3).collect();
    assert!(
        missed.is_empty(),
        "the round never asked about {} principal(s), e.g. {missed:?}",
        ids.difference(&asked).count()
    );

    drop((app, state));
    let report = ops::snapshot::backup(&config, &dir.path().join("backup"))
        .await
        .expect("backup");
    assert_eq!(
        report.principals,
        ids.len(),
        "the backup visited every principal"
    );
}
