//! A push reads the server's refusal by its `kind`, not by matching words in
//! its message (F2). A commit the peer took from elsewhere between the tip
//! read and the send is refused `coz_reuse`; the push is still a success
//! because the peer's tip then holds it. The test rewrites the message text
//! in flight: the path must not change.
//!
//! Red at 34c5bb67: `commands/network.rs` tests `message.contains("COZ_REUSE")`,
//! so a refusal whose text says something else fails the push.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::proxy::{Proxy, Resp};
use common::{Server, User, accepted};

/// A principal whose chain has two commits, the second held by `server`
/// but not yet by the stale tip answer `snapshot` recorded after the first.
fn two_commits_with_a_stale_tip(server: &Server) -> (User, String, Vec<u8>) {
    let a = User::new();
    let g = a.setup(&["key", "generate", "--algo", "ES256"]);
    let id = g["tmb"].as_str().expect("tmb").to_owned();
    a.setup(&["upgrade", &format!("--identity={id}")]);
    accepted(&a.push(&id, &server.url), "the first commit to the peer");

    // What the peer says its tip is while it holds only the first commit.
    let recorder = Proxy::to(&server.url);
    let seen = Arc::new(Mutex::new(None::<Vec<u8>>));
    let keep = Arc::clone(&seen);
    recorder.rewrite(move |req, resp| {
        if req.target.starts_with("/tip") && resp.status == 200 {
            keep.lock()
                .expect("snapshot")
                .get_or_insert(resp.body.clone());
        }
        resp
    });
    accepted(&a.push(&id, &recorder.url), "a push that sends nothing");
    let stale = seen
        .lock()
        .expect("snapshot")
        .clone()
        .expect("a /tip answer was seen");

    a.add_key(&id);
    accepted(&a.push(&id, &server.url), "the second commit to the peer");
    (a, id, stale)
}

/// One push of the full local chain through a proxy whose first `/tip`
/// answer is the stale one, so the CLI sends a commit the peer holds. With
/// `reword`, every refusal's text is replaced and only its `kind` is left.
fn push_over_a_stale_tip(server: &Server, reword: bool) -> common::Ran {
    let (a, id, stale) = two_commits_with_a_stale_tip(server);
    let proxy = Proxy::to(&server.url);
    let tips = AtomicUsize::new(0);
    proxy.intercept(move |req| {
        (req.target.starts_with("/tip") && tips.fetch_add(1, Ordering::SeqCst) == 0).then(|| Resp {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: stale.clone(),
        })
    });
    if reword {
        proxy.rewrite(|req, mut resp| {
            if req.method == "POST" && req.target == "/push" && resp.status >= 400 {
                let text = String::from_utf8_lossy(&resp.body).replace("COZ_REUSE", "ALREADY-HELD");
                resp.body = text.into_bytes();
            }
            resp
        });
    }
    a.push(&id, &proxy.url)
}

/// Claim (control): over a stale tip the CLI sends a held commit, the peer
/// refuses it `coz_reuse`, and the push succeeds. This is what makes the
/// next test mean something: the refusal path is reached.
/// End-to-end: yes. Not red at 34c5bb67 (the text still says `COZ_REUSE`).
#[test]
fn a_held_commit_over_a_stale_tip_is_a_success() {
    let server = Server::start_keyed("svc.example");
    accepted(
        &push_over_a_stale_tip(&server, false),
        "a commit the peer already holds",
    );
}

/// Claim: the same push succeeds when the refusal's text is rewritten, so the
/// CLI keys on the refusal's `kind` and the message is for people only.
/// End-to-end: yes. Turns red if the push reads the message.
#[test]
fn a_refusal_is_read_by_its_kind_whatever_its_text() {
    let server = Server::start_keyed("svc.example");
    accepted(
        &push_over_a_stale_tip(&server, true),
        "a held commit refused with rewritten text",
    );
}
