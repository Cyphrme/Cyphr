//! `verify` and `audit` say by their exit code whether the verdict was clean:
//! 0 when every peer is current and none failed, 1 when a peer is behind or
//! forked, the principal is in Error, or a peer failed. The printed verdict is
//! unchanged by the exit code.
//!
//! Red at 34c5bb67: `main.rs` has one failure exit and a verdict never
//! reaches it, so each non-clean case exits 0.

mod common;

use common::{Ran, Server, User, accepted};

/// `cyphr <command> --identity=<id> --peer=<each>` as the user ran it.
fn run(user: &User, command: &str, id: &str, peers: &[&str]) -> Ran {
    let mut args = vec![command.to_owned(), format!("--identity={id}")];
    args.extend(peers.iter().map(|p| format!("--peer={p}")));
    user.run(&args.iter().map(String::as_str).collect::<Vec<_>>())
}

/// Both commands, over `peers`: each must exit `want` and still print a
/// verdict.
fn expect_exit(user: &User, id: &str, peers: &[&str], want: i32, why: &str) {
    for command in ["verify", "audit"] {
        let r = run(user, command, id, peers);
        assert_eq!(
            r.code,
            Some(want),
            "{command} {why}: exit code (stderr: {})",
            r.stderr
        );
        assert!(
            r.json()["verdict"].is_string(),
            "{command} {why}: the verdict is still printed: {}",
            r.stdout
        );
    }
}

/// Claim: a clean verdict exits 0. This is the control that gives the other
/// cases their meaning: both peers current, nothing failed.
/// End-to-end: yes (two real servers). Turns red if a clean run exits
/// non-zero.
#[test]
fn a_current_verdict_exits_zero() {
    let (one, two) = (
        Server::start_keyed("svc.example"),
        Server::start_keyed("svc.example"),
    );
    let a = User::new();
    let id = a.new_identity();
    accepted(&a.push(&id, &one.url), "push to the first peer");
    accepted(&a.push(&id, &two.url), "push to the second peer");
    let v = run(&a, "verify", &id, &[&one.url, &two.url]).json();
    assert!(
        v["peers"]
            .as_array()
            .is_some_and(|p| p.iter().all(|p| p["standing"] == "current")),
        "premise: both peers are current: {v}"
    );
    expect_exit(&a, &id, &[&one.url, &two.url], 0, "over current peers");
}

/// Claim: a peer behind the verifier's tip exits 1.
/// End-to-end: yes. Turns red if a lagging peer exits 0.
#[test]
fn a_peer_that_is_behind_exits_one() {
    let (lagging, ahead) = (
        Server::start_keyed("svc.example"),
        Server::start_keyed("svc.example"),
    );
    let a = User::new();
    let id = a.new_identity();
    accepted(&a.push(&id, &lagging.url), "push to the lagging peer");
    a.add_key(&id);
    accepted(&a.push(&id, &ahead.url), "push the newer tip");
    let v = run(&a, "verify", &id, &[&lagging.url, &ahead.url]).json();
    let standing = v["peers"]
        .as_array()
        .and_then(|ps| ps.iter().find(|p| p["peer"] == lagging.url.as_str()))
        .map(|p| p["standing"].clone());
    assert_eq!(standing, Some("behind".into()), "premise: {v}");
    expect_exit(
        &a,
        &id,
        &[&lagging.url, &ahead.url],
        1,
        "with a peer behind",
    );
}

/// Claim: a fork (two devices extending one tip, one branch on each peer)
/// leaves the principal in Error; both commands exit 1.
/// End-to-end: yes (two servers, two devices). Turns red if Error exits 0.
#[test]
fn a_fork_and_a_principal_in_error_exit_one() {
    let (s1, s2) = (
        Server::start_keyed("svc.example"),
        Server::start_keyed("svc.example"),
    );
    let a = User::new();
    let id = a.new_identity();
    let b = a.clone_identity(&id);
    a.add_key(&id);
    b.add_key(&id);
    accepted(&a.push(&id, &s1.url), "A's branch");
    accepted(&b.push(&id, &s2.url), "B's branch");
    let v = run(&a, "verify", &id, &[&s1.url, &s2.url]).json();
    assert_eq!(
        v["verdict"], "Error",
        "premise: the principal is in Error: {v}"
    );
    expect_exit(&a, &id, &[&s1.url, &s2.url], 1, "in Error");
}

/// Claim: a peer that failed to answer exits 1 even when the other peer is
/// current and the verdict is Active.
/// End-to-end: yes (one dead port). Turns red if a failed peer exits 0.
#[test]
fn a_failed_peer_exits_one() {
    let live = Server::start_keyed("svc.example");
    let a = User::new();
    let id = a.new_identity();
    accepted(&a.push(&id, &live.url), "push");
    let dead = "http://127.0.0.1:1";
    let v = run(&a, "verify", &id, &[&live.url, dead]).json();
    assert_eq!(v["verdict"], "Active", "premise: the verdict is clean: {v}");
    expect_exit(&a, &id, &[&live.url, dead], 1, "with a failed peer");
}
