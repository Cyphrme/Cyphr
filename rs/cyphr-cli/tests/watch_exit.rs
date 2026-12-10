//! `watch` follows `verify`'s exit rule over the worst round it saw: 0 when
//! every round was clean, 1 when any round had a peer behind or forked, the
//! principal in Error, a peer failed, or the round itself errored.

mod common;

use common::{Ran, Server, User, accepted};

/// `cyphr watch` for `rounds` rounds over `peers`, as the user ran it.
fn watch(user: &User, id: &str, peers: &[&str], rounds: u32) -> Ran {
    let mut args = vec![
        "watch".to_owned(),
        format!("--identity={id}"),
        "--interval-secs=0".to_owned(),
        format!("--rounds={rounds}"),
    ];
    args.extend(peers.iter().map(|p| format!("--peer={p}")));
    user.run(&args.iter().map(String::as_str).collect::<Vec<_>>())
}

/// Claim: clean rounds exit 0 (the control that gives the others meaning).
/// End-to-end: yes. Turns red if a clean watch exits non-zero.
#[test]
fn a_watch_of_clean_rounds_exits_zero() {
    let (one, two) = (
        Server::start_keyed("svc.example"),
        Server::start_keyed("svc.example"),
    );
    let a = User::new();
    let id = a.new_identity();
    accepted(&a.push(&id, &one.url), "push to the first peer");
    accepted(&a.push(&id, &two.url), "push to the second peer");
    let r = watch(&a, &id, &[&one.url, &two.url], 2);
    assert_eq!(r.code, Some(0), "clean watch (stderr: {})", r.stderr);
    assert_eq!(r.stdout.lines().count(), 2, "two rounds: {}", r.stdout);
}

/// Claim: a peer behind exits 1, and the verdict is still printed.
/// End-to-end: yes. Turns red if a lagging peer leaves watch at 0.
#[test]
fn a_watch_with_a_peer_behind_exits_one() {
    let (lagging, ahead) = (
        Server::start_keyed("svc.example"),
        Server::start_keyed("svc.example"),
    );
    let a = User::new();
    let id = a.new_identity();
    accepted(&a.push(&id, &lagging.url), "push to the lagging peer");
    a.add_key(&id);
    accepted(&a.push(&id, &ahead.url), "push the newer tip");
    let r = watch(&a, &id, &[&lagging.url, &ahead.url], 1);
    assert_eq!(r.code, Some(1), "peer behind (stderr: {})", r.stderr);
    assert!(
        r.json()["verdict"].is_string(),
        "verdict printed: {}",
        r.stdout
    );
}

/// Claim: a fork leaves the principal in Error and watch exits 1.
/// End-to-end: yes. Turns red if Error leaves watch at 0.
#[test]
fn a_watch_of_a_forked_principal_exits_one() {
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
    let r = watch(&a, &id, &[&s1.url, &s2.url], 1);
    assert_eq!(r.json()["verdict"], "Error", "premise: {}", r.stdout);
    assert_eq!(r.code, Some(1), "fork (stderr: {})", r.stderr);
}

/// Claim: a failed peer exits 1 although the verdict is Active.
/// End-to-end: yes. Turns red if a failed peer leaves watch at 0.
#[test]
fn a_watch_with_a_failed_peer_exits_one() {
    let live = Server::start_keyed("svc.example");
    let a = User::new();
    let id = a.new_identity();
    accepted(&a.push(&id, &live.url), "push");
    let r = watch(&a, &id, &[&live.url, "http://127.0.0.1:1"], 1);
    assert_eq!(r.json()["verdict"], "Active", "premise: {}", r.stdout);
    assert_eq!(r.code, Some(1), "failed peer (stderr: {})", r.stderr);
}

/// Claim: a round that errors outright (no peer serves the identity) is
/// reported and still exits 1, as `verify` does.
/// End-to-end: yes. Turns red if an errored round is forgotten.
#[test]
fn a_watch_whose_round_errors_exits_one() {
    let empty = Server::start_keyed("svc.example");
    let a = User::new();
    let id = a.new_identity();
    let verify = a.run(&[
        "verify",
        &format!("--identity={id}"),
        &format!("--peer={}", empty.url),
    ]);
    assert_eq!(
        verify.code,
        Some(1),
        "premise: verify of an unserved identity exits 1"
    );
    let r = watch(&a, &id, &[&empty.url], 1);
    assert_eq!(r.code, Some(1), "errored round (stderr: {})", r.stderr);
}
