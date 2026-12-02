//! `cyphr login` answers a challenge by default; a timestamp login happens
//! only when asked for with `--timestamp` (D7). A recording proxy between the
//! command and a real keyed server shows which requests each flow makes.
//!
//! Red at 34c5bb67: with no flag the command posts a timestamp login and
//! never asks for a challenge, and `--timestamp` is not a flag.

mod common;

use common::proxy::Proxy;
use common::{Server, User, accepted, tmb};

/// A user with a pushed identity, a server for `svc.example`, and a proxy.
fn rig() -> (Server, Proxy, User, String) {
    let server = Server::start_keyed("svc.example");
    let a = User::new();
    let id = a.new_identity();
    accepted(&a.push(&id, &server.url), "publish the principal");
    let proxy = Proxy::to(&server.url);
    (server, proxy, a, id)
}

fn login(a: &User, id: &str, peer: &str, extra: &[&str]) -> common::Ran {
    let mut args = vec![
        "login".to_owned(),
        format!("--identity={id}"),
        format!("--signer={}", tmb(id)),
        "--audience=svc.example".to_owned(),
        format!("--peer={peer}"),
    ];
    args.extend(extra.iter().map(|s| (*s).to_owned()));
    a.run(&args.iter().map(String::as_str).collect::<Vec<_>>())
}

/// Requests the login made, after the setup's.
fn auth_requests(proxy: &Proxy) -> Vec<String> {
    proxy
        .log()
        .into_iter()
        .filter(|l| l.contains("/auth/"))
        .collect()
}

/// Claim: with no flag, the command fetches a challenge from the peer, signs
/// it, and posts the login: `POST /auth/challenge` precedes `POST
/// /auth/login`, and the server issues a token.
/// End-to-end: yes (real server, recording proxy). Turns red if the default
/// is a timestamp login (no challenge request).
#[test]
fn login_fetches_and_signs_a_challenge_by_default() {
    let (_server, proxy, a, id) = rig();
    let r = login(&a, &id, &proxy.url, &[]);
    accepted(&r, "login by default");
    assert!(
        r.json()["token"].is_string(),
        "a token was issued: {}",
        r.stdout
    );
    assert_eq!(
        auth_requests(&proxy),
        ["POST /auth/challenge", "POST /auth/login"],
        "the default flow asks for a challenge, then answers it"
    );
}

/// Claim: `--timestamp` is the opt-in to the timestamp flow: one login post
/// and no challenge request, and the server still issues a token.
/// End-to-end: yes. Turns red if the flag is unknown or still fetches a
/// challenge.
#[test]
fn a_timestamp_login_happens_only_with_its_flag() {
    let (_server, proxy, a, id) = rig();
    let r = login(&a, &id, &proxy.url, &["--timestamp"]);
    accepted(&r, "login with --timestamp");
    assert!(
        r.json()["token"].is_string(),
        "a token was issued: {}",
        r.stdout
    );
    assert_eq!(
        auth_requests(&proxy),
        ["POST /auth/login"],
        "the timestamp flow asks for no challenge"
    );
}
