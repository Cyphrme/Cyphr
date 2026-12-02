//! Removing a pin is an explicit command. A peer is pinned on first use; when
//! the server at that address becomes another principal the verifier refuses
//! it, and only `cyphr unpin --peer URL` lets the next run pin it anew.
//!
//! The command's name is this test's proposal (the frame leaves it to the
//! worker). Red at 34c5bb67: there is no `unpin` command, so the last step
//! cannot run.

mod common;

use common::proxy::Proxy;
use common::{Server, User, accepted};

fn verify(a: &User, id: &str, peer: &str) -> common::Ran {
    a.run(&[
        "verify",
        &format!("--identity={id}"),
        &format!("--peer={peer}"),
    ])
}

fn standing_of(a: &User, id: &str, peer: &str) -> String {
    let r = verify(a, id, peer);
    let v = r.json();
    v["peers"]
        .as_array()
        .and_then(|ps| ps.iter().find(|p| p["peer"] == peer))
        .map(|p| p["standing"].as_str().unwrap_or_default().to_owned())
        .unwrap_or_else(|| panic!("peer {peer} not listed: {v}"))
}

/// Claim: after a peer's identity changes, `verify` refuses it (refused);
/// after `unpin`, the same address is pinned as the principal it now is and
/// answers.
/// End-to-end: yes (two real servers behind one proxy address). Turns red if
/// no command removes the pin.
#[test]
fn unpin_lets_a_peer_whose_identity_changed_be_pinned_anew() {
    let (first, second) = (
        Server::start_keyed("svc.example"),
        Server::start_keyed("svc.example"),
    );
    let a = User::new();
    let id = a.new_identity();
    accepted(&a.push(&id, &first.url), "push to the first server");
    accepted(&a.push(&id, &second.url), "push to the second server");
    let proxy = Proxy::to(&first.url);

    assert_eq!(
        standing_of(&a, &id, &proxy.url),
        "current",
        "pinned on first use"
    );
    proxy.point_at(&second.url);
    let refused = verify(&a, &id, &proxy.url);
    assert!(
        !refused.ok,
        "premise: another principal at a pinned address is refused: {}",
        refused.stdout
    );

    let r = a.run(&["unpin", &format!("--peer={}", proxy.url)]);
    accepted(&r, "unpin the peer");
    assert_eq!(
        standing_of(&a, &id, &proxy.url),
        "current",
        "after the pin is removed the address is pinned as the principal it now is"
    );
}
