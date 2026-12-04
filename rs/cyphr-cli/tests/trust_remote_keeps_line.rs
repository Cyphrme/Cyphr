//! `fetch --trust-remote` never deletes the owner's own signed commits.
//!
//! A refutation is an entry, never a deletion: when a device trusts the
//! peer's line over its own, the line it held stays in the blob store (the
//! record, I1) as a retained branch, and the store directory gains no swap
//! backup. Which line is the working tip afterwards, and what `verify`
//! reports then, is deliberately not asserted here.
//!
//! Server-based: needs the `cyphr-server` binary (`CYPHR_SERVER_BIN`, else
//! one `cargo build -p cyphr-server`).

mod common;

use std::collections::BTreeSet;
use std::path::Path;

use common::{Server, User, accepted};
use cyphr::PrincipalGenesis;
use cyphr_cli::commands;

/// What a store holds of one principal, read with the store lock free.
struct Held {
    /// Every commit id on the canonical chain or on a retained branch.
    commits: BTreeSet<String>,
    /// Every action blob in the principal's data tree.
    actions: BTreeSet<Vec<u8>>,
}

fn held(user: &User, id: &str) -> Held {
    let identity: PrincipalGenesis = id.parse().expect("identity");
    let engine =
        commands::common::open_store(&user.dir.path().join("data"), false).expect("open the store");
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(async {
            let mut commits: BTreeSet<String> = commands::common::raw_chain(&engine, &identity)
                .await
                .expect("canonical chain")
                .into_iter()
                .map(|c| c.commit_id)
                .collect();
            commits.extend(
                engine
                    .list_branches(&identity)
                    .await
                    .expect("retained branches")
                    .into_iter()
                    .map(|b| b.tip),
            );
            let actions = engine
                .get_patch(&identity, None, None)
                .await
                .expect("patch")
                .actions
                .into_iter()
                .flat_map(|a| a.blobs)
                .collect();
            Held { commits, actions }
        })
}

/// The names in the directory that holds a user's store.
fn listing(dir: &Path) -> BTreeSet<String> {
    std::fs::read_dir(dir)
        .expect("read the user directory")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect()
}

/// Claim: trusting the remote loses none of the owner's own signed commits
/// and leaves no swap debris beside the store; the peer's whole chain is
/// held; a second identical fetch exits 0 and loses nothing; the action the
/// owner recorded stays in the data tree. End-to-end: yes (two devices of
/// one identity, one real server).
/// Turns red on: an adoption that rebuilds the store from the peer's chain
/// and omits the owner's diverged commit (it survives only in a
/// `.pre-adopt-*` backup directory), or one that leaves a backup, scratch
/// or marker entry next to the store. Closed nowhere else: the existing
/// adoption test asserts the opposite (the diverged commit is discarded).
#[test]
#[ignore = "RED(trust-remote-keeps-own-commits): adoption swaps the store and the diverged commit \
            is held only in a .pre-adopt backup"]
fn trust_remote_keeps_every_commit_and_leaves_no_debris() {
    let server = Server::start_keyed("svc.example");
    let a = User::new();
    let id = a.new_identity();
    accepted(&a.push(&id, &server.url), "base push");
    let b = a.clone_identity(&id);
    let (ident, signer) = (format!("--identity={id}"), format!("--signer={id}"));
    let peer = format!("--peer={}", server.url);

    b.add_key(&id);
    accepted(&b.push(&id, &server.url), "B pushes first");
    let peer_chain = held(&b, &id).commits;

    // A diverges over the shared base and records one action.
    a.add_key(&id);
    a.setup(&["data", "action", &ident, &signer, "--msg=mine"]);
    assert!(!a.push(&id, &server.url).ok, "A is stale");

    let before = held(&a, &id);
    let listing_before = listing(a.dir.path());
    assert!(
        !before.actions.is_empty(),
        "the recorded action is in A's data tree before"
    );

    let r = a.run(&["fetch", &ident, &peer, "--trust-remote"]);
    // P3: the command succeeds and the peer's whole chain is held.
    assert!(r.ok, "trusting the remote must succeed: {}", r.stderr);
    let after = held(&a, &id);
    for id in &peer_chain {
        assert!(after.commits.contains(id), "peer commit {id} not held");
    }
    // P1: nothing A held is gone.
    for id in &before.commits {
        assert!(
            after.commits.contains(id),
            "A's own commit {id} is no longer held (kept: {:?})",
            after.commits
        );
    }
    // P2: no swap backup, scratch or marker appears beside the store.
    assert_eq!(
        listing(a.dir.path()),
        listing_before,
        "the directory that holds the store changed"
    );
    // P5: the recorded action is still in the data tree.
    for blob in &before.actions {
        assert!(after.actions.contains(blob), "A's recorded action is gone");
    }

    // P4: the same fetch again is idempotent and loses nothing.
    let again = a.run(&["fetch", &ident, &peer, "--trust-remote"]);
    assert!(
        again.ok,
        "a repeated adoption must succeed: {}",
        again.stderr
    );
    let twice = held(&a, &id);
    for id in before.commits.union(&peer_chain) {
        assert!(twice.commits.contains(id), "{id} lost on the second fetch");
    }
    assert_eq!(
        listing(a.dir.path()),
        listing_before,
        "the second fetch changed the directory"
    );
}
