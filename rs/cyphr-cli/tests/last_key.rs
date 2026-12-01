//! Last key, CLI: every command that commits a key
//! transaction finalizes it with a key that is active after the commit's
//! own transactions (SPEC 6.2, 6.3, 6.4; nrd: "You can sign something which
//! makes that key invalid, but during that signature it is valid. After
//! that signature it can no longer be used.").
//!
//! - `key replace` finalizes with the new key.
//! - An in-commit self-revoke or self-delete finalizes with another active key.
//! - With no other key, both are refused with a message naming `key naked-revoke`, and the identity
//!   is untouched.
//!
//! End to end: real `cyphr` processes over one keystore and store. The
//! finalizer is read from `tx list`, whose last coz is the commit's
//! `commit/create`.
//!
//! Red while `commit_key_tx` finalizes with the signer, so a
//! replaced, revoked or deleted key closes its own commit, and a last key
//! can revoke or delete itself.

mod common;

use common::{User, tmb};

/// `(kind, signer)` of the last coz of the identity's chain.
fn closing(user: &User, id: &str) -> (String, String) {
    let list = user.setup(&["tx", "list", &format!("--identity={id}")]);
    let last = list["cozies"]
        .as_array()
        .and_then(|c| c.last())
        .unwrap_or_else(|| panic!("tx list has no cozies: {list}"))
        .clone();
    (
        last["kind"].as_str().expect("kind").to_owned(),
        last["signer"].as_str().expect("signer").to_owned(),
    )
}

/// An identity with a third key, `added`, on top of its genesis key and
/// the key `new_identity` adds.
fn two_keys(user: &User) -> (String, String, String) {
    let id = user.new_identity();
    let genesis = tmb(&id).to_owned();
    let added = user.setup(&[
        "key",
        "add",
        &format!("--identity={id}"),
        &format!("--signer={genesis}"),
    ])["added_key"]
        .as_str()
        .expect("added_key")
        .to_owned();
    (id, genesis, added)
}

/// The thumbprints of the identity's active keys.
fn active(user: &User, id: &str) -> Vec<String> {
    user.setup(&["key", "list", &format!("--identity={id}")])["active_keys"]
        .as_array()
        .expect("active_keys")
        .iter()
        .map(|k| k["tmb"].as_str().expect("tmb").to_owned())
        .collect()
}

/// A one-key identity: the genesis commit of a single key, nothing else.
fn one_key(user: &User) -> (String, String) {
    let key = user.setup(&["key", "generate", "--algo", "ES256"]);
    let id = key["tmb"].as_str().expect("tmb").to_owned();
    let genesis = id.rsplit(':').next().expect("a digest").to_owned();
    user.setup(&["upgrade", &format!("--identity={id}")]);
    (id, genesis)
}

/// `key replace` closes its commit with the key it introduced, never
/// with the key it replaced.
#[test]
fn key_replace_finalizes_with_the_new_key() {
    let user = User::new();
    let (id, genesis, _) = two_keys(&user);
    let replaced = user.setup(&[
        "key",
        "replace",
        &format!("--identity={id}"),
        &format!("--signer={genesis}"),
    ]);
    let new_key = replaced["new_key"].as_str().expect("new_key");

    let (kind, signer) = closing(&user, &id);
    assert!(
        kind.contains("commit"),
        "last coz is {kind}, not the commit/create"
    );
    assert_eq!(
        signer, new_key,
        "the replace commit is closed by the new key"
    );
    assert_ne!(signer, genesis, "the replaced key closed its own replace");
}

/// A key revoking itself in a commit leaves the closing signature to
/// another active key.
#[test]
fn a_self_revoke_with_a_second_key_finalizes_with_the_other_key() {
    let user = User::new();
    let (id, _, second) = two_keys(&user);
    let others: Vec<String> = active(&user, &id)
        .into_iter()
        .filter(|t| *t != second)
        .collect();
    let revoked = user.run(&[
        "key",
        "revoke",
        &format!("--identity={id}"),
        &format!("--key={second}"),
        &format!("--signer={second}"),
    ]);
    assert!(revoked.ok, "revoke refused: {}", revoked.stderr);

    let (kind, signer) = closing(&user, &id);
    assert!(
        kind.contains("commit"),
        "last coz is {kind}, not the commit/create"
    );
    assert!(
        others.contains(&signer),
        "the revoke commit is closed by {signer}, not by another active key of {others:?}"
    );
}

/// A key deleting itself in a commit likewise.
#[test]
fn a_self_delete_with_a_second_key_finalizes_with_the_other_key() {
    let user = User::new();
    let (id, _, second) = two_keys(&user);
    let others: Vec<String> = active(&user, &id)
        .into_iter()
        .filter(|t| *t != second)
        .collect();
    let deleted = user.run(&[
        "key",
        "delete",
        &format!("--identity={id}"),
        &format!("--key={second}"),
        &format!("--signer={second}"),
    ]);
    assert!(deleted.ok, "delete refused: {}", deleted.stderr);

    let (kind, signer) = closing(&user, &id);
    assert!(
        kind.contains("commit"),
        "last coz is {kind}, not the commit/create"
    );
    assert!(
        others.contains(&signer),
        "the delete commit is closed by {signer}, not by another active key of {others:?}"
    );
}

/// With no second key, a self-revoke or self-delete is refused with a
/// message naming `key naked-revoke` (SPEC 6.4: a last key ends with a naked
/// revoke), and the identity keeps its commit and its key.
#[test]
fn a_last_key_cannot_revoke_or_delete_itself_and_is_pointed_to_naked_revoke() {
    for sub in ["revoke", "delete"] {
        let user = User::new();
        let (id, genesis) = one_key(&user);
        let before = user.commit_count(&id);
        let r = user.run(&[
            "key",
            sub,
            &format!("--identity={id}"),
            &format!("--key={genesis}"),
            &format!("--signer={genesis}"),
        ]);
        assert!(!r.ok, "`key {sub}` of the only key succeeded: {}", r.stdout);
        assert!(
            r.stderr.contains("naked-revoke"),
            "`key {sub}`: the refusal must name `key naked-revoke`: {}",
            r.stderr
        );
        assert_eq!(user.commit_count(&id), before, "`key {sub}` added a commit");
        let keys = user.setup(&["key", "list", &format!("--identity={id}")]);
        assert_eq!(
            keys["active_keys"].as_array().map(Vec::len),
            Some(1),
            "`key {sub}` left the identity without its key"
        );
    }
}
