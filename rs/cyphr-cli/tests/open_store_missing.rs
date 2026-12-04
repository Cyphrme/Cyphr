//! A command given a `--store` that does not exist creates nothing unless it
//! makes an identity's first commit: a mistyped store path must not silently
//! become an empty store. `tx list` and `key add` refuse; `inspect` reads an
//! uncommitted identity from the keystore alone and opens no store.

mod common;

use std::process::{Command, Output};

use common::User;

fn tx_list(user: &User, store: &str, id: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cyphr"))
        .arg("--keystore")
        .arg(user.keystore())
        .arg("--store")
        .arg(store)
        .args([
            "--format",
            "json",
            "tx",
            "list",
            &format!("--identity={id}"),
        ])
        .output()
        .expect("running cyphr")
}

/// Claim: `tx list` against a store path that holds no store exits non-zero
/// with an error that names the path, and creates neither the directory nor
/// anything in it. Red when: the open creates `blobs/` and `index/` there.
/// End to end: real binary.
#[test]
fn a_read_command_on_a_missing_store_creates_nothing() {
    let user = User::new();
    let id = user.new_identity();
    let typo = user.dir.path().join("typo-store");

    let out = tx_list(&user, &format!("file:{}", typo.display()), &id);

    assert!(
        !typo.exists(),
        "the missing store was created at {}",
        typo.display()
    );
    assert!(
        !out.status.success(),
        "exit 0: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(typo.to_str().expect("utf8")),
        "the error does not name the path: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Claim (control): the same command on the user's real store succeeds.
/// Regression pin: green today, and guards the fix against refusing a store
/// that exists.
#[test]
fn a_read_command_on_a_real_store_still_works() {
    let user = User::new();
    let id = user.new_identity();

    let out = tx_list(&user, &user.store_uri(), &id);

    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Claim: `inspect` against a store path that holds no store opens nothing:
/// it answers from the keystore (the identity is uncommitted there) and
/// creates neither the directory nor anything in it; an identity the
/// keystore does not hold is refused as unresolvable. Red when: the open
/// creates `typo-store/` and exits 0 over it. End to end: real binary.
#[test]
fn inspect_on_a_missing_store_reads_the_keystore_and_creates_nothing() {
    let user = User::new();
    let id = user.new_identity();
    let typo = user.dir.path().join("typo-store");
    let store = format!("file:{}", typo.display());
    let run = |id: &str| {
        Command::new(env!("CARGO_BIN_EXE_cyphr"))
            .arg("--keystore")
            .arg(user.keystore())
            .arg("--store")
            .arg(&store)
            .args(["--format", "json", "inspect", &format!("--identity={id}")])
            .output()
            .expect("running cyphr")
    };

    let known = run(&id);
    assert!(
        known.status.success(),
        "{}",
        String::from_utf8_lossy(&known.stderr)
    );
    assert!(!typo.exists(), "inspect created {}", typo.display());

    let unknown = run("SHA-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    assert!(!unknown.status.success());
    assert!(
        String::from_utf8_lossy(&unknown.stderr).contains("cannot resolve genesis"),
        "{}",
        String::from_utf8_lossy(&unknown.stderr)
    );
    assert!(!typo.exists(), "inspect created {}", typo.display());
}

/// Claim: `key add` against a store path that holds no store refuses with
/// the "holds no store" error naming the path, signs nothing and creates
/// nothing, and the user's real store still holds the identity's two
/// commits. Red when: the open creates `typo-store/` and the add commits
/// there. End to end: real binary.
#[test]
fn key_add_on_a_missing_store_refuses_and_creates_nothing() {
    let user = User::new();
    let id = user.new_identity();
    let typo = user.dir.path().join("typo-store");

    let out = Command::new(env!("CARGO_BIN_EXE_cyphr"))
        .arg("--keystore")
        .arg(user.keystore())
        .arg("--store")
        .arg(format!("file:{}", typo.display()))
        .args([
            "--format",
            "json",
            "key",
            "add",
            &format!("--identity={id}"),
            &format!("--signer={id}"),
        ])
        .output()
        .expect("running cyphr");

    assert!(!out.status.success(), "exit 0");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("holds no store") && said.contains(typo.to_str().expect("utf8")),
        "{said}"
    );
    assert!(!typo.exists(), "key add created {}", typo.display());
    assert_eq!(user.commit_count(&id), 2, "the real store is untouched");
}
