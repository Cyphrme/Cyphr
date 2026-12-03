//! A read command given a `--store` that does not exist refuses and creates
//! nothing: a mistyped store path must not silently become an empty store.
//! Commands that make a store (`init`, the first write) still create one.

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
#[ignore = "RED(missing-store-is-refused): the CLI's store open creates the directory, so a \
            mistyped --store becomes an empty store"]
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
