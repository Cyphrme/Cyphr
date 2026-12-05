//! An offline command given a `--data-dir` that holds no store refuses and
//! changes nothing. A mistyped path must not silently create a store (and
//! report success over it): `backup ./bk --data-dir ./typo` once printed
//! "backed up 0 principal(s)" and exited 0.
//!
//! The commands are read from the binary's own `--help`, so an offline
//! command added later is covered without editing this file. Those that
//! open no store (`serve` creates one on an empty directory by design,
//! `key` and `invite` touch no store, `restore` and `init` are the offline
//! commands that may create `record/`) are excluded by name below.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

mod common;
use test_fixtures::spawn::SpawnTied;

const BIN: &str = env!("CARGO_BIN_EXE_cyphr-server");

/// Commands that do not open an existing store: see the module comment.
/// `init` creates the server's principal, and so the store of a fresh
/// server, like `serve`.
const NOT_STORE_OPENING: [&str; 6] = ["serve", "restore", "init", "key", "invite", "help"];

/// The subcommand names `cyphr-server --help` lists.
fn offline_commands() -> Vec<String> {
    let out = Command::new(BIN).arg("--help").output().expect("--help");
    let help = String::from_utf8_lossy(&out.stdout).into_owned();
    let names: Vec<String> = help
        .lines()
        .skip_while(|l| !l.starts_with("Commands:"))
        .skip(1)
        .take_while(|l| !l.trim().is_empty())
        .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
        .filter(|n| !NOT_STORE_OPENING.contains(&n.as_str()))
        .collect();
    assert!(
        names.len() >= 5,
        "the subcommand list was not read from --help: {help}"
    );
    names
}

/// A config file outside the data directory, so the directory under test is
/// touched only by the command.
fn config_in(dir: &Path) -> PathBuf {
    let path = dir.join("server.toml");
    std::fs::write(&path, format!("[limits]\n{}\n", common::ROOMY_STORAGE)).expect("config");
    path
}

/// Run `name` against `data`, with the extra arguments the command needs,
/// all of them paths or values that exist or are never created in `scratch`.
fn run(scratch: &Path, name: &str, data: &Path) -> Output {
    if !scratch.join("signing-key.json").exists() {
        common::write_signing_key(scratch);
    }
    let mut cmd = Command::new(BIN);
    cmd.arg("--config").arg(config_in(scratch)).arg(name);
    match name {
        "backup" => cmd.arg(scratch.join("bk0")),
        "export" => cmd.arg(scratch.join("exported")),
        "unpin" => cmd.arg("http://peer.example"),
        "rotate-key" => cmd
            .arg("--signing-key-path")
            .arg(scratch.join("signing-key.json")),
        _ => &mut cmd,
    };
    cmd.arg("--data-dir").arg(data).output().expect("spawn")
}

fn said(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// Claim: every offline command refuses a `--data-dir` without `record/`,
/// whether the directory is missing or empty: non-zero exit, an error that
/// names the path, and the directory (and any output path) left exactly as
/// it was. Red when: a command exits 0, or `record/` or `index/` appears.
/// End to end: real binary.
#[test]
fn every_offline_command_refuses_a_directory_without_a_store() {
    for name in offline_commands() {
        for existing in [false, true] {
            let scratch = tempfile::tempdir().expect("tempdir");
            let data = scratch.path().join("typo");
            if existing {
                std::fs::create_dir(&data).expect("empty dir");
            }

            let out = run(scratch.path(), &name, &data);

            let context = format!(
                "{name} on a {} directory: {}",
                if existing { "empty" } else { "missing" },
                said(&out)
            );
            assert!(!out.status.success(), "exit 0: {context}");
            assert!(
                said(&out).contains(data.to_str().expect("utf8")),
                "the error does not name the path: {context}"
            );
            assert!(!data.join("record").exists(), "record/ created: {context}");
            assert!(!data.join("index").exists(), "index/ created: {context}");
            if existing {
                assert_eq!(
                    std::fs::read_dir(&data).expect("dir").count(),
                    0,
                    "the directory changed: {context}"
                );
            } else {
                assert!(
                    !data.exists(),
                    "the missing directory was created: {context}"
                );
            }
            assert!(
                !scratch.path().join("bk0").exists(),
                "a backup was written: {context}"
            );
            assert!(
                !scratch.path().join("exported").exists(),
                "an export was written: {context}"
            );
        }
    }
}

/// Claim (control): the same commands still work on a directory holding a
/// store. Regression pin: green today, and guards the fix against refusing
/// a real store. `rotate-key` is left out: it refuses a store whose server
/// principal was never booted, which is its own tested behavior.
#[tokio::test]
async fn the_offline_commands_still_work_on_a_real_store() {
    let (_, first, _) = common::ops::golden_chain().await;
    for name in offline_commands().into_iter().filter(|n| n != "rotate-key") {
        let scratch = tempfile::tempdir().expect("tempdir");
        let data = scratch.path().join("data");
        common::ops::push_all(&data, vec![first.clone()]).await;

        let out = run(scratch.path(), &name, &data);

        assert!(
            out.status.success(),
            "{name} on a real store: {}",
            said(&out)
        );
    }
}

/// Claim (control): `restore` into a data directory with no `record/` still
/// creates it. This is the one offline command allowed to: restoring onto a
/// fresh machine is its purpose, and there is no store to mistype yet.
/// Regression pin: green today.
#[tokio::test]
async fn restore_into_a_directory_without_a_store_creates_it() {
    let scratch = tempfile::tempdir().expect("tempdir");
    let source = scratch.path().join("source");
    let (_, first, _) = common::ops::golden_chain().await;
    common::ops::push_all(&source, vec![first]).await;
    let backup = scratch.path().join("snap");
    let out = common::ops::server(&source, &["backup"], &[backup.to_str().expect("utf8")]);
    assert!(out.status.success(), "backup: {}", said(&out));

    let fresh = scratch.path().join("fresh");
    let out = Command::new(BIN)
        .arg("--config")
        .arg(config_in(scratch.path()))
        .arg("restore")
        .arg(&backup)
        .arg("--data-dir")
        .arg(&fresh)
        .output()
        .expect("spawn");

    assert!(out.status.success(), "restore: {}", said(&out));
    assert!(fresh.join("record").is_dir());
}

/// Claim (control): `serve` on a missing directory still creates a fresh
/// store (the server creates its genesis on an empty store). Regression pin:
/// green today.
#[test]
fn serve_on_a_missing_directory_creates_a_store() {
    let scratch = tempfile::tempdir().expect("tempdir");
    let data = scratch.path().join("fresh");
    let mut child = Command::new(BIN)
        .arg("--config")
        .arg(config_in(scratch.path()))
        .args(["serve", "--listen", "127.0.0.1:0", "--data-dir"])
        .arg(&data)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn_tied()
        .expect("spawn serve");
    let mut lines = BufReader::new(child.stdout.take().expect("piped")).lines();
    let listening = lines
        .by_ref()
        .map_while(Result::ok)
        .any(|l| l.starts_with("listening on "));
    let _ = child.kill();
    let _ = child.wait();

    assert!(listening, "serve never announced it was listening");
    assert!(
        data.join("record").is_dir(),
        "serve did not create the store"
    );
}
