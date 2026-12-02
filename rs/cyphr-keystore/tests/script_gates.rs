//! Where the source gates live: every grep over source is a rule of
//! `scripts/one-rule-gate`, CI runs that script, and no cargo test keeps a
//! second copy. The function-length scanner stays a cargo test
//! (`cyphr-storage/tests/storage_gates.rs`).
//!
//! These sit in this crate because it builds on its own: the storage crate
//! does not compile until `Indexer::is_key_held` exists, and a gate that
//! cannot compile cannot report which rule it is red on.
//!
//! Red at bfba830a, per test: the CI file names no `one-rule-gate`; the
//! keystore's `one_rule_gate.rs` and storage_gates.rs's two greps still
//! exist; the script has no rule for the moved patterns, so a scratch
//! repository holding each prints nothing; `get_key`, `IndexerError::NotFound`
//! and `max_clock_skew` are still in source.

use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the crate is two levels below the repository root")
        .to_path_buf()
}

fn git_grep(args: &[&str], pathspecs: &[&str]) -> Vec<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root())
        .arg("grep")
        .arg("-n")
        .args(args)
        .arg("--")
        .args(pathspecs)
        .output()
        .expect("git runs");
    match out.status.code() {
        Some(0) => String::from_utf8(out.stdout)
            .expect("utf-8")
            .lines()
            .map(str::to_owned)
            .collect(),
        Some(1) => Vec::new(),
        _ => panic!("git grep failed: {}", String::from_utf8_lossy(&out.stderr)),
    }
}

/// Gate 1. A workflow step runs the script; the script exits 1 when any
/// rule prints a line, so running it is what fails the job.
#[test]
fn ci_runs_the_one_rule_gate() {
    let ci = std::fs::read_to_string(root().join(".github/workflows/ci.yml")).expect("ci.yml");
    let runs_it = ci.lines().any(|l| {
        let l = l.trim_start();
        (l.starts_with("run:") || l.starts_with("- run:")) && l.contains("scripts/one-rule-gate")
    });
    assert!(
        runs_it,
        "no `run:` step of ci.yml invokes scripts/one-rule-gate"
    );
}

/// Gate 2, the deletions: the keystore's gate test is gone, and the two
/// greps no longer exist as cargo tests.
#[test]
fn the_cargo_copies_of_the_greps_are_gone() {
    let keystore_copy = root().join("rs/cyphr-keystore/tests/one_rule_gate.rs");
    assert!(
        !keystore_copy.exists(),
        "{} still exists",
        keystore_copy.display()
    );
    let storage = std::fs::read_to_string(root().join("rs/cyphr-storage/tests/storage_gates.rs"))
        .expect("storage_gates.rs");
    for moved in [
        "fn no_unwrap_or_default_in_the_indexers",
        "fn no_first_cloned_unwrap_or_default_in_the_engine",
    ] {
        assert!(
            !storage.contains(moved),
            "storage_gates.rs still defines `{moved}`; it is a rule of the script"
        );
    }
}

/// Gate 2, the rules: each moved pattern, planted in a scratch repository
/// at a path the rule covers, makes the script print that path and exit 1.
/// The unplanted repository is the control: the script exits 0 and prints
/// nothing, so a hit is the planted line's.
#[test]
fn each_moved_rule_fires_on_its_pattern() {
    let planted: &[(&str, &str)] = &[
        // storage_gates.rs, both greps.
        (
            "rs/cyphr-index-fjall/src/planted_a.rs",
            "fn f(x: Option<u8>) { let _ = x.unwrap_or_default(); }\n",
        ),
        (
            "rs/cyphr-storage/src/index/planted_b.rs",
            "fn f(x: Option<u8>) { let _ = x.unwrap_or_default(); }\n",
        ),
        (
            "rs/cyphr-storage/src/engine/planted_c.rs",
            "fn f(v: &[String]) { let _ = v.first().cloned().unwrap_or_default(); }\n",
        ),
        // keystore one_rule_gate.rs, the deleted copies.
        ("rs/cyphr-server/src/p_head.rs", "fn head_is_bound() {}\n"),
        (
            "rs/cyphr-server/src/p_tip.rs",
            "fn tip_matches_report() {}\n",
        ),
        (
            "rs/cyphr-cli/src/p_equiv.rs",
            "fn check_equivocation() {}\n",
        ),
        (
            "rs/cyphr-cli/src/p_receipt.rs",
            "fn receipt_signature_verifies() {}\n",
        ),
        ("rs/cyphr-server/src/p_aband.rs", "fn abandoned() {}\n"),
        ("rs/cyphr-cli/src/p_latest.rs", "fn latest_now() {}\n"),
        ("rs/cyphr-server/src/p_entry.rs", "struct PeerEntry;\n"),
        ("rs/cyphr-cli/src/p_pull.rs", "struct PullPeer;\n"),
    ];

    let repo = tempfile::tempdir().expect("scratch repository");
    let run_git = |args: &[&str]| {
        let st = Command::new("git")
            .arg("-C")
            .arg(repo.path())
            .args(args)
            .status()
            .expect("git runs");
        assert!(st.success(), "git {args:?} failed");
    };
    run_git(&["init", "-q"]);
    std::fs::create_dir_all(repo.path().join("scripts")).unwrap();
    std::fs::copy(
        root().join("scripts/one-rule-gate"),
        repo.path().join("scripts/one-rule-gate"),
    )
    .expect("copy the script");
    let gate = |label: &str| {
        run_git(&["add", "-A"]);
        let out = Command::new("bash")
            .arg("scripts/one-rule-gate")
            .current_dir(repo.path())
            .output()
            .expect("the gate runs");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            format!("{label}: {}", String::from_utf8_lossy(&out.stderr)),
        )
    };

    // Control: a clean tree with a benign source file.
    std::fs::create_dir_all(repo.path().join("rs/cyphr-server/src")).unwrap();
    std::fs::write(
        repo.path().join("rs/cyphr-server/src/ok.rs"),
        "fn ok() {}\n",
    )
    .unwrap();
    let (code, stdout, err) = gate("control");
    assert!(
        code == Some(0) && stdout.is_empty(),
        "the control repository is not clean (exit {code:?}): {stdout}{err}"
    );

    for (path, body) in planted {
        let full = repo.path().join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(&full, body).unwrap();
    }
    let (code, stdout, err) = gate("planted");
    assert_eq!(code, Some(1), "the gate must exit 1 on hits: {stdout}{err}");
    let silent: Vec<&str> = planted
        .iter()
        .map(|(path, _)| *path)
        .filter(|path| !stdout.lines().any(|l| l.contains(path)))
        .collect();
    assert!(
        silent.is_empty(),
        "no rule of the gate fires on these planted files: {silent:?}\n{stdout}"
    );
}

/// Gate 4: the one-row reader is gone from the indexers.
#[test]
fn the_dead_names_are_gone_from_source() {
    let get_key = git_grep(
        // `-w`: `get_key_value` is a map method, not the indexer's.
        &["-w", "get_key"],
        &[
            ":(glob)rs/cyphr-storage/src/index/**",
            ":(glob)rs/cyphr-index-fjall/src/**",
        ],
    );
    assert!(
        get_key.is_empty(),
        "get_key remains:\n{}",
        get_key.join("\n")
    );
}

/// Gate 4, the F22 leftovers.
#[test]
fn the_f22_leftovers_are_gone_from_source() {
    // The variant is declared as `NotFound(String)` and never named with
    // its path, so `IndexerError::NotFound` alone matches nothing at any tip;
    // the other crates' own `NotFound` errors are not this one.
    let mut leftovers = git_grep(&["NotFound"], &["rs/cyphr-storage/src/index/mod.rs"]);
    leftovers.extend(git_grep(&["max_clock_skew"], &[":(glob)rs/*/src/**"]));
    assert!(
        leftovers.is_empty(),
        "F22 leftovers remain:\n{}",
        leftovers.join("\n")
    );
}
