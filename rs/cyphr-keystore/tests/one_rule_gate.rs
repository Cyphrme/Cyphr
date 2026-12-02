//! The one-rule gate for the server and the CLI (FIX-FRAME 2.5, tests 4, 7
//! and 11): `scripts/one-rule-gate` prints nothing under `cyphr-server` and
//! `cyphr-cli`, and the copies the frame names for deletion are gone.
//!
//! These live here, not in the two crates, because a gate is a statement
//! about source and must be runnable while those crates do not build: at
//! 56ecf8e5 they do not, and a test that cannot compile cannot say which
//! rule it is red on. The gate is the evaluator the frame names for each
//! line; this file only runs it.
//!
//! Red at 56ecf8e5, observed: the gate prints rule hits for both crates
//! (`signature`, `key-authority`, `lifecycle`, `parent-walk`, `wire-decoding`,
//! `czd`, `wall-clock`, `unsigned-claims`), and every deleted copy below is
//! still defined.

use std::path::PathBuf;
use std::process::Command;

fn root() -> PathBuf {
    let out = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("git runs");
    assert!(out.status.success(), "not inside the repository");
    PathBuf::from(String::from_utf8(out.stdout).expect("utf-8").trim())
}

fn gate_is_empty_for(krate: &str) {
    let out = Command::new(root().join("scripts/one-rule-gate"))
        .args(["--crate", krate])
        .output()
        .expect("the gate runs");
    assert!(
        out.status.success() && out.stdout.is_empty(),
        "the gate has hits under {krate} (exit {:?}):\n{}{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[test]
fn the_gate_is_empty_for_the_server() {
    gate_is_empty_for("cyphr-server");
}

#[test]
fn the_gate_is_empty_for_the_cli() {
    gate_is_empty_for("cyphr-cli");
}

/// The copies K4 deletes in favour of the core, the network library and the
/// engine: each pattern is a definition or a type, matched in the two crates'
/// sources (and in the server's configuration, whose `PeerEntry` is the
/// optional-`pg` branch).
#[test]
fn the_deleted_copies_are_gone() {
    let patterns = [
        "fn head_is_bound",
        "fn tip_matches_report",
        "fn check_equivocation",
        "fn receipt_signature_verifies",
        "fn abandoned",
        "fn latest_now",
        "PeerEntry",
        "PullPeer",
    ];
    let mut found = Vec::new();
    for pattern in patterns {
        let out = Command::new("git")
            .args([
                "grep",
                "-n",
                "-F",
                pattern,
                "--",
                "rs/cyphr-server/src",
                "rs/cyphr-cli/src",
            ])
            .current_dir(root())
            .output()
            .expect("git grep runs");
        found.extend(
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::to_owned),
        );
    }
    assert!(
        found.is_empty(),
        "copies still defined:\n{}",
        found.join("\n")
    );
}
