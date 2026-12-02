//! A command whose stdout reader has gone (`cyphr inspect ... | head -1`)
//! ends cleanly: exit 0, no panic message (F1).
//!
//! Red at 34c5bb67: `println!` panics on the broken pipe and the process
//! exits 101.

mod common;

use std::process::{Command, Stdio};

use common::User;

/// Claim: with the read end of stdout closed before the command writes, the
/// command exits 0 and says nothing about a panic. The pipe is made here and
/// its reader dropped before the spawn, so the first write is the broken one
/// whatever the scheduler does.
/// End-to-end: yes (the real binary). Turns red on exit 101 or a panic text.
#[test]
fn inspect_exits_cleanly_when_stdout_is_closed() {
    let a = User::new();
    let id = a.new_identity();
    for format in ["json", "table"] {
        let (reader, writer) = std::io::pipe().expect("a pipe");
        drop(reader);
        let out = Command::new(env!("CARGO_BIN_EXE_cyphr"))
            .arg("--keystore")
            .arg(a.keystore())
            .arg("--store")
            .arg(a.store_uri())
            .args(["--format", format, "inspect", &format!("--identity={id}")])
            .stdout(Stdio::from(writer))
            .output()
            .expect("run cyphr");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("panicked"),
            "--format {format}: a closed stdout is no panic: {stderr}"
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "--format {format}: a closed stdout ends cleanly (stderr: {stderr})"
        );
    }
}
