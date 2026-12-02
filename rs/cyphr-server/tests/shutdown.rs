//! Ops-hardening acceptance tests for `cyphr-server` (issues #172, #175).
//!
//! ## Shutdown signal handling (#172)
//!
//! `serve`'s own doc comment (`rs/cyphr-server/src/lib.rs`) claims the
//! server "blocks until SIGTERM/SIGINT", but `shutdown_signal()` awaits
//! only `tokio::signal::ctrl_c()` (SIGINT). SIGTERM -- what systemd,
//! Docker, Kubernetes, and a bare `kill` all send by default -- falls
//! through to the OS default disposition, which terminates the process
//! immediately: no drain, no "server stopped" log line, and an exit status
//! that reports death-by-signal rather than a clean return from `main`.
//!
//! These tests drive the compiled binary as a real OS process (a signal
//! handler can only be exercised by an actual signal delivery, not an
//! in-process call) and assert the SAME shutdown contract for both
//! signals: a zero exit status, both graceful-shutdown log lines, and an
//! intact store on the next boot. `sigint_*` is the positive control --
//! it already holds today -- proving the harness distinguishes a real
//! graceful path from one that merely happens to exit for an unrelated
//! reason before `sigterm_*`, which currently fails it, is trusted.

mod common;

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use test_fixtures::spawn::SpawnTied;

/// Locate the compiled `cyphr-server` binary. `CARGO_BIN_EXE_<name>` is set
/// by cargo itself for integration tests whose package builds that binary
/// target -- correct under any `target-dir` layout, unlike deriving it from
/// `current_exe()`'s parent (`tests/cli.rs`'s approach, which assumes a
/// `target/<profile>/deps/` layout this workspace's shared target-dir does
/// not use).
fn server_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cyphr-server"))
}

/// Write a fresh Ed25519 signing key file, matching the on-disk shape
/// `auth::ServerIdentity::load_from_path` expects.
fn write_signing_key(dir: &Path) -> PathBuf {
    let path = dir.join("signing-key.json");
    let kp = coz::Alg::Ed25519.generate_keypair();
    let file = serde_json::json!({
        "alg": kp.alg.name(),
        "pub_key": Base64UrlUnpadded::encode_string(&kp.pub_bytes),
        "v": 1,
        "prv_key": Base64UrlUnpadded::encode_string(&kp.prv_bytes),
    });
    std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
    path
}

/// A spawned `cyphr-server serve` process, plus a background-drained feed
/// of its stderr (where `tracing` logs land -- see `logging.rs`).
struct Server {
    child: Child,
    stderr_lines: Receiver<String>,
}

impl Drop for Server {
    /// Best-effort cleanup for the case a test panics (a shutdown timeout,
    /// an assertion) before it has killed the child itself: an interrupted
    /// run would otherwise leak a live `cyphr-server` process still holding
    /// its data directory's exclusive lock, outliving the test binary and
    /// showing up as an orphan to anything that inspects `ps` afterward.
    /// Reaping it here, on unwind, closes that regardless of which
    /// assertion panicked.
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Spawn `cyphr-server serve` against a keyed, ephemeral data directory and
/// block until it reports its bound port on stdout. `--config` names an
/// empty file, so resolution falls through to compiled defaults regardless
/// of the test runner's working directory.
fn spawn_server(data_dir: &Path, key_path: &Path) -> Server {
    std::fs::create_dir_all(data_dir).expect("data dir");
    std::fs::write(
        data_dir.join("unused.toml"),
        format!("[limits]\n{}\n", common::ROOMY_STORAGE),
    )
    .expect("empty config");
    let mut child = Command::new(server_binary())
        .args([
            "--config",
            data_dir.join("unused.toml").to_str().unwrap(),
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--signing-key-path",
            key_path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_tied()
        .expect("spawn cyphr-server");

    let mut stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut line = String::new();
    loop {
        line.clear();
        let n = stdout.read_line(&mut line).expect("read stdout");
        assert!(
            n != 0,
            "server exited before reporting a listen address (check stderr for a boot failure)"
        );
        if line.trim_end().starts_with("listening on ") {
            break;
        }
    }
    // Drain the rest of stdout in the background so the child never blocks
    // writing to a full pipe once this thread stops reading it.
    std::thread::spawn(move || {
        let mut sink = String::new();
        let _ = std::io::Read::read_to_string(&mut stdout, &mut sink);
    });

    let stderr = child.stderr.take().expect("piped stderr");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });

    Server {
        child,
        stderr_lines: rx,
    }
}

/// Send `kill -s <signal> <pid>` to a live process, via the real `kill(1)`
/// so the delivery mechanism is the same one an operator's process
/// supervisor uses -- no signal crate stands between the test and the OS.
fn send_signal(pid: u32, signal: &str) {
    let status = Command::new("kill")
        .args(["-s", signal, &pid.to_string()])
        .status()
        .expect("invoke kill(1)");
    assert!(status.success(), "kill -s {signal} {pid} failed to send");
}

/// Poll `try_wait` until the child exits or `timeout` elapses.
fn wait_with_timeout(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            return Some(status);
        }
        if start.elapsed() > timeout {
            return None;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Every line the background reader has delivered so far. Called only
/// after the child has exited and a brief settle, so the reader thread has
/// had the chance to drain its buffered final lines from the closed pipe.
fn collect_stderr(rx: &Receiver<String>) -> String {
    std::thread::sleep(Duration::from_millis(200));
    let mut lines = Vec::new();
    while let Ok(line) = rx.try_recv() {
        lines.push(line);
    }
    lines.join("\n")
}

/// Boot a fresh `cyphr-server` against `data_dir`/`key_path` and confirm it
/// reaches a listening state -- i.e. the store a prior process left behind
/// is intact and loadable, not corrupted. Kills the reboot once confirmed;
/// this is a liveness check, not a place to run further assertions.
fn assert_store_survives_reboot(data_dir: &Path, key_path: &Path) {
    let mut reboot = spawn_server(data_dir, key_path);
    send_signal(reboot.child.id(), "KILL");
    wait_with_timeout(&mut reboot.child, Duration::from_secs(5));
}

/// Drive one full signal-to-shutdown cycle and assert the graceful-path
/// contract: a clean exit status, both `shutdown_signal`/`serve` log
/// lines, and a store the next boot can still open.
fn assert_graceful_shutdown_on(signal: &str) {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let key_path = write_signing_key(dir.path());

    let mut server = spawn_server(&data_dir, &key_path);
    let pid = server.child.id();

    send_signal(pid, signal);
    let status = wait_with_timeout(&mut server.child, Duration::from_secs(10))
        .unwrap_or_else(|| panic!("server did not exit within 10s of receiving SIG{signal}"));
    let stderr = collect_stderr(&server.stderr_lines);

    assert!(
        status.success(),
        "SIG{signal} must produce the same clean exit as a graceful shutdown (main returning Ok), \
         got {status:?}\ncaptured stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("shutdown signal received"),
        "SIG{signal} must run the same drain path ctrl_c takes -- expected shutdown_signal()'s \
         log line, got:\n{stderr}"
    );
    assert!(
        stderr.contains("server stopped"),
        "SIG{signal} must reach serve()'s post-shutdown log line, got:\n{stderr}"
    );

    assert_store_survives_reboot(&data_dir, &key_path);
}

/// Positive control: SIGINT (`ctrl_c()`) already triggers the documented
/// drain path today. If this test itself were red, the harness would be
/// broken, not the server -- it pins that the assertions above are
/// satisfiable at all before `sigterm_*` is trusted to mean something.
#[test]
fn sigint_triggers_graceful_shutdown() {
    assert_graceful_shutdown_on("INT");
}

/// `c-sigterm-test`: SIGTERM must trigger the identical graceful path.
/// Currently red -- `shutdown_signal()` awaits only `ctrl_c()`, so SIGTERM
/// falls through to the OS default disposition (immediate termination):
/// no log lines, and an exit status that reports death-by-signal rather
/// than `main`'s `Ok(())` return. Mutation that turns this green: handling
/// `tokio::signal::unix::signal(SignalKind::terminate())` alongside
/// `ctrl_c()` in `shutdown_signal()` (`rs/cyphr-server/src/lib.rs:394`).
#[test]
fn sigterm_triggers_graceful_shutdown() {
    assert_graceful_shutdown_on("TERM");
}
