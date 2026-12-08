//! A server that starts but cannot do its job says so at start, in its log.
//!
//! Each case boots the real binary (the warning is a start-up log line, so
//! only a started process shows it) and reads what it logged.

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};

use test_fixtures::spawn::SpawnTied;

/// Boot `cyphr-server serve <extra>` over `dir`, wait for it to listen, stop
/// it, and return everything it logged.
fn boot_and_read_log(dir: &Path, extra: &[&str]) -> String {
    std::fs::create_dir_all(dir).expect("dir");
    let config = dir.join("empty.toml");
    std::fs::write(
        &config,
        format!("[limits]\n{}\n", crate::common::ROOMY_STORAGE),
    )
    .expect("empty config");
    if let Some(key) = extra
        .iter()
        .position(|a| *a == "--signing-key-path")
        .and_then(|i| extra.get(i + 1))
    {
        crate::common::ops::ensure_server_init(&dir.join("data"), Path::new(key));
    }
    let log_path = dir.join("server.log");
    let log = std::fs::File::create(&log_path).expect("log file");
    let mut child = Command::new(env!("CARGO_BIN_EXE_cyphr-server"))
        .args(["--config", config.to_str().expect("utf-8")])
        .args(["serve", "--listen", "127.0.0.1:0", "--data-dir"])
        .arg(dir.join("data"))
        .args(extra)
        .stdout(Stdio::piped())
        .stderr(Stdio::from(log))
        .spawn_tied()
        .expect("spawn cyphr-server");
    let mut stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut line = String::new();
    loop {
        line.clear();
        let n = stdout.read_line(&mut line).expect("read stdout");
        assert!(n != 0, "server exited before listening");
        if line.starts_with("listening on ") {
            break;
        }
    }
    child.kill().expect("kill");
    child.wait().expect("wait");
    std::fs::read_to_string(log_path).expect("read log")
}

/// Claim: witness mode with no upstream, an audience with no signing key and
/// a signing key other users can read each start with a warning; a server
/// with none of them logs none. Turns red if any is silent, or if the
/// warnings fire on a sound configuration.
/// End-to-end scenario: yes (the real binary and its log).
#[test]
fn a_server_that_cannot_do_its_job_warns_at_start() {
    let dir = tempfile::tempdir().expect("tempdir");

    let witness = boot_and_read_log(&dir.path().join("a"), &["--mode", "witness"]);
    assert!(witness.contains("no upstream"), "{witness}");

    let audience = boot_and_read_log(&dir.path().join("b"), &["--audience", "cyphr.me"]);
    assert!(audience.contains("no signing key"), "{audience}");

    let keydir = dir.path().join("c");
    std::fs::create_dir_all(&keydir).expect("dir");
    let key = crate::common::write_signing_key(&keydir);
    let key_arg = key.to_str().expect("utf-8");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let wide = boot_and_read_log(&keydir, &["--signing-key-path", key_arg]);
        assert!(wide.contains("accessible to other users"), "{wide}");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    let sound = boot_and_read_log(&keydir.join("again"), &["--signing-key-path", key_arg]);
    assert!(
        !sound.contains("accessible to other users") && !sound.contains("no upstream"),
        "a sound configuration warns of nothing: {sound}"
    );
}

/// Resolve `serve` flags over an empty config file, as the binary does.
fn resolve_flags(
    flags: &[&str],
) -> Result<cyphr_server::config::ServerConfig, cyphr_server::config::ConfigError> {
    use clap::Parser as _;
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("empty.toml");
    std::fs::write(&path, "").expect("empty config");
    let cli = cyphr_server::config::Cli::try_parse_from(
        [
            "cyphr-server",
            "--config",
            path.to_str().expect("utf-8"),
            "serve",
        ]
        .into_iter()
        .chain(flags.iter().copied()),
    )
    .expect("cli");
    cyphr_server::config::resolve_config(&cli)
}

/// Claim: a configuration that can never serve is refused at load, not
/// logged and run: an audience with no signing key (it would accept no
/// login), and a session lifetime outside `1..=3600` seconds. The edges
/// that are allowed resolve (control), so the refusal is the range and the
/// pairing, nothing broader.
///
/// Turns red if: an audience without a key resolves (today a warning), or a
/// lifetime of 0 or 3601 resolves, or 1 or 3600 does not.
/// End-to-end scenario: yes (the flag parser and the resolver the binary
/// runs).
#[test]
fn an_unservable_configuration_is_refused_at_load() {
    for ttl in ["0", "3601"] {
        let refused = resolve_flags(&["--session-ttl-secs", ttl]);
        assert!(refused.is_err(), "session ttl {ttl} resolved: {refused:?}");
    }
    for ttl in ["1", "3600"] {
        resolve_flags(&["--session-ttl-secs", ttl]).expect("an in-range ttl resolves");
    }
    let refused = resolve_flags(&["--audience", "cyphr.me"]);
    assert!(
        refused.is_err(),
        "an audience without a signing key resolved: {refused:?}"
    );
}
