//! `cyphr-server key generate --out <path>` writes a signing key the server
//! starts with, mode 0600, and refuses to overwrite.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

use test_fixtures::spawn::SpawnTied;

fn generate(out: &std::path::Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_cyphr-server"))
        .args(["key", "generate", "--out"])
        .arg(out)
        .output()
        .expect("run cyphr-server key generate")
}

/// Claim: the command writes a key file; a server started with it announces
/// its listener and answers `/server` as a keyed server; the file is owner-only;
/// a second run on the same path fails and leaves the file's bytes alone.
/// End-to-end: yes (real binary, boot with the generated key). Turns red if
/// the command is missing, writes a key the server rejects, a world-readable
/// file, or overwrites.
#[tokio::test]
async fn a_generated_key_starts_the_server_and_is_never_overwritten() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = dir.path().join("signing-key.json");

    let made = generate(&key);
    assert!(
        made.status.success(),
        "key generate: {}",
        String::from_utf8_lossy(&made.stderr)
    );
    let bytes = std::fs::read(&key).expect("the key file exists");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "a private key is owner-only");
    }

    let again = generate(&key);
    assert!(!again.status.success(), "a second run must refuse");
    assert_eq!(
        std::fs::read(&key).expect("still there"),
        bytes,
        "the key is untouched"
    );

    std::fs::write(
        dir.path().join("none.toml"),
        format!("[limits]\n{}\n", crate::common::ROOMY_STORAGE),
    )
    .expect("empty config");
    crate::common::ops::ensure_server_init(&dir.path().join("data"), &key);
    let mut child = Command::new(env!("CARGO_BIN_EXE_cyphr-server"))
        .arg("--config")
        .arg(dir.path().join("none.toml"))
        .args(["serve", "--listen", "127.0.0.1:0", "--data-dir"])
        .arg(dir.path().join("data"))
        .arg("--signing-key-path")
        .arg(&key)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn_tied()
        .expect("spawn serve");
    let mut stdout = BufReader::new(child.stdout.take().expect("piped"));
    let mut line = String::new();
    let addr = loop {
        line.clear();
        if stdout.read_line(&mut line).expect("stdout") == 0 {
            let _ = child.wait();
            panic!("the server refused the generated key");
        }
        if let Some(a) = line.trim_end().strip_prefix("listening on ") {
            break a.to_owned();
        }
    };
    let doc: serde_json::Value = reqwest::get(format!("http://{addr}/server"))
        .await
        .expect("GET /server")
        .json()
        .await
        .expect("json");
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        doc["payload"]["pg"].is_string(),
        "a keyed server names its principal: {doc}"
    );
}
