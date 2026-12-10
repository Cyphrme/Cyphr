//! The server's identity survives a restore, or the server refuses to
//! start. A store restored from a backup taken before a key rotation holds
//! commits but no principal that has the (rotated) signing key active; the
//! server must not mint a new genesis over it, which would publish a
//! different `pg` and break the guide's promise that identity survives
//! restore. `serve` never creates the server's principal: only the explicit
//! `init` does.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_server::auth::ServerIdentity;
use cyphr_server::auth::principal::{ServerPrincipal, ServerPrincipalError};
use test_fixtures::kit::{Kp, b64};
use test_fixtures::spawn::SpawnTied;

use crate::common::ops::*;

/// What `serve` did within the wait: announced an address, or exited.
enum Boot {
    Listening { child: Child, addr: String },
    Exited { success: bool, output: String },
}

impl Drop for Boot {
    fn drop(&mut self) {
        if let Boot::Listening { child, .. } = self {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Boot {
    fn addr(&self) -> Option<&str> {
        match self {
            Boot::Listening { addr, .. } => Some(addr),
            Boot::Exited { .. } => None,
        }
    }
}

fn serve(data: &Path, key: &Path) -> Boot {
    std::fs::create_dir_all(data).expect("data dir");
    let config = data.parent().expect("parent").join("serve.toml");
    std::fs::write(
        &config,
        format!("[limits]\n{}\n", crate::common::ROOMY_STORAGE),
    )
    .expect("config");
    let mut child = Command::new(env!("CARGO_BIN_EXE_cyphr-server"))
        .arg("--config")
        .arg(config)
        .args(["serve", "--listen", "127.0.0.1:0", "--data-dir"])
        .arg(data)
        .arg("--signing-key-path")
        .arg(key)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_tied()
        .expect("spawn serve");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let err_text = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = std::io::Read::read_to_string(&mut stderr, &mut s);
        s
    });
    let mut seen = String::new();
    loop {
        match rx.recv_timeout(Duration::from_secs(60)) {
            Ok(line) => {
                if let Some(addr) = line.strip_prefix("listening on ") {
                    return Boot::Listening {
                        child,
                        addr: addr.trim().to_owned(),
                    };
                }
                seen.push_str(&line);
                seen.push('\n');
            },
            // The process closed stdout: it exited without binding.
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let status = child.wait().expect("wait");
                seen.push_str(&err_text.join().unwrap_or_default());
                return Boot::Exited {
                    success: status.success(),
                    output: seen,
                };
            },
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = child.kill();
                let _ = child.wait();
                return Boot::Exited {
                    success: false,
                    output: format!("no output for 60s: {seen}"),
                };
            },
        }
    }
}

async fn pg_of(addr: &str) -> String {
    let doc: serde_json::Value = reqwest::get(format!("http://{addr}/server"))
        .await
        .expect("GET /server")
        .json()
        .await
        .expect("json");
    doc["payload"]["pg"].as_str().expect("a pg").to_owned()
}

/// The thumbprint of the key file at `key`.
fn tmb_of_key_file(key: &Path) -> String {
    let doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(key).expect("read key")).expect("key json");
    let public =
        Base64UrlUnpadded::decode_vec(doc["pub_key"].as_str().expect("pub_key")).expect("b64");
    coz::Alg::Ed25519
        .compute_thumbprint(&public)
        .expect("thumbprint")
        .to_b64()
}

/// Claim: after `init`, `serve` publishes the server's principal, and a
/// reboot of the same store serves the same `pg` (idempotent boot); `init`
/// refuses a second run. Regression pin: green today.
#[tokio::test]
async fn init_creates_the_principal_and_a_reboot_keeps_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("data");
    let key = crate::common::write_signing_key(dir.path());
    let key_arg = key.to_str().expect("utf8");

    let out = server(&data, &["init"], &["--signing-key-path", key_arg]);
    assert!(
        out.status.success(),
        "init: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let first_boot = serve(&data, &key);
    let first = pg_of(first_boot.addr().expect("the first boot served")).await;
    // The store admits one process at a time.
    drop(first_boot);
    let second_boot = serve(&data, &key);
    let second = pg_of(second_boot.addr().expect("the reboot served")).await;
    assert_eq!(second, first);
    drop(second_boot);

    let again = server(&data, &["init"], &["--signing-key-path", key_arg]);
    assert!(!again.status.success(), "a second init must refuse");
    assert!(
        String::from_utf8_lossy(&again.stderr).contains("already holds"),
        "{}",
        String::from_utf8_lossy(&again.stderr)
    );
}

/// Claim: `serve` on an empty store with a signing key refuses to start
/// and creates no principal: only `init` does. Red when: the server binds,
/// or the store gains a principal.
#[tokio::test]
async fn serve_never_creates_the_server_principal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("data");
    let key = crate::common::write_signing_key(dir.path());
    let tmb = tmb_of_key_file(&key);

    let boot = serve(&data, &key);
    match &boot {
        Boot::Listening { addr, .. } => {
            panic!("assertion failed: served an uninitialised store at {addr}")
        },
        Boot::Exited { success, output } => {
            assert!(!*success, "exit 0: {output}");
            assert!(
                output.contains(&tmb),
                "the key's thumbprint is not named: {output}"
            );
        },
    }
    assert!(tips(&data).await.is_empty(), "serve created a principal");
}

/// Claim: after backup, `rotate-key`, `restore` of that backup, `serve`
/// refuses to start: it exits non-zero without binding, the error names the
/// key's thumbprint, and no principal or commit was added to the store. Red when: `serve` binds and
/// publishes a new `pg`. End to end: real binary.
#[tokio::test]
async fn serve_refuses_a_restored_store_that_does_not_hold_its_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("data");
    let backup = dir.path().join("bk");
    let key = crate::common::write_signing_key(dir.path());
    let key_arg = key.to_str().expect("utf8");

    let out = server(&data, &["init"], &["--signing-key-path", key_arg]);
    assert!(
        out.status.success(),
        "init: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    {
        let boot = serve(&data, &key);
        pg_of(boot.addr().expect("the first boot served")).await;
    }
    let out = server(
        &data,
        &["backup"],
        &[
            backup.to_str().expect("utf8"),
            "--signing-key-path",
            key_arg,
        ],
    );
    assert!(
        out.status.success(),
        "backup: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = server(&data, &["rotate-key"], &["--signing-key-path", key_arg]);
    assert!(
        out.status.success(),
        "rotate-key: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = server(&data, &["restore"], &[backup.to_str().expect("utf8")]);
    assert!(
        out.status.success(),
        "restore: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let before = tips(&data).await;
    let tmb = tmb_of_key_file(&key);

    let boot = serve(&data, &key);
    if let Some(addr) = boot.addr() {
        let pg = pg_of(addr).await;
        panic!("assertion failed: served a store that does not hold its key, as pg {pg}");
    }
    if let Boot::Exited { success, output } = &boot {
        assert!(!*success, "exit 0: {output}");
        assert!(
            output.contains(&tmb),
            "the key's thumbprint is not named: {output}"
        );
    }
    assert_eq!(
        tips(&data).await,
        before,
        "the failed start changed the store"
    );
}

/// Claim: a key active in more than one principal still refuses the server's
/// lookup (D3). Regression pin: green today. Built in process: two
/// principals whose genesis both create `key_a`, and a key file holding
/// `key_a`.
#[tokio::test]
async fn a_key_active_in_two_principals_is_ambiguous() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("data");
    let pool = test_fixtures::Pool::load_default();
    let one = crate::common::genesis_push_id(&pool, "key_a", "bob").await;
    let two = crate::common::genesis_push_id(&pool, "key_a", "alice").await;
    push_all(
        &data,
        vec![
            crate::common::build_genesis_push_body_with(&pool, "key_a", "bob", &one, 1_700_000_000)
                .await,
            crate::common::build_genesis_push_body_with(
                &pool,
                "key_a",
                "alice",
                &two,
                1_700_000_001,
            )
            .await,
        ],
    )
    .await;
    let k = Kp::of(&pool, "key_a");
    let key_file: PathBuf = dir.path().join("signing-key.json");
    std::fs::write(
        &key_file,
        serde_json::json!({
            "alg": k.alg, "pub_key": b64(&k.pubb), "v": 1, "prv_key": b64(k.prv()),
        })
        .to_string(),
    )
    .expect("key file");
    let identity = ServerIdentity::load_from_path(&key_file).expect("load key");
    let state = crate::common::keyed_appstate(&data, &key_file);

    let found = ServerPrincipal::find(&state.engine, &identity, &key_file).await;

    assert!(
        matches!(found, Err(ServerPrincipalError::AmbiguousKey(_))),
        "{}",
        match &found {
            Ok(Some(p)) => format!("found {}", p.pg()),
            Ok(None) => "found no principal".to_owned(),
            Err(e) => e.to_string(),
        }
    );
}
