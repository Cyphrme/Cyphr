//! Last key, server: the server's own key rotation
//! commits a `key/replace` and closes that commit with the key it
//! introduced, never with the key it retired (nrd: "You can sign something
//! which makes that key invalid, but during that signature it is valid.
//! After that signature it can no longer be used.").
//!
//! End to end: the real `AppState` store, `ServerPrincipal::rotate` as the
//! producer, and the chain reloaded through the storage engine's replay,
//! which is what a restart and a following client both judge. Two
//! rotations in a row, so the closing signer is read where the retired key
//! is itself a rotated-in one.
//!
//! Red while `rotate` finalizes with the key it replaces
//! (`auth/principal.rs`, `finalize_with_software` over the current key).

mod common;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_server::auth::principal::ServerPrincipal;
use cyphr_server::config::ServerConfig;
use cyphr_storage::Genesis;
use test_fixtures::spawn::SpawnTied;

fn write_signing_key(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("signing-key.json");
    let kp = coz::Alg::Ed25519.generate_keypair();
    let file = serde_json::json!({
        "alg": kp.alg.name(),
        "pub_key": Base64UrlUnpadded::encode_string(&kp.pub_bytes),
        "v": 1,
        "prv_key": Base64UrlUnpadded::encode_string(&kp.prv_bytes),
    });
    std::fs::write(&path, serde_json::to_vec(&file).expect("json")).expect("write key");
    path
}

fn tmb_of(kp: &coz::KeyPair) -> coz::Thumbprint {
    kp.alg
        .compute_thumbprint(&kp.pub_bytes)
        .expect("thumbprint")
}

/// After each rotation the last commit of the server's chain is closed
/// by the key the rotation introduced, and the key it retired is no longer
/// active.
#[tokio::test]
async fn a_rotation_is_closed_by_the_new_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = write_signing_key(dir.path());
    let state = common::app_state(ServerConfig {
        data_dir: dir.path().join("data"),
        signing_key_path: Some(key_path.clone()),
        ..Default::default()
    })
    .expect("keyed AppState opens");
    let identity = state.identity().cloned().expect("identity");
    let sp = ServerPrincipal::bootstrap(&state.engine, identity, &key_path)
        .await
        .expect("bootstrap");

    for round in 1..=2 {
        let new_kp = coz::Alg::Ed25519.generate_keypair();
        let new_tmb = tmb_of(&new_kp);
        sp.rotate(&state.engine, &new_kp)
            .await
            .unwrap_or_else(|e| panic!("rotation {round}: {e}"));

        let chain = state
            .engine
            .load_principal(sp.pg(), Genesis::Disclosed(vec![sp.genesis_key().clone()]))
            .await
            .unwrap_or_else(|e| panic!("rotation {round}: reload the chain: {e}"));
        let closing = chain
            .commits()
            .last()
            .expect("a commit")
            .commit_tx()
            .0
            .last()
            .expect("the commit transaction has a coz")
            .signer()
            .clone();
        assert_eq!(
            closing, new_tmb,
            "rotation {round}: the commit that retires a key is closed by the new key"
        );
        assert!(
            chain.is_key_active(&new_tmb),
            "rotation {round}: new key active"
        );
    }
}

/// `cyphr-server <sub>` over `data_dir` and `key_path`, with an empty
/// config so only the flags decide.
fn server_cmd(
    data_dir: &std::path::Path,
    sub: &str,
    key_path: &std::path::Path,
) -> std::process::Command {
    std::fs::create_dir_all(data_dir).expect("data dir");
    std::fs::write(
        data_dir.join("unused.toml"),
        format!("[limits]\n{}\n", common::ROOMY_STORAGE),
    )
    .expect("empty config");
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_cyphr-server"));
    cmd.args([
        "--config",
        data_dir.join("unused.toml").to_str().expect("utf8"),
        sub,
    ]);
    if sub == "serve" {
        cmd.args(["--listen", "127.0.0.1:0"]);
    }
    cmd.args([
        "--data-dir",
        data_dir.to_str().expect("utf8"),
        "--signing-key-path",
        key_path.to_str().expect("utf8"),
    ]);
    cmd
}

/// One real boot, so the server's principal exists, then stop it.
fn boot_once(data_dir: &std::path::Path, key_path: &std::path::Path) {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    let mut child = server_cmd(data_dir, "serve", key_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_tied()
        .expect("spawn cyphr-server");
    let mut stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut line = String::new();
    let listening = loop {
        line.clear();
        if stdout.read_line(&mut line).expect("read stdout") == 0 {
            break false;
        }
        if line.starts_with("listening on ") {
            break true;
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    assert!(listening, "the server exited before listening");
}

/// The signer of the last coz of the last commit of the server's chain in
/// the stopped store at `data_dir`.
async fn closing_signer(data_dir: &std::path::Path, key_path: &std::path::Path) -> coz::Thumbprint {
    let state = common::app_state(ServerConfig {
        data_dir: data_dir.to_path_buf(),
        signing_key_path: Some(key_path.to_path_buf()),
        ..Default::default()
    })
    .expect("open the stopped server's store");
    let identity = state.identity().cloned().expect("identity");
    let sp = ServerPrincipal::bootstrap(&state.engine, identity, key_path)
        .await
        .expect("load the server principal");
    let chain = state
        .engine
        .load_principal(sp.pg(), Genesis::Disclosed(vec![sp.genesis_key().clone()]))
        .await
        .expect("reload the chain");
    chain
        .commits()
        .last()
        .expect("a commit")
        .commit_tx()
        .0
        .last()
        .expect("the commit transaction has a coz")
        .signer()
        .clone()
}

/// The real `cyphr-server rotate-key`, run twice on a stopped server: each
/// retiring `key/replace` commit is closed by the key now in the key file,
/// the one it introduced.
#[tokio::test]
async fn the_rotate_key_command_closes_each_rotation_with_the_new_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let key_path = write_signing_key(dir.path());
    boot_once(&data_dir, &key_path);

    for round in 1..=2 {
        let out = server_cmd(&data_dir, "rotate-key", &key_path)
            .output()
            .expect("run rotate-key");
        assert!(
            out.status.success(),
            "rotation {round}: rotate-key failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let file_pub = cyphr_server::auth::ServerIdentity::load_from_path(&key_path)
            .expect("the key file loads")
            .pub_key()
            .to_vec();
        let new_tmb = coz::Alg::Ed25519
            .compute_thumbprint(&file_pub)
            .expect("thumbprint");
        assert_eq!(
            closing_signer(&data_dir, &key_path).await,
            new_tmb,
            "rotation {round}: the commit that retires a key is closed by the new key"
        );
    }
}
