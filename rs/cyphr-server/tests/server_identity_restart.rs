//! The server finds its own principal by asking the key index which principal
//! holds its signing key, not by reading a sidecar (D3). A restart after
//! `rotate-key` keeps the same server genesis, and no `server-principal.json`
//! exists on disk, before or after.
//!
//! Red at 34c5bb67: `record/server-principal.json` is written on the first
//! keyed boot and a boot without it is refused.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use test_fixtures::spawn::SpawnTied;

mod common;

use common::write_signing_key;

const SIDECAR: &str = "server-principal.json";

fn server_cmd(data_dir: &Path, sub: &str, key_path: &Path) -> Command {
    std::fs::create_dir_all(data_dir).expect("data dir");
    std::fs::write(
        data_dir.join("unused.toml"),
        format!("[limits]\n{}\n", common::ROOMY_STORAGE),
    )
    .expect("empty config");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cyphr-server"));
    cmd.args([
        "--config",
        data_dir.join("unused.toml").to_str().unwrap(),
        sub,
    ]);
    if sub == "serve" {
        cmd.args(["--listen", "127.0.0.1:0"]);
    }
    cmd.args([
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--signing-key-path",
        key_path.to_str().unwrap(),
    ]);
    cmd
}

struct Server {
    child: Child,
    addr: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn boot(data_dir: &Path, key_path: &Path) -> Server {
    let mut child = server_cmd(data_dir, "serve", key_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_tied()
        .expect("spawn cyphr-server");
    let mut stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut server = Server {
        child,
        addr: String::new(),
    };
    let mut line = String::new();
    loop {
        line.clear();
        if stdout.read_line(&mut line).expect("read stdout") == 0 {
            let _ = server.child.wait();
            let mut stderr = String::new();
            if let Some(mut pipe) = server.child.stderr.take() {
                let _ = std::io::Read::read_to_string(&mut pipe, &mut stderr);
            }
            panic!("server exited before listening: {stderr}");
        }
        if let Some(addr) = line.trim_end().strip_prefix("listening on ") {
            server.addr = addr.to_string();
            std::thread::spawn(move || {
                let mut sink = String::new();
                let _ = std::io::Read::read_to_string(&mut stdout, &mut sink);
            });
            return server;
        }
    }
}

/// The server principal's PG as `GET /server` states it.
async fn pg_of(server: &Server) -> String {
    let doc: serde_json::Value = reqwest::get(format!("http://{}/server", server.addr))
        .await
        .expect("GET /server")
        .json()
        .await
        .expect("json");
    doc["payload"]["pg"].as_str().expect("a pg").to_owned()
}

/// Every file named like the sidecar under `dir`.
fn sidecars(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![dir.to_owned()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().is_some_and(|n| n == SIDECAR) {
                found.push(path);
            }
        }
    }
    found
}

/// Claim: the server's principal survives a restart and a key rotation with
/// no sidecar: the PG is the same after `rotate-key` and a reboot, the boots
/// succeed without a pointer file, and none is on disk at any point.
/// End-to-end: yes (real binary, three boots and a rotation). Turns red if a
/// sidecar is written or a boot needs one.
#[tokio::test]
async fn a_restart_after_rotation_keeps_the_server_genesis_with_no_sidecar() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let key_path = write_signing_key(dir.path());

    let first = boot(&data_dir, &key_path);
    let pg = pg_of(&first).await;
    drop(first);
    assert_eq!(
        sidecars(&data_dir),
        Vec::<PathBuf>::new(),
        "no sidecar after the first boot"
    );

    let out = server_cmd(&data_dir, "rotate-key", &key_path)
        .output()
        .expect("run rotate-key");
    assert!(
        out.status.success(),
        "rotate-key: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let second = boot(&data_dir, &key_path);
    assert_eq!(
        pg_of(&second).await,
        pg,
        "the rotated server is the same principal"
    );
    drop(second);
    assert_eq!(
        sidecars(&data_dir),
        Vec::<PathBuf>::new(),
        "no sidecar after the restart"
    );

    let third = boot(&data_dir, &key_path);
    assert_eq!(
        pg_of(&third).await,
        pg,
        "and stays so across another restart"
    );
}
