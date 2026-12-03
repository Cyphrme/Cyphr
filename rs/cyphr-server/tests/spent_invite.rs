//! A spent invite is the engine's record (Q5): admission opens no database of
//! its own and keeps no latch. A token spent once stays spent across a
//! restart and across an index rebuild, and no `record/admission/` directory
//! exists.
//!
//! Red at 34c5bb67: admission opens `SpentSet` under `record/admission/`, so
//! that directory exists after the first admission. (The refusals after a
//! restart and a rebuild already hold, and stay as the controls.)

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use test_fixtures::spawn::SpawnTied;

mod common;

const TOKEN: &str = "valid-invite-token-aaaaaaaaaaaaaaaaaaaa";
const TOKEN_SHA256: &str = "1d3ff7848551415ad2947246fb017ed8d4a3a2fee20bad4cc4e4affcad861705";
const NOW: i64 = 1_700_000_000;

struct Server {
    child: Child,
    base: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn command(dir: &Path, sub: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cyphr-server"));
    cmd.arg("--config").arg(dir.join("server.toml")).args(sub);
    cmd
}

// `Server`'s `Drop` kills and waits the child; the lint cannot see through it.
#[allow(clippy::zombie_processes)]
fn boot(dir: &Path) -> Server {
    let mut child = command(dir, &["serve"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_tied()
        .expect("spawn cyphr-server");
    let mut stdout = BufReader::new(child.stdout.take().expect("piped"));
    let mut line = String::new();
    loop {
        line.clear();
        if stdout.read_line(&mut line).expect("stdout") == 0 {
            let mut stderr = String::new();
            if let Some(mut e) = child.stderr.take() {
                let _ = std::io::Read::read_to_string(&mut e, &mut stderr);
            }
            panic!("server exited before listening: {stderr}");
        }
        if let Some(addr) = line.trim_end().strip_prefix("listening on ") {
            let base = format!("http://{addr}");
            std::thread::spawn(move || {
                let mut sink = String::new();
                let _ = std::io::Read::read_to_string(&mut stdout, &mut sink);
            });
            return Server { child, base };
        }
    }
}

/// A genesis push for the principal on `genesis_name`, with the invite token.
async fn push(server: &Server, genesis_name: &str, now: i64) -> reqwest::StatusCode {
    let pool = common::load_pool();
    let id = common::genesis_push_id(&pool, genesis_name, "key_a").await;
    let body = common::build_genesis_push_body_with(&pool, genesis_name, "key_a", &id, now).await;
    reqwest::Client::new()
        .post(format!("{}/push", server.base))
        .header("content-type", "application/json")
        .header("X-Cyphr-Invite", TOKEN)
        .body(body)
        .send()
        .await
        .expect("push")
        .status()
}

/// Claim: a token admits one principal once; presented again it is refused
/// (403 or 409) after a restart and after an index rebuild, and the store
/// holds no `record/admission/` directory at any point.
/// End-to-end: yes (real binary, restart, `rebuild-index`). Turns red if
/// admission keeps a store of its own.
#[tokio::test]
async fn a_spent_invite_stays_spent_and_admission_keeps_no_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("data");
    let tokens = dir.path().join("tokens.txt");
    std::fs::write(&tokens, format!("{TOKEN_SHA256}\n")).expect("tokens");
    std::fs::write(
        dir.path().join("server.toml"),
        format!(
            "listen = \"127.0.0.1:0\"\ndata_dir = {data:?}\n\n[admission]\npolicy = \
             \"invite\"\ntokens_path = {tokens:?}\n\n[limits]\n{}\n",
            common::ROOMY_STORAGE
        ),
    )
    .expect("config");
    let admission_dir = data.join("record").join("admission");

    let first = boot(dir.path());
    assert_eq!(
        push(&first, "golden", NOW).await,
        201,
        "the token admits once"
    );
    assert_eq!(
        push(&first, "alice", NOW + 1).await.as_u16() / 100,
        4,
        "a second use is refused"
    );
    assert!(
        !admission_dir.exists(),
        "admission keeps no store of its own: {} exists",
        admission_dir.display()
    );
    drop(first);

    let restarted = boot(dir.path());
    let again = push(&restarted, "alice", NOW + 2).await;
    assert!(
        matches!(again.as_u16(), 403 | 409),
        "a spent invite is refused after a restart: {again}"
    );
    drop(restarted);

    let rebuilt = command(dir.path(), &["rebuild-index"])
        .output()
        .expect("rebuild-index");
    assert!(
        rebuilt.status.success(),
        "rebuild-index: {}",
        String::from_utf8_lossy(&rebuilt.stderr)
    );
    let after = boot(dir.path());
    let third = push(&after, "carol", NOW + 3).await;
    assert!(
        matches!(third.as_u16(), 403 | 409),
        "a spent invite is refused after an index rebuild: {third}"
    );
    assert!(
        !admission_dir.exists(),
        "still no admission store: {}",
        admission_dir.display()
    );
}
