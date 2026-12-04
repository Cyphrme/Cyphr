// Scenario: the CLI reference walkthrough.
// Fault: none (the documented first session, run as written).
// The commands are read out of `docs/sites/docs/content/cli.md`, section
// "Walkthrough", and run with the shipped binaries: the page cannot drift
// from the CLI, because a command the CLI no longer accepts fails here.
// Must hold: every extracted command succeeds (`set -e`); the first session
// reports `Verification: OK`; the second store fetches, verifies as Active
// and unpins.
//
// Two harness additions, neither a rewrite of a page command: the blocks
// share their variables through a state file, a server config lifts the
// disk-fullness write floor, and the page's example peer port 8080 is replaced by
// a free port, so a busy 8080 cannot fail the run. Nothing else is rewritten.

use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::Duration;

use cyphr_scenarios::bins::Bins;
use tokio::process::Command;

const PAGE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/sites/docs/content/cli.md"
);

/// The text of the `## Walkthrough` section.
fn walkthrough(page: &str) -> &str {
    let from = page
        .find("\n## Walkthrough\n")
        .expect("a Walkthrough section")
        + 1;
    let rest = &page[from..];
    let to = rest[1..].find("\n## ").map_or(rest.len(), |at| at + 1);
    &rest[..to]
}

/// Each fenced ```bash block of `section`, in order.
fn bash_blocks(section: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut open: Option<String> = None;
    for line in section.lines() {
        match (&mut open, line.trim_end()) {
            (None, "```bash") => open = Some(String::new()),
            (Some(_), "```") => blocks.extend(open.take()),
            (Some(block), text) => {
                block.push_str(text);
                block.push('\n');
            },
            (None, _) => {},
        }
    }
    blocks
}

/// Each inline code span of `section` that begins `cyphr-server `, with its
/// line wraps folded to single spaces.
fn server_commands(section: &str) -> Vec<String> {
    let outside_fences: String = section
        .split("```")
        .step_by(2)
        .collect::<Vec<_>>()
        .join("\n");
    outside_fences
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|span| span.starts_with("cyphr-server "))
        .map(|span| span.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind a free port")
        .local_addr()
        .expect("local addr")
        .port()
}

fn shell(work: &Path, path: &str, script: &str) -> Command {
    let mut cmd = Command::new("bash");
    cmd.current_dir(work)
        .env("PATH", path)
        .args(["-euo", "pipefail", "-c", script])
        .stdin(Stdio::null());
    cmd
}

async fn run(work: &Path, path: &str, what: &str, script: &str) -> String {
    let Output {
        status,
        stdout,
        stderr,
    } = shell(work, path, script).output().await.expect("bash");
    assert!(
        status.success(),
        "{what} failed ({status}):\n{script}\n--- stdout\n{}\n--- stderr\n{}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    String::from_utf8_lossy(&stdout).into_owned()
}

/// A directory holding `cyphr` and `cyphr-server`, the names the page uses.
fn bin_dir(root: &Path) -> PathBuf {
    let bins = Bins::get();
    let dir = root.join("bin");
    std::fs::create_dir(&dir).expect("bin dir");
    for (name, target) in [("cyphr", &bins.cli), ("cyphr-server", &bins.server)] {
        std::os::unix::fs::symlink(target, dir.join(name)).expect("symlink a binary");
    }
    dir
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_walkthrough_runs_as_written() {
    let page = std::fs::read_to_string(PAGE).expect("read the CLI reference page");
    let section = walkthrough(&page);
    let port = free_port();
    let peer = format!("127.0.0.1:{port}");
    let swap = |text: &str| text.replace("127.0.0.1:8080", &peer);

    let blocks: Vec<String> = bash_blocks(section).iter().map(|b| swap(b)).collect();
    let servers: Vec<String> = server_commands(section).iter().map(|c| swap(c)).collect();
    assert_eq!(blocks.len(), 2, "the Walkthrough has two bash blocks");
    assert_eq!(
        servers.len(),
        3,
        "the Walkthrough names three server commands: {servers:?}"
    );

    let root = tempfile::tempdir().expect("tempdir");
    let work = root.path().join("work");
    std::fs::create_dir(&work).expect("work dir");
    let path = format!(
        "{}:{}",
        bin_dir(root.path()).display(),
        std::env::var("PATH").unwrap_or_default()
    );

    // The page's blocks are one shell session: the variables the first sets
    // reach the second through a state file, so no command is rewritten.
    let first = format!("{}\ndeclare -p PG PHONE > state.sh\n", blocks[0]);
    let session = run(&work, &path, "the first session", &first).await;
    assert!(
        session.contains("Verification: OK") && session.contains("KR: "),
        "the first session verifies and inspects:\n{session}"
    );

    // The server reads `./cyphr-server.toml`. Without a byte cap it refuses
    // writes once the disk is within 10% of full, which a busy workstation
    // can be; the cap is the harness's own (peer.rs sets the same one).
    std::fs::write(
        work.join("cyphr-server.toml"),
        "[limits]\nmax_stored_bytes = 1099511627776\n",
    )
    .expect("server config");
    run(&work, &path, "server key generate", &servers[0]).await;
    run(&work, &path, "server init", &servers[1]).await;
    let mut serve = shell(&work, &path, &format!("exec {}", servers[2]));
    test_fixtures::spawn::die_with_parent(serve.as_std_mut());
    let log = root.path().join("server.log");
    let _server = serve
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&log).expect("server log"))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn the server");
    let http = cyphr_scenarios::harness::http_client();
    let mut up = false;
    for _ in 0..100 {
        if http
            .get(format!("http://{peer}/server"))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
        {
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        up,
        "the page's server command did not come up on {peer}:\n{}",
        std::fs::read_to_string(&log).unwrap_or_default()
    );

    let second = format!("source state.sh\n{}", blocks[1]);
    let second = run(&work, &path, "the second session", &second).await;
    assert!(
        second.contains("Standing: Active"),
        "the second store verifies the principal as Active:\n{second}"
    );
}
