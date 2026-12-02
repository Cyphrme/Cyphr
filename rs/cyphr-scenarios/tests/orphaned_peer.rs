//! A server the scenario harness started dies with the harness, even when
//! the harness is killed outright and runs no `Drop` or `kill_on_drop` (the
//! orphan bug: two servers lived 4.5 days). A helper process (this test
//! binary run again) starts a peer through `Harness::start`; the test kills
//! the helper with SIGKILL and the peer must stop answering within a bound.
//!
//! Red at 34c5bb67: the peer is a plain child with `kill_on_drop`, which a
//! killed parent never runs.

use std::io::{BufRead, BufReader};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use cyphr_scenarios::Harness;

const HELPER_ENV: &str = "CYPHR_ORPHAN_HELPER";
const BOUND: Duration = Duration::from_secs(10);

/// Not a test: the helper process. With `HELPER_ENV` set it starts a peer,
/// prints where it listens and its data directory, and waits to be killed.
#[tokio::test(flavor = "multi_thread")]
async fn orphan_helper() {
    if std::env::var_os(HELPER_ENV).is_none() {
        return;
    }
    let h = Harness::start(&["p1"]).await.expect("start a peer");
    let peer = &h.peers[0];
    println!("PEER_ADDR={} DATA={}", peer.addr(), peer.data_dir.display());
    tokio::time::sleep(Duration::from_secs(600)).await;
}

fn answers(addr: &str) -> bool {
    TcpStream::connect_timeout(
        &addr.parse().expect("socket address"),
        Duration::from_millis(500),
    )
    .is_ok()
}

/// Kill every process whose command line names `data`: the peer a failed
/// run would otherwise leave behind.
fn kill_peer_of(data: &str) {
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        if String::from_utf8_lossy(&cmdline).contains(data) {
            let _ = Command::new("kill").arg(entry.file_name()).status();
        }
    }
}

/// Claim: killing the harness process with SIGKILL stops the peer it started
/// within `BOUND`.
/// End-to-end: yes (real helper process, real server). Turns red if the peer
/// still answers after the bound.
#[test]
fn a_killed_harness_leaves_no_peer_behind() {
    let mut helper = Command::new(std::env::current_exe().expect("this test binary"))
        .args([
            "--exact",
            "orphan_helper",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(HELPER_ENV, "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start the helper");
    let line = BufReader::new(helper.stdout.take().expect("piped"))
        .lines()
        .map_while(Result::ok)
        .find_map(|l| l.split_once("PEER_ADDR=").map(|(_, rest)| rest.to_owned()))
        .expect("the helper reported its peer");
    let (addr, data) = line.split_once(" DATA=").expect("a data dir");
    assert!(
        answers(addr),
        "premise: the peer answers while the harness lives"
    );

    helper.kill().expect("SIGKILL the helper");
    helper.wait().expect("reap the helper");
    let started = Instant::now();
    while answers(addr) {
        if started.elapsed() >= BOUND {
            kill_peer_of(data);
            panic!("the peer at {addr} still answers {BOUND:?} after its harness was killed");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}
