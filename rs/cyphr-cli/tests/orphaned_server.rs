//! A `cyphr-server` the harness started dies with the harness, even when the
//! harness is killed outright and runs no `Drop` (the orphan bug: two servers
//! lived 4.5 days). A helper process (this test binary run again) starts a
//! server through `common::Server`; the test kills the helper with SIGKILL and
//! the server must stop answering within a bound.
//!
//! Red at 34c5bb67: the server is a plain child, which a killed parent leaves
//! running.

mod common;

use std::io::{BufRead, BufReader};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const HELPER_ENV: &str = "CYPHR_ORPHAN_HELPER";
const BOUND: Duration = Duration::from_secs(10);

/// Not a test: the helper process. Run with `HELPER_ENV` set it starts a
/// server, prints where it listens, and waits to be killed. Without it, it
/// passes at once.
#[test]
fn orphan_helper() {
    if std::env::var_os(HELPER_ENV).is_none() {
        return;
    }
    let server = common::Server::start();
    println!("SERVER_URL={} PID={}", server.url, server.pid());
    std::thread::sleep(Duration::from_secs(600));
}

fn answers(addr: &str) -> bool {
    TcpStream::connect_timeout(
        &addr.parse().expect("socket address"),
        Duration::from_millis(500),
    )
    .is_ok()
}

/// Claim: killing the harness process with SIGKILL stops the server it
/// started within `BOUND`.
/// End-to-end: yes (real helper process, real server). Turns red if the
/// server still answers after the bound.
#[test]
fn a_killed_harness_leaves_no_server_behind() {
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
    let url = BufReader::new(helper.stdout.take().expect("piped"))
        .lines()
        .map_while(Result::ok)
        .find_map(|l| l.split_once("SERVER_URL=").map(|(_, rest)| rest.to_owned()))
        .expect("the helper reported its server");
    let (url, pid) = url.split_once(" PID=").expect("a pid follows the url");
    let addr = url.trim_start_matches("http://");
    assert!(
        answers(addr),
        "premise: the server answers while the harness lives"
    );

    helper.kill().expect("SIGKILL the helper");
    helper.wait().expect("reap the helper");
    let started = Instant::now();
    while answers(addr) {
        if started.elapsed() >= BOUND {
            // Do not leave behind the very orphan this test is about.
            let _ = Command::new("kill").arg(pid).status();
            panic!("the server at {addr} still answers {BOUND:?} after its harness was killed");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}
