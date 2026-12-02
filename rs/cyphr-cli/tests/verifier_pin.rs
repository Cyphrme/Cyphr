//! The CLI verifier pins each `--peer` through `cyphr_net::gossip::pin` and
//! keeps the pin in its store (FIX-FRAME 2.5, test 5): a URL that answers as
//! another principal than the one recorded for it is an error naming the URL,
//! the recorded genesis and the offered one, and the command exits non-zero.
//!
//! End to end, two real keyed servers behind one URL that a test re-points.
//!
//! Red at 56ecf8e5: `cyphr-cli` and `cyphr-server` do not build there, and
//! the verifier takes no pin: the second run reads the second server's
//! answer as it would any peer's and exits zero.

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use common::{Server, User, accepted};
use serde_json::Value;

/// One URL forwarding to whichever server a test names.
struct Proxy {
    url: String,
    target: Arc<Mutex<String>>,
}

impl Proxy {
    fn to(server: &Server) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let target = Arc::new(Mutex::new(host_of(&server.url)));
        let aim = target.clone();
        std::thread::spawn(move || {
            for inbound in listener.incoming().flatten() {
                let to = aim.lock().expect("target").clone();
                std::thread::spawn(move || forward(inbound, &to));
            }
        });
        Self { url, target }
    }

    fn aim_at(&self, server: &Server) {
        *self.target.lock().expect("target") = host_of(&server.url);
    }
}

fn host_of(url: &str) -> String {
    url.trim_start_matches("http://").to_owned()
}

fn forward(inbound: TcpStream, to: &str) {
    let Ok(outbound) = TcpStream::connect(to) else {
        return;
    };
    let (mut a_in, mut a_out) = (
        inbound.try_clone().expect("clone"),
        outbound.try_clone().expect("clone"),
    );
    let up = std::thread::spawn(move || {
        let _ = std::io::copy(&mut a_in, &mut a_out);
        let _ = a_out.shutdown(std::net::Shutdown::Write);
    });
    let (mut b_in, mut b_out) = (outbound, inbound);
    let _ = std::io::copy(&mut b_in, &mut b_out);
    let _ = b_out.shutdown(std::net::Shutdown::Write);
    let _ = up.join();
}

/// The principal a keyed server's `/server` statement names.
fn pg_of(server: &Server) -> String {
    let mut stream = TcpStream::connect(host_of(&server.url)).expect("connect");
    stream
        .write_all(b"GET /server HTTP/1.0\r\nHost: s\r\n\r\n")
        .expect("request");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("response");
    let body = raw.split_once("\r\n\r\n").expect("a body").1;
    let answer: Value = serde_json::from_str(body).expect("json");
    answer["statement"]["coz"]["pay"]["pg"]
        .as_str()
        .unwrap_or_else(|| panic!("a keyed server's /server is signed: {answer}"))
        .to_owned()
}

/// Claim: after the first verify records the URL's principal, a verify of
/// the same URL answering as another principal fails, and says which URL,
/// which genesis was recorded and which was offered.
///
/// Turns red if the second run exits zero, or the failure names neither
/// genesis.
#[test]
fn a_url_that_changes_principal_fails_the_verify_and_names_both() {
    let (first, second) = (
        Server::start_keyed("a.example"),
        Server::start_keyed("b.example"),
    );
    let (recorded, offered) = (pg_of(&first), pg_of(&second));
    assert_ne!(recorded, offered, "two servers, two principals");

    let a = User::new();
    let id = a.new_identity();
    accepted(&a.push(&id, &first.url), "publish to the first server");
    accepted(&a.push(&id, &second.url), "publish to the second server");

    let proxy = Proxy::to(&first);
    let args = [
        "verify".to_owned(),
        format!("--identity={id}"),
        format!("--peer={}", proxy.url),
    ];
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let ok = a.run(&args);
    assert!(ok.ok, "the first contact pins and verifies: {}", ok.stderr);

    proxy.aim_at(&second);
    let changed = a.run(&args);
    assert!(
        !changed.ok,
        "an identity change exits non-zero: {}",
        changed.stdout
    );
    let said = format!("{}{}", changed.stderr, changed.stdout);
    for (what, text) in [
        ("the URL", proxy.url.as_str()),
        ("the recorded genesis", recorded.as_str()),
        ("the offered genesis", offered.as_str()),
    ] {
        assert!(
            said.contains(text),
            "the error names {what} ({text}): {said}"
        );
    }
}
