//! `cyphr login --peer` believes only the peer it pinned (SPEC 17.2, 17.4).
//!
//! The command takes a challenge from the peer and a bearer token back; a
//! network attacker between the command and a real keyed server holds no
//! key of the server's principal. Whatever it forges, the command must
//! refuse it and print no token, and it must pin the peer (trust on first
//! use) before it trusts anything the peer says.
//!
//! The attacker here is `common::proxy::Proxy::rewrite`: it forwards to the
//! real server and edits the answer. Forged documents are re-signed by a
//! freshly generated key, so each is valid JSON of the right shape.
//!
//! Run: `cd rs && cargo test -p cyphr-cli --test login_peer_verifies`

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use common::proxy::Proxy;
use common::{Ran, Server, User, accepted};
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::{Value, json};

/// A user with a pushed identity, a keyed server for `svc.example`, and a
/// proxy in front of it.
fn rig() -> (Server, Proxy, User, String) {
    let server = Server::start_keyed("svc.example");
    let a = User::new();
    let id = a.new_identity();
    accepted(&a.push(&id, &server.url), "publish the principal");
    let proxy = Proxy::to(&server.url);
    (server, proxy, a, id)
}

fn login(a: &User, id: &str, peer: &str) -> Ran {
    a.run(&[
        "login",
        &format!("--identity={id}"),
        &format!("--signer={id}"),
        "--audience=svc.example",
        &format!("--peer={peer}"),
    ])
}

/// A key no one pinned: the attacker's.
fn foreign_key() -> Arc<coz::KeyPair> {
    Arc::new(coz::Alg::Ed25519.generate_keypair())
}

fn tmb_of(kp: &coz::KeyPair) -> String {
    kp.alg
        .compute_thumbprint(&kp.pub_bytes)
        .expect("thumbprint")
        .to_b64()
}

/// `coz` re-signed by `kp` with `tmb` and `alg` set to it: a document of the
/// same shape and claims, signed by someone else.
fn resign(coz: &Value, kp: &coz::KeyPair) -> Value {
    let mut pay = coz["pay"].clone();
    pay["alg"] = kp.alg.name().into();
    pay["tmb"] = tmb_of(kp).into();
    let bytes = serde_json::to_vec(&pay).expect("pay serializes");
    let (sig, _cad) =
        coz::sign_json(&bytes, kp.alg.name(), &kp.prv_bytes, &kp.pub_bytes).expect("foreign sign");
    json!({"pay": pay, "sig": Base64UrlUnpadded::encode_string(&sig)})
}

/// Make the proxy rewrite the JSON answer to `target` with `edit`, which
/// gets the whole document.
fn rewrite_answer(
    proxy: &Proxy,
    target: &'static str,
    edit: impl Fn(&mut Value) + Send + Sync + 'static,
) {
    proxy.rewrite(move |req, mut resp| {
        if req.target == target
            && let Ok(mut doc) = serde_json::from_slice::<Value>(&resp.body)
        {
            edit(&mut doc);
            resp.body = serde_json::to_vec(&doc).expect("document serializes");
        }
        resp
    });
}

/// The command refused: non-zero exit and no token on stdout.
fn assert_refused(r: &Ran, why: &str) {
    assert!(!r.ok, "{why}: the command must exit non-zero: {}", r.stdout);
    assert!(
        !r.stdout.contains("\"token\""),
        "{why}: no token may be printed: {}",
        r.stdout
    );
}

/// The token in a successful `cyphr login` answer, parsed.
fn token_of(r: &Ran) -> Value {
    let token = r.json()["token"]
        .as_str()
        .unwrap_or_else(|| panic!("a token was printed: {}", r.stdout))
        .to_owned();
    serde_json::from_str(&token).expect("a token is a coz")
}

/// The server's signing key from its `/server` answer: `(alg, pub_key)`.
fn server_key(server: &Server) -> (String, Vec<u8>) {
    let addr = server.url.trim_start_matches("http://");
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .write_all(b"GET /server HTTP/1.0\r\nHost: s\r\n\r\n")
        .expect("request");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("response");
    let body = raw.split_once("\r\n\r\n").expect("a body").1;
    let answer: Value = serde_json::from_str(body).expect("json");
    let payload = &answer["payload"];
    let pub_key =
        Base64UrlUnpadded::decode_vec(payload["pub"].as_str().expect("pub")).expect("pub_key b64");
    (payload["alg"].as_str().expect("alg").to_owned(), pub_key)
}

/// A token signed by a key the command never pinned is refused, and the
/// refusal names that signer. Red today: the token is printed unchecked.
#[test]
#[ignore = "RED(peer-token-signer-verified): a token signed by a foreign key is printed as the \
            login"]
fn a_token_signed_by_a_foreign_key_is_refused() {
    let (_server, proxy, a, id) = rig();
    let foreign = foreign_key();
    let signer = Arc::clone(&foreign);
    rewrite_answer(&proxy, "/auth/login", move |doc| {
        doc["payload"]["token"] = resign(
            &serde_json::from_str(doc["payload"]["token"].as_str().expect("token")).expect("coz"),
            &signer,
        )
        .to_string()
        .into();
    });

    let r = login(&a, &id, &proxy.url);
    assert_refused(&r, "a forged token");
    assert!(
        r.stderr.contains(&tmb_of(&foreign)),
        "the error names the foreign signer: {}",
        r.stderr
    );
}

/// A challenge signed by a foreign key is refused before the command signs
/// anything: the peer never sees a login. Red today: the command answers it.
#[test]
#[ignore = "RED(peer-challenge-signer-verified): a challenge signed by a foreign key is signed and \
            posted"]
fn a_challenge_signed_by_a_foreign_key_is_not_answered() {
    let (_server, proxy, a, id) = rig();
    let foreign = foreign_key();
    rewrite_answer(&proxy, "/auth/challenge", move |doc| {
        doc["payload"]["challenge"] = resign(&doc["payload"]["challenge"], &foreign);
    });

    let r = login(&a, &id, &proxy.url);
    assert_refused(&r, "a forged challenge");
    assert!(
        !proxy.log().iter().any(|l| l == "POST /auth/login"),
        "no login is posted for a challenge the pinned peer did not sign: {:?}",
        proxy.log()
    );
}

/// A genuine token edited after issue no longer verifies and is refused,
/// whichever claim was edited. Red today: the edited token is printed.
#[test]
#[ignore = "RED(peer-token-signature-verified): a token edited after issue is printed as the login"]
fn a_token_edited_after_issue_is_refused() {
    for (claim, value) in [
        ("perms", json!(["admin"])),
        ("exp", json!(4_102_444_800_i64)),
    ] {
        let (_server, proxy, a, id) = rig();
        rewrite_answer(&proxy, "/auth/login", move |doc| {
            let mut token: Value =
                serde_json::from_str(doc["payload"]["token"].as_str().expect("token"))
                    .expect("coz");
            token["pay"][claim] = value.clone();
            doc["payload"]["token"] = token.to_string().into();
        });

        let r = login(&a, &id, &proxy.url);
        assert_refused(&r, &format!("a token with an edited `{claim}`"));
    }
}

/// Control: an untouched login succeeds and the token it prints carries the
/// server's signature, so the refusals above are the checks and not a
/// command that refuses every login.
#[test]
fn an_untouched_login_prints_a_token_the_server_signed() {
    let (server, proxy, a, id) = rig();
    let r = login(&a, &id, &proxy.url);
    accepted(&r, "an honest login");

    let token = token_of(&r);
    let (alg, pub_key) = server_key(&server);
    let tmb = coz::Alg::from_str(&alg)
        .and_then(|alg| alg.compute_thumbprint(&pub_key))
        .expect("server thumbprint");
    let key = cyphr::Key::new(alg, tmb, pub_key).expect("server key");
    let pay = serde_json::to_vec(&token["pay"]).expect("pay serializes");
    let sig = Base64UrlUnpadded::decode_vec(token["sig"].as_str().expect("sig")).expect("sig b64");
    assert!(
        cyphr::parsed_coz::verify_signed(&pay, &sig, &key).is_ok(),
        "the printed token verifies under the server's key: {token}"
    );
}

/// Trust on first use: the command asks the peer who it is (`GET /server`)
/// before it posts a login. Red today: login never asks `/server`.
#[test]
#[ignore = "RED(peer-pinned-before-login): login posts to a peer it never asked for its identity"]
fn the_peer_is_pinned_before_the_login_is_posted() {
    let (_server, proxy, a, id) = rig();
    accepted(&login(&a, &id, &proxy.url), "an honest login");

    let log = proxy.log();
    let at = |what: &str| log.iter().position(|l| l == what);
    let pinned = at("GET /server");
    let posted = at("POST /auth/login").expect("a login was posted");
    assert!(
        pinned.is_some_and(|p| p < posted),
        "`GET /server` precedes the login post: {log:?}"
    );
}
