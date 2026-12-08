//! A verifier replays a principal's chain through the pull step exactly as
//! the engine did at ingest (SPEC 10.3, 10.5): a commit signed by the key
//! of an embedded principal is honoured. Principal A embeds B by B's
//! committed PR in A's Key Tree, then `carol`, a key B holds, adds a key to
//! A. A real keyed server ingests B and then A.

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;

use common::{Server, User};
use cyphr::replay::WireBundle;
use cyphr::signer::SoftwareSigner;
use cyphr::{Principal, Tip, Tracking};
use serde_json::{Value, json};

const T0: i64 = 1_700_000_000;

struct Kp {
    kp: coz::KeyPair,
    tmb: coz::Thumbprint,
}

fn kp() -> Kp {
    let kp = coz::Alg::Ed25519.generate_keypair();
    let tmb = kp
        .alg
        .compute_thumbprint(&kp.pub_bytes)
        .expect("thumbprint");
    Kp { kp, tmb }
}

impl Kp {
    fn signer(&self) -> SoftwareSigner {
        SoftwareSigner::new(
            self.kp.alg.name(),
            &self.kp.prv_bytes,
            &self.kp.pub_bytes,
            &self.tmb,
        )
    }

    fn key(&self, first_seen: i64) -> cyphr::Key {
        cyphr::Key::new(
            self.kp.alg.name().to_string(),
            self.tmb.clone(),
            self.kp.pub_bytes.clone(),
        )
        .expect("key binds its tmb")
        .with_first_seen(first_seen)
    }

    fn pg(&self) -> String {
        format!("SHA-512:{}", self.tmb.to_b64())
    }
}

/// One commit on `p`: `signer` signs `typ` naming `id`, and finalizes it.
async fn commit(
    p: &mut Principal,
    signer: &Kp,
    typ: &str,
    id: &str,
    sidecar: Option<cyphr::Key>,
    now: i64,
) -> WireBundle {
    let pay = serde_json::to_vec(&json!({
        "alg": signer.kp.alg.name(), "id": id, "now": now,
        "tmb": signer.tmb.to_b64(), "typ": format!("cyphr.me/cyphr/{typ}"),
    }))
    .expect("pay");
    let alg = signer.kp.alg.name();
    let (sig, cad) =
        coz::sign_json(&pay, alg, &signer.kp.prv_bytes, &signer.kp.pub_bytes).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, alg).expect("czd");
    let mut scope = p.begin_commit();
    scope
        .verify_and_apply(&pay, &sig, czd, sidecar)
        .expect("apply");
    scope
        .finalize_with_software(&signer.signer(), now, "cyphr.me")
        .await
        .expect("finalize");
    WireBundle::of_commit(p.commits().last().expect("a commit"))
}

async fn genesis(p: &mut Principal, k: &Kp) -> WireBundle {
    p.commit_genesis(&k.signer(), &[], T0, "cyphr.me")
        .await
        .expect("genesis");
    WireBundle::of_commit(p.commits().last().expect("genesis commit"))
}

/// POST one commit to the server's `/push`, naming its principal.
fn push(server: &Server, principal: &str, bundle: &WireBundle) {
    let mut body = serde_json::to_value(bundle).expect("bundle json");
    body["principal_id"] = principal.into();
    let body = serde_json::to_vec(&body).expect("body");
    let host = server.url.trim_start_matches("http://");
    let mut s = TcpStream::connect(host).expect("connect");
    write!(
        s,
        "POST /push HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-type: \
         application/json\r\ncontent-length: {}\r\n\r\n",
        body.len()
    )
    .expect("head");
    s.write_all(&body).expect("body");
    let mut raw = String::new();
    s.read_to_string(&mut raw).expect("read");
    let status = raw.lines().next().unwrap_or_default();
    assert!(status.contains(" 201"), "push of {principal}: {raw}");
}

/// Claim (SPEC 10.3, 10.5): `cyphr verify` for A, which embeds B by B's
/// committed PR and holds a commit signed by `carol`, a key B authorizes
/// for A, exits 0 with verdict `Active` and the tip at A's tip, because the
/// server's own ingest admitted that commit and the verifier's replay
/// resolves the embedded principal as the engine does.
///
/// Turns red if: the verifier's replay has no tip source for A's embedded
/// member, so the `carol`-signed commit is an unknown key, the pull from
/// the server fails, and the verdict is not `Active` at A's tip.
/// End-to-end scenario: yes (a real server and the CLI; a few seconds).
#[tokio::test]
async fn verify_honours_a_commit_signed_by_an_embedded_principals_key() {
    let (alice, bob, carol, dave) = (kp(), kp(), kp(), kp());

    let mut b = Principal::implicit(bob.key(T0)).await.expect("B");
    let b_genesis = genesis(&mut b, &bob).await;
    // A names B by the PR B's genesis commit committed.
    let b_pr = b.pr_tagged().expect("B's PR");
    let b_carol = commit(
        &mut b,
        &bob,
        "key/create",
        &carol.tmb.to_b64(),
        Some(carol.key(T0 + 10)),
        T0 + 10,
    )
    .await;

    let mut a = Principal::implicit(alice.key(T0)).await.expect("A");
    let a_genesis = genesis(&mut a, &alice).await;
    let a_embeds = commit(&mut a, &alice, "AT/KT/nonce/create", &b_pr, None, T0 + 1).await;
    // The builder pins B's state to sign as `carol`; the server's ingest and
    // the verifier follow B themselves.
    a.reveal_embedded(&b_pr, Tracking::Pin(Box::new(Tip::new(&b, T0 + 15))))
        .expect("reveal B");
    let a_carol = commit(
        &mut a,
        &carol,
        "key/create",
        &dave.tmb.to_b64(),
        Some(dave.key(T0 + 20)),
        T0 + 20,
    )
    .await;
    let tip = a
        .commits()
        .last()
        .expect("commit")
        .tr()
        .0
        .tagged_first()
        .expect("id")
        .to_string();

    let server = Server::start_keyed("svc.example");
    for bundle in [&b_genesis, &b_carol] {
        push(&server, &bob.pg(), bundle);
    }
    for bundle in [&a_genesis, &a_embeds, &a_carol] {
        push(&server, &alice.pg(), bundle);
    }

    let verifier = User::new();
    let ran = verifier.run(&[
        "verify",
        &format!("--identity={}", alice.pg()),
        &format!("--peer={}", server.url),
    ]);
    assert!(ran.ok, "verify exited {:?}: {}", ran.code, ran.stderr);
    let v: Value = ran.json();
    assert_eq!(v["verdict"], "Active", "{v}");
    assert_eq!(v["tip"], tip, "the tip is A's `carol`-signed commit: {v}");

    // The flag reaches the verifier's follow: with no visits to spend, B is
    // not reached and the commit is unresolved (a retry), not an unknown key.
    let starved = User::new().run(&[
        "verify",
        &format!("--identity={}", alice.pg()),
        &format!("--peer={}", server.url),
        "--max-embed-visits=0",
    ]);
    let output = format!("{} {}", starved.stdout, starved.stderr);
    assert!(output.contains("did not reach"), "{output}");
    assert!(!output.contains("unknown key"), "{output}");

    // `--max-embed-located` reaches the located-member cap: a member past
    // it has no tip and authorizes nothing (cyphr-net's
    // `DEFAULT_MAX_LOCATED`), so with none to locate the same commit is an
    // unknown key where the default verified it.
    let unlocated = User::new().run(&[
        "verify",
        &format!("--identity={}", alice.pg()),
        &format!("--peer={}", server.url),
        "--max-embed-located=0",
    ]);
    assert!(!unlocated.ok, "verify exited {:?}", unlocated.code);
    let output = format!("{} {}", unlocated.stdout, unlocated.stderr);
    assert!(output.contains("unknown key"), "{output}");
}
