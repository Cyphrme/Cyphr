//! `gossip::pin`: trust on first use. A peer is named by its URL; on first
//! contact the node asks its `/server`, checks the answer is a statement
//! signed by a key of the principal it names, and records that principal.
//! Afterwards the same principal returns the peer, a different one is a
//! loud error and the store is left as it was. The pin is the genesis, not
//! a key, so a rotation changes nothing.
//!
//! A peer is named by its URL and pinned on first use (`pin`,
//! `VerifierStore`, `PinError`). The `/server` answer is
//! `Statement::Signed` of typ `cyphr-server/receipt/server` with the one
//! claim `pg`, and a payload carrying the genesis-key hint
//! (`docs/specs/server-identity.md`); the chain of `pg` comes from the
//! same peer's `/patch`.

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use common::{Chain, Kp, sign_as};
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::PrincipalGenesis;
use cyphr_net::gossip::{PeerAddr, PinError, pin};
use cyphr_net::{ChannelBinding, ConnectError, Connector, Request};
use gossip::{CLOCK_AT, MemPins, fixed_clock};
use serde_json::json;

const T0: i64 = 1_700_000_000;
const URL: &str = "https://peer.example";

/// What the fake's `/server` carries in its statement slot.
enum Slot {
    /// Signed by `signer`, claiming `pg`, naming `signer`'s thumbprint.
    Signed { signer: Kp, pg: PrincipalGenesis },
    /// `{ "kind": "unsigned" }`, as a keyless server answers.
    Unsigned,
}

/// A peer: its `/server` answer and the `/patch` of the chain it holds.
struct Server {
    slot: Slot,
    genesis: Kp,
    patch: Vec<u8>,
    now: i64,
}

impl Server {
    fn envelope(&self) -> Vec<u8> {
        let g = &self.genesis;
        let payload = json!({
            "tier": "attestor",
            "genesis": {
                "alg": g.alg.as_str(),
                "pub": Base64UrlUnpadded::encode_string(&g.pubb),
                "tmb": g.tmb.to_b64(),
                "first_seen": T0,
            },
        });
        let statement = match &self.slot {
            Slot::Unsigned => json!({ "kind": "unsigned" }),
            Slot::Signed { signer, pg } => json!({ "kind": "signed", "coz": sign_as(signer, json!({
                "alg": signer.alg.as_str(),
                "now": self.now,
                "pg": pg.to_string(),
                "tmb": signer.tmb.to_b64(),
                "typ": "cyphr-server/receipt/server",
            })) }),
        };
        serde_json::to_vec(&json!({ "v": 1, "payload": payload, "statement": statement }))
            .expect("json")
    }
}

impl Connector for Server {
    fn channel_binding(&self) -> Option<&ChannelBinding> {
        None
    }

    async fn exchange(&self, request: &Request) -> Result<Vec<u8>, ConnectError> {
        let path = request.target.split('?').next().unwrap_or_default();
        match path {
            "/server" => Ok(self.envelope()),
            "/patch" => Ok(self.patch.clone()),
            other => Err(ConnectError::Unreachable(format!("no route {other}"))),
        }
    }
}

/// A principal `g` that has added `device`: its chain served as a patch.
async fn principal(g: Kp, device: &Kp) -> (Kp, PrincipalGenesis, Vec<u8>) {
    let mut chain = Chain::new(&g).await;
    let blobs = chain.commit(device, T0 + 100).await;
    let patch = chain.patch(&[blobs]);
    let pg = chain.pg();
    (g, pg, patch)
}

fn server_for(g: Kp, pg: PrincipalGenesis, patch: Vec<u8>, signer: Kp) -> Server {
    Server {
        slot: Slot::Signed { signer, pg },
        genesis: g,
        patch,
        now: CLOCK_AT,
    }
}

fn addr() -> PeerAddr {
    PeerAddr(URL.to_owned())
}

/// Claim: first contact with a keyed peer records its genesis under its
/// URL and returns the peer carrying both.
///
/// Turns red if nothing is recorded, the wrong principal is, or the peer
/// does not carry the URL and genesis it was pinned to.
#[tokio::test]
async fn first_contact_records_the_pin() {
    let device = Kp::generate();
    let (g, pg, patch) = principal(Kp::generate(), &device).await;
    let signer = g.clone();
    let server = server_for(g, pg.clone(), patch, signer);
    let store = MemPins::default();
    let peer = pin(&addr(), &server, &store, fixed_clock)
        .await
        .expect("first contact pins");
    assert_eq!((peer.url.as_str(), &peer.pg), (URL, &pg));
    assert_eq!(store.pg_of(URL), Some(pg));
}

/// Claim: the same principal at the same URL returns the peer and a key
/// rotation changes nothing: the second answer is signed by a key added
/// since, and the pin, a genesis, still matches.
///
/// Turns red if a second contact is refused, re-pins, or reads the signing
/// key as the identity.
#[tokio::test]
async fn the_same_pin_returns_the_peer_across_a_rotation() {
    let device = Kp::generate();
    let (g, pg, patch) = principal(Kp::generate(), &device).await;
    let by_genesis = g.clone();
    let first = server_for(g.clone(), pg.clone(), patch.clone(), by_genesis);
    let store = MemPins::default();
    pin(&addr(), &first, &store, fixed_clock)
        .await
        .expect("first contact");

    let mut later = server_for(g, pg.clone(), patch, device);
    later.now = CLOCK_AT + 60;
    let peer = pin(&addr(), &later, &store, fixed_clock)
        .await
        .expect("same principal");
    assert_eq!(peer.pg, pg);
    assert_eq!(store.pg_of(URL), Some(pg.clone()), "no second pin");
}

/// Claim: a different principal at a pinned URL is `IdentityChanged`
/// naming the URL, the recorded genesis and the offered one, and the store
/// is as it was. It is never re-pinned.
///
/// Turns red if it is accepted, re-pins, or names the wrong ids.
#[tokio::test]
async fn a_different_principal_is_identity_changed_and_never_repinned() {
    let device = Kp::generate();
    let (g, pg, patch) = principal(Kp::generate(), &device).await;
    let signer = g.clone();
    let honest = server_for(g, pg.clone(), patch, signer);
    let store = MemPins::default();
    pin(&addr(), &honest, &store, fixed_clock)
        .await
        .expect("first contact");

    let device_b = Kp::generate();
    let (gb, pg_b, patch_b) = principal(Kp::generate(), &device_b).await;
    let signer_b = gb.clone();
    let usurper = server_for(gb, pg_b.clone(), patch_b, signer_b);
    let err = pin(&addr(), &usurper, &store, fixed_clock)
        .await
        .expect_err("refused");
    match &err {
        PinError::IdentityChanged {
            url,
            pinned,
            offered,
        } => {
            assert_eq!((url.as_str(), pinned, offered), (URL, &pg, &pg_b));
        },
        other => panic!("expected IdentityChanged, got {other:?}"),
    }
    for part in [URL.to_owned(), pg.to_string(), pg_b.to_string()] {
        assert!(err.to_string().contains(&part), "{part} not in {err}");
    }
    assert_eq!(store.pg_of(URL), Some(pg));
}

/// Claim: a `/server` answer with no signed statement (a keyless server)
/// is `Unsigned` and records nothing.
///
/// Turns red if an unsigned answer pins anything.
#[tokio::test]
async fn an_unsigned_answer_cannot_be_pinned() {
    let device = Kp::generate();
    let (g, _, patch) = principal(Kp::generate(), &device).await;
    let server = Server {
        slot: Slot::Unsigned,
        genesis: g,
        patch,
        now: CLOCK_AT,
    };
    let store = MemPins::default();
    let err = pin(&addr(), &server, &store, fixed_clock)
        .await
        .expect_err("refused");
    assert!(
        matches!(&err, PinError::Unsigned { url } if url == URL),
        "{err:?}"
    );
    assert!(store.pg_of(URL).is_none());
}

/// Claim: a statement naming a principal but signed by a key outside that
/// principal's chain is `NotSignedByIt`, and records nothing.
///
/// Turns red if any key signs for a principal it is not in.
#[tokio::test]
async fn a_statement_signed_outside_the_chain_is_not_signed_by_it() {
    let device = Kp::generate();
    let (g, pg, patch) = principal(Kp::generate(), &device).await;
    let server = server_for(g, pg.clone(), patch, Kp::generate());
    let store = MemPins::default();
    let err = pin(&addr(), &server, &store, fixed_clock)
        .await
        .expect_err("refused");
    assert!(
        matches!(&err, PinError::NotSignedByIt { url, pg: named } if url == URL && *named == pg),
        "{err:?}"
    );
    assert!(store.pg_of(URL).is_none());
}

/// Claim: a store fault is `Store`, never read as "no pin": with a pin
/// held and the store faulting, the answer is an error and nothing is
/// recorded, where reading the fault as "no pin" would pin whoever
/// answered.
///
/// Turns red if the fault is swallowed, or a usurper is pinned over it.
#[tokio::test]
async fn a_store_fault_is_an_error_never_no_pin() {
    let device = Kp::generate();
    let (g, pg, patch) = principal(Kp::generate(), &device).await;
    let signer = g.clone();
    let server = server_for(g, pg.clone(), patch, signer);
    let store = MemPins::default();
    pin(&addr(), &server, &store, fixed_clock)
        .await
        .expect("pinned");
    let before = store.pg_of(URL);
    assert_eq!(before.as_ref(), Some(&pg));
    store.fail_read(true);
    let err = pin(&addr(), &server, &store, fixed_clock)
        .await
        .expect_err("fault");
    assert!(
        matches!(&err, PinError::Store(why) if why == "disk gone"),
        "{err:?}"
    );
    assert_eq!(store.pg_of(URL), before);
}

struct Down;

impl Connector for Down {
    fn channel_binding(&self) -> Option<&ChannelBinding> {
        None
    }

    async fn exchange(&self, _: &Request) -> Result<Vec<u8>, ConnectError> {
        Err(ConnectError::Unreachable("connection refused".to_owned()))
    }
}

/// Claim: a peer that cannot be reached is `Unreachable` naming the URL,
/// and records nothing.
///
/// Turns red if an unreachable peer is pinned or reported as another
/// failure.
#[tokio::test]
async fn an_unreachable_peer_is_unreachable() {
    let store = MemPins::default();
    let err = pin(&addr(), &Down, &store, fixed_clock)
        .await
        .expect_err("down");
    assert!(
        matches!(&err, PinError::Unreachable { url, .. } if url == URL),
        "{err:?}"
    );
    assert!(store.pg_of(URL).is_none());
}

/// Claim: the payload's genesis-key hint sits outside the signed statement
/// and is trusted only once the principal id re-derived from it equals the
/// signed `pg`. A hint of another genesis key is refused and records
/// nothing.
///
/// Turns red if the unsigned hint is believed without the re-derivation.
#[tokio::test]
async fn a_genesis_hint_that_does_not_derive_the_signed_pg_is_refused() {
    let device = Kp::generate();
    let (g, pg, patch) = principal(Kp::generate(), &device).await;
    let signer = g.clone();
    let mut server = server_for(g, pg, patch, signer);
    server.genesis = Kp::generate();
    let store = MemPins::default();
    assert!(pin(&addr(), &server, &store, fixed_clock).await.is_err());
    assert!(store.pg_of(URL).is_none());
}
