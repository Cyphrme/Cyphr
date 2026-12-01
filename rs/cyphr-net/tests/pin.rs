//! `gossip::pin`: trust on first use. A peer is named by its URL; on first
//! contact the node asks its `/server`, checks the answer is a statement
//! signed by a key of the principal it names, and records that principal.
//! Afterwards the same principal returns the peer, a different one is a
//! loud error and the store is left as it was. The pin is the genesis, not
//! a key, so a rotation changes nothing.
//!
//! Node K3, "A peer is named by its URL and pinned on first use" and "The
//! seams" (`pin`, `PinStore`, `PinError`). The `/server` answer is
//! `Statement::Signed` of typ `cyphr-server/receipt/server` with the one
//! claim `pg`, and a payload carrying the genesis-key hint
//! (`docs/specs/server-identity.md`); the chain of `pg` comes from the
//! same peer's `/patch`.

mod common;

use std::collections::BTreeMap;
use std::sync::Mutex;

use common::{Chain, Kp, kp, sign_as};
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::PrincipalGenesis;
use cyphr_net::gossip::{PeerAddr, PinError, PinStore, pin};
use cyphr_net::{ChannelBinding, ConnectError, Connector, Request};
use serde_json::json;

const T0: i64 = 1_700_000_000;
const URL: &str = "https://peer.example";

/// A store that holds pins in memory, and can be made to fault.
#[derive(Default)]
struct Mem {
    pins: Mutex<BTreeMap<String, PrincipalGenesis>>,
    fault: Mutex<Option<&'static str>>,
}

impl Mem {
    fn held(&self) -> BTreeMap<String, PrincipalGenesis> {
        self.pins.lock().expect("pins").clone()
    }

    fn fail_with(&self, why: &'static str) {
        *self.fault.lock().expect("fault") = Some(why);
    }

    fn check(&self) -> Result<(), PinError> {
        match *self.fault.lock().expect("fault") {
            Some(why) => Err(PinError::Store(why.to_owned())),
            None => Ok(()),
        }
    }
}

impl PinStore for Mem {
    async fn pinned(&self, url: &str) -> Result<Option<PrincipalGenesis>, PinError> {
        self.check()?;
        Ok(self.pins.lock().expect("pins").get(url).cloned())
    }

    async fn record(&self, url: &str, pg: &PrincipalGenesis) -> Result<(), PinError> {
        self.check()?;
        self.pins
            .lock()
            .expect("pins")
            .insert(url.to_owned(), pg.clone());
        Ok(())
    }

    async fn forget(&self, url: &str) -> Result<(), PinError> {
        self.check()?;
        self.pins.lock().expect("pins").remove(url);
        Ok(())
    }
}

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
                "alg": g.kp.alg.name(),
                "pub": Base64UrlUnpadded::encode_string(&g.kp.pub_bytes),
                "tmb": g.tmb.to_b64(),
                "first_seen": T0,
            },
        });
        let statement = match &self.slot {
            Slot::Unsigned => json!({ "kind": "unsigned" }),
            Slot::Signed { signer, pg } => json!({ "kind": "signed", "coz": sign_as(signer, json!({
                "alg": signer.kp.alg.name(),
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
        now: T0 + 150,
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
    let device = kp();
    let (g, pg, patch) = principal(kp(), &device).await;
    let signer = g.duplicate();
    let server = server_for(g, pg.clone(), patch, signer);
    let store = Mem::default();
    let peer = pin(&addr(), &server, &store)
        .await
        .expect("first contact pins");
    assert_eq!((peer.url.as_str(), &peer.pg), (URL, &pg));
    assert_eq!(store.held(), BTreeMap::from([(URL.to_owned(), pg)]));
}

/// Claim: the same principal at the same URL returns the peer and a key
/// rotation changes nothing: the second answer is signed by a key added
/// since, and the pin, a genesis, still matches.
///
/// Turns red if a second contact is refused, re-pins, or reads the signing
/// key as the identity.
#[tokio::test]
async fn the_same_pin_returns_the_peer_across_a_rotation() {
    let device = kp();
    let (g, pg, patch) = principal(kp(), &device).await;
    let by_genesis = g.duplicate();
    let first = server_for(g.duplicate(), pg.clone(), patch.clone(), by_genesis);
    let store = Mem::default();
    pin(&addr(), &first, &store).await.expect("first contact");

    let mut later = server_for(g, pg.clone(), patch, device);
    later.now = T0 + 300;
    let peer = pin(&addr(), &later, &store).await.expect("same principal");
    assert_eq!(peer.pg, pg);
    assert_eq!(store.held().len(), 1, "no second pin");
}

/// Claim: a different principal at a pinned URL is `IdentityChanged`
/// naming the URL, the recorded genesis and the offered one, and the store
/// is as it was. It is never re-pinned.
///
/// Turns red if it is accepted, re-pins, or names the wrong ids.
#[tokio::test]
async fn a_different_principal_is_identity_changed_and_never_repinned() {
    let device = kp();
    let (g, pg, patch) = principal(kp(), &device).await;
    let signer = g.duplicate();
    let honest = server_for(g, pg.clone(), patch, signer);
    let store = Mem::default();
    pin(&addr(), &honest, &store).await.expect("first contact");

    let device_b = kp();
    let (gb, pg_b, patch_b) = principal(kp(), &device_b).await;
    let signer_b = gb.duplicate();
    let usurper = server_for(gb, pg_b.clone(), patch_b, signer_b);
    let err = pin(&addr(), &usurper, &store).await.expect_err("refused");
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
    assert_eq!(store.held(), BTreeMap::from([(URL.to_owned(), pg)]));
}

/// Claim: a `/server` answer with no signed statement (a keyless server)
/// is `Unsigned` and records nothing.
///
/// Turns red if an unsigned answer pins anything.
#[tokio::test]
async fn an_unsigned_answer_cannot_be_pinned() {
    let device = kp();
    let (g, _, patch) = principal(kp(), &device).await;
    let server = Server {
        slot: Slot::Unsigned,
        genesis: g,
        patch,
        now: T0 + 150,
    };
    let store = Mem::default();
    let err = pin(&addr(), &server, &store).await.expect_err("refused");
    assert!(
        matches!(&err, PinError::Unsigned { url } if url == URL),
        "{err:?}"
    );
    assert!(store.held().is_empty());
}

/// Claim: a statement naming a principal but signed by a key outside that
/// principal's chain is `NotSignedByIt`, and records nothing.
///
/// Turns red if any key signs for a principal it is not in.
#[tokio::test]
async fn a_statement_signed_outside_the_chain_is_not_signed_by_it() {
    let device = kp();
    let (g, pg, patch) = principal(kp(), &device).await;
    let server = server_for(g, pg.clone(), patch, kp());
    let store = Mem::default();
    let err = pin(&addr(), &server, &store).await.expect_err("refused");
    assert!(
        matches!(&err, PinError::NotSignedByIt { url, pg: named } if url == URL && *named == pg),
        "{err:?}"
    );
    assert!(store.held().is_empty());
}

/// Claim: a store fault is `Store`, never read as "no pin": with a pin
/// held and the store faulting, the answer is an error and nothing is
/// recorded, where reading the fault as "no pin" would pin whoever
/// answered.
///
/// Turns red if the fault is swallowed, or a usurper is pinned over it.
#[tokio::test]
async fn a_store_fault_is_an_error_never_no_pin() {
    let device = kp();
    let (g, pg, patch) = principal(kp(), &device).await;
    let signer = g.duplicate();
    let server = server_for(g, pg.clone(), patch, signer);
    let store = Mem::default();
    store.pins.lock().expect("pins").insert(URL.to_owned(), pg);
    let before = store.held();
    store.fail_with("disk gone");
    let err = pin(&addr(), &server, &store).await.expect_err("fault");
    assert!(
        matches!(&err, PinError::Store(why) if why == "disk gone"),
        "{err:?}"
    );
    assert_eq!(store.held(), before);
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
    let store = Mem::default();
    let err = pin(&addr(), &Down, &store).await.expect_err("down");
    assert!(
        matches!(&err, PinError::Unreachable { url, .. } if url == URL),
        "{err:?}"
    );
    assert!(store.held().is_empty());
}

/// Claim: the payload's genesis-key hint sits outside the signed statement
/// and is trusted only once the principal id re-derived from it equals the
/// signed `pg`. A hint of another genesis key is refused and records
/// nothing.
///
/// Turns red if the unsigned hint is believed without the re-derivation.
#[tokio::test]
async fn a_genesis_hint_that_does_not_derive_the_signed_pg_is_refused() {
    let device = kp();
    let (g, pg, patch) = principal(kp(), &device).await;
    let signer = g.duplicate();
    let mut server = server_for(g, pg, patch, signer);
    server.genesis = kp();
    let store = Mem::default();
    assert!(pin(&addr(), &server, &store).await.is_err());
    assert!(store.held().is_empty());
}
