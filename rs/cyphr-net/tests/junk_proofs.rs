//! A resync proof is judged when it arrives, and only an accepted one is
//! kept, in the node's store. Junk a peer serves is dropped, so it can
//! never fill a bound and starve the genuine proof that comes after it.
//!
//! Node K3, "the junk proofs" (present at 80fb6e81): `RelyingParty::refresh`
//! kept up to 256 proofs as served, before any check, for its lifetime, so
//! a peer serving 256 junk values over some pulls made every genuine proof
//! after them unjudged.

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use std::sync::Mutex;
use std::time::Duration;

use common::{Chain, GenesisMirror, Kp, kp, sign_as};
use cyphr_net::gossip::PinStore;
use cyphr_net::login::SoftwareIssuer;
use cyphr_net::{
    Anchor, ChannelBinding, ConnectError, Connector, MAX_RESYNCS, RelyingParty, Request, RpConfig,
};
use gossip::{MemPins, Rig, Signed, rig_clock};
use serde_json::{Value, json};

const T0: i64 = 1_700_000_000;

fn config() -> RpConfig {
    let site = coz::Alg::Ed25519.generate_keypair();
    RpConfig {
        audience: "rp.example".to_owned(),
        issuer: std::sync::Arc::new(SoftwareIssuer::new(
            site.alg.name(),
            &site.prv_bytes,
            &site.pub_bytes,
        )),
        pull_age_bound: Duration::from_secs(3_600),
        refresh_interval: Duration::from_secs(10),
        session_ttl: Duration::from_secs(900),
    }
}

/// An honest mirror that also serves whatever it is told at `/resync`.
struct Resyncing {
    mirror: GenesisMirror,
    resyncs: Mutex<Vec<Value>>,
}

impl Connector for Resyncing {
    fn channel_binding(&self) -> Option<&ChannelBinding> {
        None
    }

    async fn exchange(&self, request: &Request) -> Result<Vec<u8>, ConnectError> {
        if request.target.starts_with("/resync") {
            let resyncs = self.resyncs.lock().expect("resyncs").clone();
            return Ok(serde_json::to_vec(&json!({
                "v": 1,
                "payload": { "resyncs": resyncs },
                "statement": { "kind": "unsigned" },
            }))
            .expect("json"));
        }
        self.mirror.exchange(request).await
    }
}

fn proof(by: &Kp, naming: &str) -> Value {
    sign_as(
        by,
        json!({
            "alg": by.kp.alg.name(),
            "id": naming,
            "now": T0 + 150,
            "tmb": by.tmb.to_b64(),
            "typ": "cyphr.me/cyphr/resync/create",
        }),
    )
}

/// Claim: a peer that serves `MAX_RESYNCS` junk values over earlier pulls
/// does not stop the genuine proof it serves next from being judged and
/// kept; the junk was judged on arrival and none of it is kept.
///
/// Turns red if the junk is kept (the store holds it), or the genuine proof
/// is not judged once the junk has filled what a relying party keeps.
#[tokio::test]
async fn junk_proofs_do_not_starve_a_genuine_one() {
    let g = kp();
    let chain = Chain::new(&g).await;
    let genuine = proof(&g, &chain.principal.pr_tagged().expect("pr"));
    let inner = Resyncing {
        mirror: GenesisMirror::of(&chain),
        resyncs: Mutex::default(),
    };
    let pins = MemPins::default();
    let rig = Rig::over("https://p.example", Signed::new(&inner).await, pins.clone()).await;
    let pg = g.pg();
    let mut rp = RelyingParty::new(&pg, Anchor::GenesisKey(g.domain_key(T0)), config(), rig_clock);

    *inner.resyncs.lock().expect("resyncs") = (0..MAX_RESYNCS)
        .map(|i| json!({ "junk": i, "pay": {}, "sig": "x" }))
        .collect();
    rp.refresh(&[rig.as_peer()], &pins).await;
    assert!(
        pins.accepted(&pg).await.expect("reads").is_empty(),
        "junk is judged on arrival and none of it is kept"
    );

    *inner.resyncs.lock().expect("resyncs") = vec![genuine.clone()];
    rp.refresh(&[rig.as_peer()], &pins).await;
    assert_eq!(
        pins.accepted(&pg).await.expect("reads"),
        vec![genuine],
        "the genuine proof is judged and kept"
    );
}
