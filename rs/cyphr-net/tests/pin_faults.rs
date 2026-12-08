//! `gossip::pin` names each fault. A peer whose principal's chain cannot
//! be taken is not "not signed by it": that is only a signer that fails to
//! verify against the replayed chain.

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use common::{Chain, GenesisMirror, kp};
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_net::gossip::{PeerAddr, PinError, pin};
use cyphr_net::{ChannelBinding, ConnectError, Connector, PeerFailure, Request};
use gossip::{MemPins, Signed, rig_clock};

const URL: &str = "https://peer.example";

/// What to change in an honest front's answers.
enum Tamper {
    /// Serve this body for the peer principal's own `/patch`.
    OwnPatch(Vec<u8>),
    /// Offer another genesis key in `/server`'s payload hint.
    OtherGenesis,
}

struct Front<'a, F> {
    inner: &'a Signed<'a, F>,
    pg: String,
    tamper: Tamper,
}

impl<F: Connector + Sync> Connector for Front<'_, F> {
    fn channel_binding(&self) -> Option<&ChannelBinding> {
        None
    }

    async fn exchange(&self, request: &Request) -> Result<Vec<u8>, ConnectError> {
        let honest = self.inner.exchange(request).await?;
        let (path, q) = gossip::query_of(&request.target);
        match (&self.tamper, path) {
            (Tamper::OwnPatch(body), "/patch") if q.get("pg") == Some(&self.pg) => Ok(body.clone()),
            (Tamper::OtherGenesis, "/server") => {
                let mut v: serde_json::Value = serde_json::from_slice(&honest).expect("json");
                let other = kp();
                v["payload"]["genesis"] = serde_json::json!({
                    "alg": other.kp.alg.name(),
                    "pub": Base64UrlUnpadded::encode_string(&other.kp.pub_bytes),
                    "tmb": other.tmb.to_b64(),
                });
                Ok(serde_json::to_vec(&v).expect("json"))
            },
            _ => Ok(honest),
        }
    }
}

async fn pinned_as(tamper: Tamper) -> PinError {
    let g = kp();
    let chain = Chain::new(&g).await;
    let mirror = GenesisMirror::of(&chain);
    let signed = Signed::new(&mirror).await;
    let front = Front {
        inner: &signed,
        pg: signed.pg().to_string(),
        tamper,
    };
    pin(
        &PeerAddr(URL.to_owned()),
        &front,
        &MemPins::default(),
        rig_clock,
    )
    .await
    .expect_err("a tampered answer is refused")
}

fn body(v: u64, entries: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "v": v,
        "payload": { "entries": entries },
        "statement": { "kind": "unsigned" },
    }))
    .expect("json")
}

/// Claim: a chain answer that is not JSON is `Malformed`, naming the
/// peer; it is not a wrong signer.
///
/// Turns red if it is reported as `NotSignedByIt`.
#[tokio::test]
async fn an_unreadable_chain_is_malformed() {
    let err = pinned_as(Tamper::OwnPatch(b"not json".to_vec())).await;
    assert!(
        matches!(&err, PinError::Malformed { url, .. } if url == URL),
        "{err:?}"
    );
}

/// Claim: a chain answer in an envelope version this client does not read
/// is `UnsupportedVersion`, naming the version found and the one read.
///
/// Turns red if it is reported as `Malformed` or `NotSignedByIt`.
#[tokio::test]
async fn an_unsupported_envelope_version_is_named() {
    let err = pinned_as(Tamper::OwnPatch(body(9, serde_json::json!([])))).await;
    assert!(
        matches!(
            &err,
            PinError::UnsupportedVersion { url, found: 9, supported: 1 } if url == URL
        ),
        "{err:?}"
    );
}

/// Claim: a genesis hint that does not derive the signed principal is
/// `GenesisMismatch`, naming the principal.
///
/// Turns red if it is reported as `NotSignedByIt`.
#[tokio::test]
async fn a_hint_that_does_not_derive_the_principal_is_a_genesis_mismatch() {
    let err = pinned_as(Tamper::OtherGenesis).await;
    assert!(
        matches!(&err, PinError::GenesisMismatch { url, .. } if url == URL),
        "{err:?}"
    );
}

/// Claim: a chain whose entries do not replay is `ChainRefused`, carrying
/// the chain's own refusal; a chain that does not decode is not a signer
/// fault.
///
/// Turns red if it is reported as `NotSignedByIt`, or the refusal is lost.
#[tokio::test]
async fn a_chain_that_does_not_replay_is_refused_by_name() {
    let garbage = serde_json::json!([{ "sequence": 0, "txs": [[{ "not": "a coz" }]], "keys": [] }]);
    let err = pinned_as(Tamper::OwnPatch(body(1, garbage))).await;
    match &err {
        PinError::ChainRefused { url, source } => {
            assert_eq!(url, URL);
            assert!(
                matches!(
                    &**source,
                    // A coz that is no coz is refused when the entry is
                    // decoded, a commit the core rejects when replayed.
                    PeerFailure::Entry { .. }
                        | PeerFailure::Malformed { .. }
                        | PeerFailure::Replay { .. }
                ),
                "{source:?}"
            );
        },
        other => panic!("expected ChainRefused, got {other:?}"),
    }
}
