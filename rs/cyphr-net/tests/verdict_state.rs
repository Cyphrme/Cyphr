//! Every piece of state a `cyphr-net` verdict depends on is read from, and
//! written to, the node's store before it is used: pinned positions, key
//! cutoffs (naked revokes) and accepted resync proofs. nrd: "Memory is
//! wildly inappropriate for production storage, but it's fine for a read
//! cache." A restart must not change a verdict, and a revoke the node has
//! learned must stop the key on the gossip path, not only for the record's
//! own keys.
//!
//! The shapes: `VerifierStore::{cutoff(&Thumbprint) -> Option<Cutoff>,
//! note_death(&Thumbprint, Cutoff) -> Result<(), PinError>` (earliest
//! kept)`, accepted(&PrincipalGenesis) -> Vec<Resync>,
//! accept(&PrincipalGenesis, &Resync)}` and the async `Record::asserted(pops,
//! lines, branch_prs, &store) -> Result<Asserted, PinError>`, which reads
//! the signer's cutoff and writes the proofs it accepts there. A peer key
//! whose revoke is noted is `NotSignedByIt` at the pin and `KeyRevoked` for
//! a head.

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use common::{Chain, GenesisMirror, Kp, naked_revoke, sign_as, subject};
use cyphr::revoke::Cutoff;
use cyphr_net::gossip::{PeerAddr, PinError, PinnedPeer, VerifierStore, pin};
use cyphr_net::{
    Anchor, ChannelBinding, ConnectError, Connector, PeerFailure, PeerStanding, Record, Request,
    peer_heads, pull, verify_patch_body,
};
use gossip::{CLOCK_AT, Host, MemPins, Rig, fixed_clock, rig_clock};
use serde_json::json;

const T0: i64 = 1_700_000_000;
const URL: &str = "https://p.example";

/// The roots the proofs judged to speak assert.
fn roots(judged: &cyphr_net::Asserted) -> Vec<String> {
    judged
        .proofs
        .iter()
        .map(|proof| proof.asserted().pr.to_string())
        .collect()
}

fn addr() -> PeerAddr {
    PeerAddr(URL.to_owned())
}

/// A host whose signing key is `d`, a key of its principal.
async fn host_signed_by_d() -> (Host, Kp) {
    let (g, d) = (Kp::generate(), Kp::generate());
    let mut chain = Chain::new(&g).await;
    let add = chain.commit(&d, T0 + 100).await;
    let mut host = Host::new(&g, chain.patch(&[add]));
    host.signer = d.clone();
    host.tip_signer = d.clone();
    (host, d)
}

/// Claim: a peer key whose naked revoke the node has noted no longer pins:
/// the same host, signing with the same key, pins before the revoke is
/// noted (the control) and is `NotSignedByIt` after, and records nothing.
///
/// Turns red if the cutoff is not read for the signer.
#[tokio::test]
async fn a_peer_key_with_a_noted_revoke_does_not_pin() {
    let (host, d) = host_signed_by_d().await;
    let control = MemPins::default();
    pin(&addr(), &host, &control, fixed_clock)
        .await
        .map(drop)
        .expect("control: before the revoke is noted the key pins");

    let store = MemPins::default();
    store
        .note_death(&d.tmb, Cutoff(CLOCK_AT - 10), &[])
        .await
        .expect("noted");
    let err = pin(&addr(), &host, &store, fixed_clock)
        .await
        .map(drop)
        .expect_err("a revoked key signs nothing");
    assert!(
        matches!(&err, PinError::NotSignedByIt { url, .. } if url == URL),
        "{err:?}"
    );
    assert!(store.pg_of(URL).is_none(), "nothing was pinned on its word");
}

/// Claim: nor does it sign heads: a peer pinned under another key whose
/// head is signed by a key with a noted revoke is `KeyRevoked`.
///
/// Turns red if heads are read without asking the store for the cutoff.
#[tokio::test]
async fn a_peer_key_with_a_noted_revoke_signs_no_heads() {
    let (mut host, d) = host_signed_by_d().await;
    host.signer = host.genesis.clone();
    let store = MemPins::default();
    let peer = pin(&addr(), &host, &store, fixed_clock)
        .await
        .expect("pins by g");
    let (about, _) = subject();
    let ask = || async {
        peer_heads(
            &PinnedPeer {
                peer: &peer,
                connector: &host,
            },
            &about,
            &store,
            fixed_clock,
        )
        .await
        .map(drop)
    };
    ask()
        .await
        .expect("control: before the revoke is noted the head is read");

    store
        .note_death(&d.tmb, Cutoff(CLOCK_AT - 10), &[])
        .await
        .expect("noted");
    let failure = ask().await.expect_err("a revoked key signs no head");
    assert!(
        matches!(failure, PeerFailure::KeyRevoked { .. }),
        "{failure:?}"
    );
}

/// A carrier that also serves a naked revoke at `/revoked`.
struct Revoking<'a, C> {
    inner: &'a C,
    revoke: serde_json::Value,
}

impl<C: Connector + Sync> Connector for Revoking<'_, C> {
    fn channel_binding(&self) -> Option<&ChannelBinding> {
        None
    }

    async fn exchange(&self, request: &Request) -> Result<Vec<u8>, ConnectError> {
        if request.target.starts_with("/revoked") {
            return Ok(serde_json::to_vec(&json!({
                "v": 1,
                "payload": { "revoked": [self.revoke] },
                "statement": { "kind": "unsigned" },
            }))
            .expect("json"));
        }
        self.inner.exchange(request).await
    }
}

/// Claim: a pull asks peers for the naked revokes of the pinned peers' keys
/// as it does for the record's: the peer's own published revoke is noted in
/// the store at the verifier's clock, and the next pull refuses the peer.
///
/// Turns red if only the record's keys are asked about, so a peer key's
/// revoke is never read.
#[tokio::test]
async fn a_pull_learns_a_peer_keys_published_revoke() {
    let g = Kp::generate();
    let chain = Chain::new(&g).await;
    let inner = GenesisMirror::of(&chain);
    let rig = Rig::new(URL, &inner).await;
    let peer_key = rig.front.signer().clone();
    let front = Revoking {
        inner: &rig.front,
        revoke: naked_revoke(&peer_key, 1_700_000_100),
    };
    let peers = [PinnedPeer {
        peer: &rig.peer,
        connector: &front,
    }];
    let mut record =
        Record::new(&g.pg(), Anchor::GenesisKey(g.key().with_first_seen(T0))).with_clock(rig_clock);

    pull(&mut record, &peers, &rig.pins).await;
    assert_eq!(
        rig.pins.cutoff(&peer_key.tmb).await.expect("reads"),
        Some(Cutoff(rig_clock())),
        "the peer key's cutoff is the verifier's clock at the revoke"
    );
    let again = pull(&mut record, &peers, &rig.pins).await;
    assert!(
        matches!(
            &again.peers[0].standing,
            PeerStanding::Failed(PeerFailure::KeyRevoked { .. })
        ),
        "{:?}",
        again.peers[0].standing
    );
}

const CUTOFF: i64 = T0 + 1_000;

fn clock() -> i64 {
    CUTOFF
}

fn proof(by: &Kp, naming: &str, now: i64) -> Box<serde_json::value::RawValue> {
    let signed = sign_as(
        by,
        json!({
            "alg": by.alg.as_str(),
            "id": naming,
            "now": now,
            "tmb": by.tmb.to_b64(),
            "typ": "cyphr.me/cyphr/resync/create",
        }),
    );
    serde_json::value::to_raw_value(&signed).expect("a raw proof")
}

/// A fresh record over the chain, as a restarted process builds one.
async fn record_over(chain: &Chain<'_>, g: &Kp, blobs: &[Vec<String>]) -> Record {
    let body = chain.patch(blobs);
    let patch = verify_patch_body(&body, &g.pg(), None).expect("the patch verifies");
    Record::from_entries(
        &g.pg(),
        Anchor::GenesisKey(g.key().with_first_seen(T0)),
        clock,
        &patch.entries,
        &patch.actions,
    )
    .await
    .expect("the chain replays")
}

/// Claim: a proof accepted before a revoke of its signer was noted is still
/// accepted after a restart, when the process rebuilds its record and notes
/// the revoke first; a proof first received after the revoke is refused,
/// and junk is not kept. Two verifiers differing only in uptime agree.
///
/// Turns red if acceptance lives in the record's memory, so the restart
/// refuses what the node had accepted.
#[tokio::test]
async fn an_accepted_proof_survives_a_restart() {
    let (g, k1, k2) = (Kp::generate(), Kp::generate(), Kp::generate());
    let mut chain = Chain::new(&g).await;
    let one = chain.commit(&k1, T0 + 100).await;
    let pr_one = chain.principal.pr_tagged().expect("pr");
    let two = chain.commit(&k2, T0 + 200).await;
    let pr_two = chain.principal.pr_tagged().expect("pr");
    let blobs = [one, two];
    let pg = g.pg();

    let before = MemPins::default();
    let first = record_over(&chain, &g, &blobs).await;
    let earlier = proof(&k1, &pr_one, T0 + 150);
    let kept = vec![cyphr::fork::Asserted {
        pr: pr_one.parse().expect("a labelled root"),
        signer: k1.tmb.clone(),
    }];
    let asserted = first
        .asserted(std::slice::from_ref(&earlier), &[], &[], &before)
        .await
        .expect("a healthy store judges");
    assert_eq!(
        roots(&asserted),
        vec![pr_one.clone()],
        "accepted before the revoke"
    );
    assert_eq!(before.accepted(&pg).await.expect("reads"), kept);

    before
        .note_death(&k1.tmb, Cutoff(CUTOFF), &[])
        .await
        .expect("noted");
    let after = before.restarted();
    let restarted = record_over(&chain, &g, &blobs).await;
    let later = proof(&k1, &pr_two, T0 + 160);
    let junk = serde_json::value::to_raw_value(&json!({ "junk": 1 })).expect("raw");
    let asserted = restarted
        .asserted(&[earlier.clone(), later, junk], &[], &[], &after)
        .await
        .expect("a healthy store judges");
    assert_eq!(
        roots(&asserted),
        vec![pr_one],
        "the restarted node agrees with the one that never stopped; {pr_two} is refused"
    );
    assert_eq!(
        after.accepted(&pg).await.expect("reads"),
        kept,
        "only accepted proofs are kept"
    );
}
