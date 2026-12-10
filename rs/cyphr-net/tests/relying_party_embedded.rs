//! A relying party pinned to principal A signs a login in by a key an
//! embedded principal holds (SPEC 10.3, 17.2): A embeds B (keys `bob` and
//! `carol`) in its Key Tree, B authorizes `carol` for A, and the relying
//! party starts from nothing but A's genesis key and its peers.

mod common;
#[path = "common/embedded.rs"]
mod embedded;
#[path = "common/gossip.rs"]
mod gossip;

use std::time::Duration;

use common::*;
use cyphr_net::login::{self, LoginRequest};
use cyphr_net::{Anchor, Refusal, RelyingParty, RpConfig};
use embedded::*;
use gossip::MemPins;
use serde_json::json;

const AUDIENCE: &str = "rp.example";

fn config() -> RpConfig {
    let site = coz::Alg::Ed25519.generate_keypair();
    RpConfig {
        audience: AUDIENCE.to_owned(),
        issuer: std::sync::Arc::new(cyphr::signer::SoftwareSigner::new(
            site.alg.name(),
            &site.prv_bytes,
            &site.pub_bytes,
            &site.thumbprint,
        )),
        pull_age_bound: Duration::from_secs(30),
        refresh_interval: Duration::from_secs(10),
        session_ttl: Duration::from_secs(login::DEFAULT_SESSION_TTL_SECS.unsigned_abs()),
    }
}

/// A login signed by `by`, answering `challenge`, dated at the relying
/// party's clock.
fn login_by(by: &Kp, pg: &cyphr::PrincipalGenesis, challenge: &coz::CozJson) -> LoginRequest {
    let pay = json!({
        "alg": by.alg.as_str(),
        "now": clock(),
        "tmb": by.tmb.to_b64(),
        "typ": format!("{AUDIENCE}{}", login::REQUEST_TYP_SUFFIX),
        "pg": pg.to_string(),
        "challenge": challenge.pay["nonce"],
    });
    LoginRequest {
        coz: serde_json::from_value(sign_as(by, pay)).expect("coz json"),
        challenge: Some(challenge.clone()),
    }
}

/// A relying party pinned at `alice`'s genesis key, refreshed from `peers`.
async fn refreshed(
    peers: &[Peer],
    a_pg: &cyphr::PrincipalGenesis,
    alice: &Kp,
) -> RelyingParty<MemPins> {
    let pins = MemPins::default();
    let mut rp = RelyingParty::new(
        a_pg,
        Anchor::GenesisKey(alice.key().with_first_seen(T0)),
        config(),
        clock,
        pins.clone(),
    );
    let rigs = rigs(peers, &pins).await;
    let pinned: Vec<_> = rigs.iter().map(gossip::Rig::as_peer).collect();
    rp.refresh(&pinned).await;
    rp
}

async fn sign_in_by(
    rp: &mut RelyingParty<MemPins>,
    by: &Kp,
    pg: &cyphr::PrincipalGenesis,
) -> Result<coz::Thumbprint, Refusal> {
    let challenge = rp.challenge().expect("challenge");
    rp.sign_in(&login_by(by, pg, &challenge))
        .await
        .map(|s| s.key)
}

/// A: genesis, then `member` embedded, then `frank` added by `alice`.
async fn a_with_own_key(
    alice: &Kp,
    frank: &Kp,
    member: &str,
) -> (embedded::Line, cyphr::PrincipalGenesis) {
    let (mut a, mut line, pg) = a_embedding(alice, member).await;
    add_key(&mut a, &mut line, alice, frank, T0 + 2)
        .await
        .expect("A adds frank");
    (line, pg)
}

/// Claim (SPEC 10.3, 17.2): a login signed by `carol`, a key B authorizes
/// for A, signs in to a relying party pinned at A's genesis key, which
/// replayed A and followed B from its peers; it names the key that signed.
///
/// Turns red if: the relying party decides from A's own key set alone, so
/// `carol` is not in it (`KeyNotActive` or `InvalidSignature`).
/// End-to-end scenario: yes.
#[tokio::test]
async fn a_key_the_embedded_principal_authorizes_signs_in() {
    let (alice, bob, carol, frank) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let b = b_of(&bob, &carol).await;
    let (line, a_pg) = a_with_own_key(&alice, &frank, &b.genesis_pr()).await;
    let peers = [Peer::serving(&[(&a_pg, &line), (&b.pg, &b.line)])];

    let mut rp = refreshed(&peers, &a_pg, &alice).await;
    assert_eq!(
        sign_in_by(&mut rp, &carol, &a_pg).await,
        Ok(carol.tmb.clone())
    );
}

/// Pin (SPEC 17.2): a login by a key A itself holds still signs in, with B
/// served beside A. It turns red if embedding changes how an own key is
/// judged.
#[tokio::test]
async fn an_own_key_still_signs_in_beside_an_embedded_principal() {
    let (alice, bob, carol, frank) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let b = b_of(&bob, &carol).await;
    let (line, a_pg) = a_with_own_key(&alice, &frank, &b.genesis_pr()).await;
    let peers = [Peer::serving(&[(&a_pg, &line), (&b.pg, &b.line)])];

    let mut rp = refreshed(&peers, &a_pg, &alice).await;
    assert_eq!(
        sign_in_by(&mut rp, &frank, &a_pg).await,
        Ok(frank.tmb.clone())
    );
}

/// Pin (SPEC 10.5, 17.2): a login by `carol` after B removed her is
/// refused as a key that is not active. It turns red if a followed B that
/// has removed a key still lets it sign in.
#[tokio::test]
async fn a_key_the_embedded_principal_removed_does_not_sign_in() {
    let (alice, bob, carol, frank) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let mut b = b_of(&bob, &carol).await;
    b.remove(&carol, &bob, T0 + 15).await;
    let (line, a_pg) = a_with_own_key(&alice, &frank, &b.genesis_pr()).await;
    let peers = [Peer::serving(&[(&a_pg, &line), (&b.pg, &b.line)])];

    let mut rp = refreshed(&peers, &a_pg, &alice).await;
    let result = sign_in_by(&mut rp, &carol, &a_pg).await;
    assert!(
        matches!(
            result,
            Err(Refusal::KeyNotActive | Refusal::InvalidSignature)
        ),
        "{result:?}"
    );
}
