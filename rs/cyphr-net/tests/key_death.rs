//! A relying party decides a login by its own clock, not the login's
//! signed `now`: once a verified naked revoke of a key is held, every
//! login by that key is refused. A green guard over the record's
//! no-`now` key check that the revoke-cutoff work must not loosen.
//!
//! The login is the challenge flow's, whose `now` the relying party does
//! not window. These pull through a pinned
//! peer like the rest of the suite.

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use common::{Chain, GenesisMirror, Kp, naked_revoke, sign_as};
use cyphr_net::login::{self, LoginRequest};
use cyphr_net::{Anchor, Refusal, RelyingParty, RpConfig};
use gossip::{MemPins, Rig};
use serde_json::json;

const T0: i64 = 1_700_000_000;
const AUDIENCE: &str = "rp.example";
/// The relying party's clock when it accepts the revoke: the cutoff.
const CUTOFF: i64 = T0 + 1_000;

static CLOCK: AtomicI64 = AtomicI64::new(CUTOFF);
fn clock() -> i64 {
    CLOCK.load(Ordering::SeqCst)
}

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
        pull_age_bound: Duration::from_secs(3_600),
        refresh_interval: Duration::from_secs(10),
        session_ttl: Duration::from_secs(900),
    }
}

/// The challenge-flow login by `by`, dated `now`.
fn login_at(by: &Kp, challenge: &coz::CozJson, now: i64) -> LoginRequest {
    let pay = json!({
        "alg": by.alg.as_str(),
        "now": now,
        "tmb": by.tmb.to_b64(),
        "typ": format!("{AUDIENCE}{}", login::REQUEST_TYP_SUFFIX),
        "pg": by.pg().to_string(),
        "challenge": challenge.pay["nonce"],
    });
    LoginRequest {
        coz: serde_json::from_value(sign_as(by, pay)).expect("coz json"),
        challenge: Some(challenge.clone()),
    }
}

/// Claim: a relying party judges a login at its own clock when it
/// arrives, never at the login's signed `now` (SPEC 6.4 "further use of
/// the revoked key must be rejected"; 17.2 "an active key"; 15.9
/// backdating). Before the revoke is held a login signs in; once it is
/// held every login by the key is `KeyNotActive`, whatever its date, before
/// the cutoff or after.
///
/// Turns red if a held revoke lets a backdated login sign in, or the
/// revoke is not what ends the key's logins.
#[tokio::test]
async fn once_a_revoke_is_held_every_login_by_the_key_is_refused() {
    let g = Kp::generate();
    let chain = Chain::new(&g).await;
    let mut mirror = GenesisMirror::of(&chain);

    CLOCK.store(CUTOFF, Ordering::SeqCst);
    let mut rp = RelyingParty::new(
        &g.pg(),
        Anchor::GenesisKey(g.key().with_first_seen(T0)),
        config(),
        clock,
        MemPins::default(),
    );
    {
        let rig = Rig::new("p1", &mirror).await;
        rig.front.date(clock());
        rp.refresh(&[rig.as_peer()]).await;
    }
    let challenge = rp.challenge().expect("challenge");
    rp.sign_in(&login_at(&g, &challenge, CUTOFF - 1))
        .await
        .expect("control: before any revoke is held, the login signs in");

    mirror.revoked = vec![naked_revoke(&g, T0 + 10)];
    let rig = Rig::new("p1", &mirror).await;
    rig.front.date(clock());
    rp.refresh(&[rig.as_peer()]).await;
    assert_eq!(
        rp.record()
            .dead_keys()
            .map(|(tmb, cutoff)| (tmb.to_b64(), cutoff.0))
            .collect::<Vec<_>>(),
        vec![(g.tmb.to_b64(), CUTOFF)],
        "the revoke was accepted at the relying party's clock"
    );

    CLOCK.store(CUTOFF + 30, Ordering::SeqCst);
    for x in [CUTOFF - 100, CUTOFF - 1, CUTOFF, CUTOFF + 1, CUTOFF + 30] {
        let challenge = rp.challenge().expect("challenge");
        assert_eq!(
            rp.sign_in(&login_at(&g, &challenge, x)).await,
            Err(Refusal::KeyNotActive),
            "a login dated {x}"
        );
    }
}
