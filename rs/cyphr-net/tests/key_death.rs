//! One answer to "may this key sign a message dated `now`": a verified
//! naked revoke stops a key for statements dated at or after its cutoff
//! and not before (`Cutoff::stops`, `cyphr::revoke`). The record's
//! `is_key_active` answers without a `now`: once any verified revoke is
//! held it reads the key as dead for every statement, so a relying party
//! refuses a login the one rule accepts.
//!
//! Node K3, "Revoke cutoff"; callers `relying_party.rs` (the sign-in
//! trust check) and the CLI's `network.rs`. The login is the challenge
//! flow's, whose `now` the relying party does not window, so the key's
//! status is the only thing that varies. These pull through `PullPeer`
//! like the rest of the suite and port with it.

mod common;

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use common::{Chain, GenesisMirror, Kp, kp, naked_revoke, sign_as};
use cyphr::revoke::Cutoff;
use cyphr_net::login::{self, LoginRequest, SoftwareIssuer};
use cyphr_net::{Anchor, PullPeer, RelyingParty, RpConfig};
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

/// The challenge-flow login by `by`, dated `now`.
fn login_at(by: &Kp, challenge: &coz::CozJson, now: i64) -> LoginRequest {
    let pay = json!({
        "alg": by.kp.alg.name(),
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

/// Claim: for a key with a verified naked revoke accepted at `CUTOFF`, a
/// login dated `x` signs in exactly when `Cutoff(CUTOFF).stops(Some(x))`
/// is false, over dates either side of the cutoff and after it.
///
/// Turns red if a login dated before the cutoff is refused because a
/// revoke is held (the record's no-`now` answer), or one at or after it is
/// accepted.
#[tokio::test]
async fn a_revoked_key_signs_exactly_what_the_cutoff_leaves() {
    let g = kp();
    let chain = Chain::new(&g).await;
    let mut mirror = GenesisMirror::of(&chain);
    mirror.revoked = vec![naked_revoke(&g, T0 + 10)];

    CLOCK.store(CUTOFF, Ordering::SeqCst);
    let mut rp = RelyingParty::new(
        &g.pg(),
        Anchor::GenesisKey(g.domain_key(T0)),
        config(),
        clock,
    );
    rp.refresh(&[PullPeer {
        name: "p1",
        connector: &mirror,
    }])
    .await;
    assert_eq!(
        rp.record().dead_keys().collect::<Vec<_>>(),
        vec![(g.tmb.to_b64().as_str(), CUTOFF)],
        "the revoke was accepted at the relying party's clock"
    );

    CLOCK.store(CUTOFF + 30, Ordering::SeqCst);
    let cutoff = Cutoff(CUTOFF);
    for x in [CUTOFF - 100, CUTOFF - 1, CUTOFF, CUTOFF + 1, CUTOFF + 30] {
        let challenge = rp.challenge().expect("challenge");
        let outcome = rp.sign_in(&login_at(&g, &challenge, x));
        assert_eq!(
            outcome.is_ok(),
            !cutoff.stops(Some(x)),
            "a login dated {x} against cutoff {CUTOFF}: {outcome:?}"
        );
    }
}
