//! SPEC 17.2 Option B at a relying party: a login signed with the
//! signer's current `now` and no challenge, decided by a freshness window
//! (`login::in_window`) alone: neither a relying party nor a server keeps a
//! record of one (SPEC 17.3).
//! Challenge-response stays the default (nrd: "I think the more secure
//! option should be the default.").
//!
//! The relying party pulls its view through
//! a pinned peer, as the rest of the suite does.

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use common::{Chain, GenesisMirror, Kp};
use cyphr_net::login::{self, LoginRequest, TIMESTAMP_WINDOW_SECS};
use cyphr_net::{Anchor, Refusal, RelyingParty, RpConfig};
use gossip::{MemPins, Rig};

const T0: i64 = 1_700_000_000;
const AUDIENCE: &str = "rp.example";

static CLOCK: AtomicI64 = AtomicI64::new(T0 + 100);
fn clock() -> i64 {
    CLOCK.load(Ordering::SeqCst)
}
/// The clock is one static, so the tests that move it run one at a time.
static CLOCK_USERS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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

/// A relying party for `g`'s principal with a current view.
async fn current(g: &Kp) -> RelyingParty<MemPins> {
    let chain = Chain::new(g).await;
    let mirror = GenesisMirror::of(&chain);
    let mut rp = RelyingParty::new(
        &g.pg(),
        Anchor::GenesisKey(g.key().with_first_seen(T0)),
        config(),
        clock,
        MemPins::default(),
    );
    let rig = Rig::new("p1", &mirror).await;
    // Never before the date the peer was pinned at.
    rig.front.date(clock().max(gossip::rig_clock()));
    rp.refresh(&[rig.as_peer()]).await;
    rp
}

/// A timestamp login: signed by `by` at `now`, naming no challenge.
async fn timestamp_login(by: &Kp, audience: &str, now: i64) -> LoginRequest {
    login::sign_request(&by.signer(), audience, &by.pg(), now, None, None)
        .await
        .expect("login signs")
}

/// A timestamp login whose `now` is out of any range the draft API signs
/// (a pay coz itself refuses), signed anyway: what a hostile client puts in
/// front of the verifier.
async fn timestamp_login_at_any_now(by: &Kp, audience: &str, now: i64) -> LoginRequest {
    let mut request = timestamp_login(by, audience, clock()).await;
    request.coz.pay["now"] = now.into();
    let pay = serde_json::to_vec(&request.coz.pay).expect("pay");
    let (sig, _) = test_fixtures::sign_unchecked(&by.alg, by.prv(), &pay).expect("signs");
    request.coz.sig = sig;
    request
}

/// Claim: a timestamp login signs in exactly when its `now` is within the
/// window of the relying party's clock, in either direction, and the edge
/// is inclusive (`TIMESTAMP_WINDOW_SECS`). A login for another audience or
/// by a key the chain does not hold is refused whatever its time.
///
/// Turns red if a timestamp login is refused for want of a challenge, the
/// window is off by one at either edge, a far-future or far-past `now` is
/// accepted, or an unknown key or another audience signs in.
#[tokio::test]
async fn a_timestamp_login_signs_in_exactly_within_the_window() {
    let _clock = CLOCK_USERS.lock().await;
    CLOCK.store(T0 + 100, Ordering::SeqCst);
    let g = Kp::generate();
    let mut rp = current(&g).await;
    let w = TIMESTAMP_WINDOW_SECS;
    for skew in [-3_600, -w - 1, -w, -1, 0, 1, w - 1, w, w + 1, 3_600] {
        let request = timestamp_login(&g, AUDIENCE, clock() + skew).await;
        let outcome = rp.sign_in(&request).await;
        assert_eq!(
            outcome.is_ok(),
            skew.abs() <= w,
            "skew {skew}s against a window of {w}s: {outcome:?}"
        );
    }
    for far in [i64::MIN, i64::MAX] {
        let request = timestamp_login_at_any_now(&g, AUDIENCE, far).await;
        assert!(rp.sign_in(&request).await.is_err(), "now = {far}");
    }

    let wrong_audience = timestamp_login(&g, "other.example", clock()).await;
    assert_eq!(
        rp.sign_in(&wrong_audience).await,
        Err(Refusal::AudienceMismatch)
    );
    // A stranger's key signs a login that claims `g`'s principal: signed
    // over that claim, so the refusal is the key the chain lacks, not a
    // signature that no longer matches.
    let stranger = Kp::generate();
    let mut impostor = timestamp_login(&stranger, AUDIENCE, clock()).await;
    impostor.coz.pay["pg"] = g.pg().to_string().into();
    let pay = serde_json::to_vec(&impostor.coz.pay).expect("pay");
    let (sig, _) =
        test_fixtures::sign_unchecked(&stranger.alg, stranger.prv(), &pay).expect("signs");
    impostor.coz.sig = sig;
    assert_eq!(
        rp.sign_in(&impostor).await,
        Err(Refusal::KeyNotActive),
        "a key the chain lacks"
    );
}

/// Claim: a timestamp login is refused once its window has passed, and a
/// fresh one signs in. The window is the only protection against replay
/// (SPEC 17.3), so the same signed bytes inside it are not refused.
///
/// Turns red if a login signs in past its window, or the first is refused.
#[tokio::test]
async fn a_timestamp_login_is_refused_past_its_window() {
    let _clock = CLOCK_USERS.lock().await;
    CLOCK.store(T0 + 100, Ordering::SeqCst);
    let g = Kp::generate();
    let mut rp = current(&g).await;
    let request = timestamp_login(&g, AUDIENCE, clock()).await;
    rp.sign_in(&request)
        .await
        .expect("the first login signs in");

    CLOCK.store(T0 + 100 + TIMESTAMP_WINDOW_SECS + 1, Ordering::SeqCst);
    assert_eq!(
        rp.sign_in(&request).await,
        Err(Refusal::OutsideWindow),
        "refused past the window"
    );

    let fresh = timestamp_login(&g, AUDIENCE, clock()).await;
    rp.sign_in(&fresh).await.expect("a fresh login signs in");
}
