//! SPEC 17.2 Option B at a relying party: a login signed with the
//! signer's current `now` and no challenge, decided by a freshness window
//! (`login::in_window`) and a replay cache that expires by the same window.
//! Challenge-response stays the default (nrd, D7: "I think the more secure
//! option should be the default.").
//!
//! Node K3, `RelyingParty` Option B. These pull through `PullPeer` like the
//! rest of the suite does; they port with it to whatever replaces it.

mod common;

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use common::{Chain, Kp, kp};
use cyphr_net::login::{self, LoginRequest, SoftwareIssuer, TIMESTAMP_WINDOW_SECS};
use cyphr_net::{
    Anchor, ChannelBinding, ConnectError, Connector, PullPeer, Refusal, RelyingParty, Request,
    RpConfig,
};
use serde_json::json;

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

/// A peer serving the principal's genesis commit as its whole chain.
struct Mirror {
    id: String,
    entry: serde_json::Value,
}

impl Mirror {
    fn of(chain: &Chain<'_>) -> Self {
        let id = chain
            .principal
            .commits()
            .last()
            .expect("genesis")
            .tr()
            .0
            .tagged_first()
            .expect("commit id")
            .to_string();
        Self {
            id,
            entry: common::entry_bundle(0, &chain.genesis_commit),
        }
    }
}

impl Connector for Mirror {
    fn channel_binding(&self) -> Option<&ChannelBinding> {
        None
    }

    async fn exchange(&self, request: &Request) -> Result<Vec<u8>, ConnectError> {
        let path = request.target.split('?').next().unwrap_or_default();
        let payload = match path {
            "/branches" => json!({ "branches": [{
                "tip": self.id, "pre": null, "sequence": 0, "canonical": true,
            }] }),
            "/patch" => json!({ "entries": [self.entry] }),
            "/evidence" => json!({ "items": [] }),
            "/revoked" => json!({ "revoked": [] }),
            other => return Err(ConnectError::Unreachable(format!("no route {other}"))),
        };
        Ok(serde_json::to_vec(
            &json!({ "v": 1, "payload": payload, "statement": { "kind": "unsigned" } }),
        )
        .expect("json"))
    }
}

/// A relying party for `g`'s principal with a current view.
async fn current(g: &Kp) -> RelyingParty {
    let chain = Chain::new(g).await;
    let mirror = Mirror::of(&chain);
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
    rp
}

/// A timestamp login: signed by `by` at `now`, naming no challenge.
async fn timestamp_login(by: &Kp, audience: &str, now: i64) -> LoginRequest {
    login::sign_request(&by.signer(), audience, &by.pg(), now, None, None)
        .await
        .expect("login signs")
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
    let g = kp();
    let mut rp = current(&g).await;
    let w = TIMESTAMP_WINDOW_SECS;
    for skew in [-3_600, -w - 1, -w, -1, 0, 1, w - 1, w, w + 1, 3_600] {
        let request = timestamp_login(&g, AUDIENCE, clock() + skew).await;
        let outcome = rp.sign_in(&request);
        assert_eq!(
            outcome.is_ok(),
            skew.abs() <= w,
            "skew {skew}s against a window of {w}s: {outcome:?}"
        );
    }
    for far in [i64::MIN, i64::MAX] {
        let request = timestamp_login(&g, AUDIENCE, far).await;
        assert!(rp.sign_in(&request).is_err(), "now = {far}");
    }

    let wrong_audience = timestamp_login(&g, "other.example", clock()).await;
    assert_eq!(
        rp.sign_in(&wrong_audience),
        Err(Refusal::AudienceMismatch)
    );
    let stranger = kp();
    let mut impostor = timestamp_login(&stranger, AUDIENCE, clock()).await;
    impostor.coz.pay["pg"] = g.pg().to_string().into();
    assert!(rp.sign_in(&impostor).is_err(), "a key the chain lacks");
}

/// Claim: a timestamp login is single use while it is fresh. The replayed
/// request is refused inside the window, and still refused once the window
/// has passed (its `now` is stale by then); a fresh request signs in.
///
/// Turns red if the first login is refused, the same signed bytes sign in
/// twice, or a replay is accepted after the clock moves on.
#[tokio::test]
async fn a_timestamp_login_cannot_be_replayed() {
    let _clock = CLOCK_USERS.lock().await;
    CLOCK.store(T0 + 100, Ordering::SeqCst);
    let g = kp();
    let mut rp = current(&g).await;
    let request = timestamp_login(&g, AUDIENCE, clock()).await;
    rp.sign_in(&request).expect("the first login signs in");
    assert!(rp.sign_in(&request).is_err(), "replayed at once");

    CLOCK.store(T0 + 100 + 30, Ordering::SeqCst);
    assert!(rp.sign_in(&request).is_err(), "replayed inside the window");

    CLOCK.store(T0 + 100 + TIMESTAMP_WINDOW_SECS + 1, Ordering::SeqCst);
    assert!(rp.sign_in(&request).is_err(), "replayed past the window");

    let fresh = timestamp_login(&g, AUDIENCE, clock()).await;
    rp.sign_in(&fresh).expect("a fresh login signs in");
}
