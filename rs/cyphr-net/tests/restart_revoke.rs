//! A key's death survives a restart: a login by a key whose naked revoke
//! the node's store holds is `KeyNotActive` after the process restarts over
//! the same store, with no peer serving the revoke again. The relying
//! party's key check reads the store, not the record's memory.
//!
//! Every verdict reads its state from the store. Two ways a revoke reaches the
//! store: a pull from a peer that serves it, and an imported exchange
//! bundle that carries it. `import_bundle` is assumed to take the store as
//! its last argument and to note the revokes it verifies there, at the
//! record's clock, as a pull does.

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use std::time::Duration;

use common::{Chain, GenesisMirror, Kp, naked_revoke, sign_as};
use cyphr::revoke::Cutoff;
use cyphr_net::gossip::VerifierStore;
use cyphr_net::login::{self, LoginRequest};
use cyphr_net::{
    Anchor, ExchangeBundle, Record, Refusal, RelyingParty, RpConfig, import_bundle,
    verify_patch_body,
};
use gossip::{MemPins, Rig, Signed, rig_clock};
use serde_json::json;

const T0: i64 = 1_700_000_000;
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
        pull_age_bound: Duration::from_secs(3_600),
        refresh_interval: Duration::from_secs(10),
        session_ttl: Duration::from_secs(900),
    }
}

fn login_by(by: &Kp, challenge: &coz::CozJson) -> LoginRequest {
    let pay = json!({
        "alg": by.alg.as_str(),
        "now": rig_clock(),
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

/// A relying party started afresh over `store`: it holds nothing in memory,
/// and refreshes from `mirror`, which serves no revoke.
async fn restarted_login(g: &Kp, mirror: &GenesisMirror, store: &MemPins) -> Result<(), Refusal> {
    let rig = Rig::over(
        "https://q.example",
        Signed::new(mirror).await,
        store.clone(),
    )
    .await;
    let mut rp = RelyingParty::new(
        &g.pg(),
        Anchor::GenesisKey(g.key().with_first_seen(T0)),
        config(),
        rig_clock,
        store.clone(),
    );
    rp.refresh(&[rig.as_peer()]).await;
    let challenge = rp.challenge().expect("challenge");
    rp.sign_in(&login_by(g, &challenge)).await.map(drop)
}

/// Claim: a cutoff the first process noted through a pull still refuses the
/// key after a restart over the same store, though no peer serves the revoke
/// again. The control: without the revoke, the restarted relying party signs
/// the same login in.
///
/// Turns red if the key check reads only the record's memory, so the
/// restarted node signs in a key it had learned was revoked.
#[tokio::test]
async fn a_revoke_learned_by_a_pull_refuses_the_key_after_a_restart() {
    let g = Kp::generate();
    let chain = Chain::new(&g).await;
    let plain = GenesisMirror::of(&chain);
    restarted_login(&g, &plain, &MemPins::default())
        .await
        .expect("control: with no revoke noted the login signs in");

    let mut revoking = GenesisMirror::of(&chain);
    revoking.revoked = vec![naked_revoke(&g, T0 + 10)];
    let store = MemPins::default();
    let rig = Rig::over(
        "https://p.example",
        Signed::new(&revoking).await,
        store.clone(),
    )
    .await;
    let mut first = RelyingParty::new(
        &g.pg(),
        Anchor::GenesisKey(g.key().with_first_seen(T0)),
        config(),
        rig_clock,
        store.clone(),
    );
    first.refresh(&[rig.as_peer()]).await;
    assert_eq!(
        store.cutoff(&g.tmb).await.expect("reads"),
        Some(Cutoff(rig_clock())),
        "the pull noted the cutoff in the store"
    );

    let after = store.restarted();
    assert_eq!(
        restarted_login(&g, &plain, &after).await,
        Err(Refusal::KeyNotActive)
    );
}

/// Claim: a naked revoke learned from an imported bundle is noted in the
/// store, at the record's clock, and still refuses the key after a restart.
///
/// Turns red if the import notes the revoke in memory only.
#[tokio::test]
async fn a_revoke_imported_from_a_bundle_refuses_the_key_after_a_restart() {
    let g = Kp::generate();
    let chain = Chain::new(&g).await;
    let body = chain.patch(&[]);
    let patch = verify_patch_body(&body, &g.pg(), None).expect("the patch verifies");
    let exporter = Record::from_entries(
        &g.pg(),
        Anchor::GenesisKey(g.key().with_first_seen(T0)),
        rig_clock,
        &patch.entries,
        &patch.actions,
    )
    .await
    .expect("the chain replays");
    let bundle = ExchangeBundle::export(
        &exporter,
        &[],
        vec![serde_json::value::to_raw_value(&naked_revoke(&g, T0 + 10)).expect("raw")],
    );

    let store = MemPins::default();
    let mut importer =
        Record::new(&g.pg(), Anchor::GenesisKey(g.key().with_first_seen(T0))).with_clock(rig_clock);
    let report = import_bundle(&mut importer, &bundle, &store)
        .await
        .expect("a healthy store imports");
    assert_eq!(report.revoked.len(), 1, "the bundle's revoke verified");
    assert_eq!(
        store.cutoff(&g.tmb).await.expect("reads"),
        Some(Cutoff(rig_clock())),
        "the import noted the cutoff in the store"
    );

    let plain = GenesisMirror::of(&chain);
    assert_eq!(
        restarted_login(&g, &plain, &store.restarted()).await,
        Err(Refusal::KeyNotActive)
    );
}
