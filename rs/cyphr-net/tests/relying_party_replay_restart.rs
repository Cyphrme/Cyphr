//! A challenge a relying party redeemed is spent for good: the record of
//! it is kept in the store the party is handed, not in its process, so a
//! restart does not let the same challenge sign a second login in.

mod common;
#[path = "common/fork_mirror.rs"]
mod fork_mirror;
#[path = "common/gossip.rs"]
mod gossip;

use common::*;
use cyphr_net::Refusal;
use fork_mirror::*;
use gossip::MemPins;

/// Claim: a challenge that signed a login in is refused as invalid by a
/// relying party rebuilt over the same store with the same site key (the
/// challenge verifies, so only the spent record can refuse it).
///
/// Turns red if the redeemed challenges live in the relying party's
/// fields, so a restart forgets them.
#[tokio::test]
async fn a_redeemed_challenge_is_refused_after_a_restart() {
    let (g, device) = (Kp::generate(), Kp::generate());
    let pg = g.pg();
    let mirror = Mirror::of(grown(&g, &[(&device, T0 + 50)]).await);
    set_clock(T0 + 100);
    let store = MemPins::default();
    let rig = peer("p1", &mirror, restart_clock).await;
    let site = config();

    let mut rp = party_with(&pg, &g, site.clone(), store.clone());
    rp.refresh(&[rig.as_peer()]).await;
    let c = rp.challenge().expect("challenge");
    let request = login(&device, &pg, &c);
    rp.sign_in(&request)
        .await
        .expect("the first login signs in");
    drop(rp);

    let mut restarted = party_with(&pg, &g, site, store.restarted());
    restarted.refresh(&[rig.as_peer()]).await;
    assert_eq!(
        restarted.sign_in(&request).await,
        Err(Refusal::ChallengeInvalid),
        "a challenge redeemed before the restart redeems again"
    );
}

/// Claim: resync proofs a peer serves that nothing verified are not kept in
/// the store, so a peer that serves a fresh set of junk proofs at every
/// restart cannot grow what the relying party reads back until it refuses
/// the principal for good.
///
/// Turns red if unverified proofs are kept: after enough restarts the store
/// holds more than the relying party reads back and sign-in is `Forked`.
#[tokio::test]
async fn junk_proofs_across_restarts_do_not_refuse_sign_in() {
    let (g, device, junker) = (Kp::generate(), Kp::generate(), Kp::generate());
    let pg = g.pg();
    set_clock(T0 + 100);

    let mut store = MemPins::default();
    for round in 0..3_i64 {
        let mut peer_state = Mirror::of(grown(&g, &[(&device, T0 + 50)]).await);
        peer_state.resyncs = (0..256)
            .map(|n| resync_by(&junker, "SHA-256:junk", T0 + 1_000 * (round + 1) + n))
            .collect();
        let rig = peer(&format!("junk-{round}"), &peer_state, restart_clock).await;
        let mut rp = new_party(&pg, &g, store.clone());
        rp.refresh(&[rig.as_peer()]).await;
        let c = rp.challenge().expect("challenge");
        assert!(
            rp.sign_in(&login(&device, &pg, &c)).await.is_ok(),
            "round {round}: junk proofs name no kept commit"
        );
        drop(rp);
        store = store.restarted();
    }
}
