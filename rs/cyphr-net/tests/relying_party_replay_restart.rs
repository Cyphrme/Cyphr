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
    let (g, device) = (kp(), kp());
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
