//! A login a relying party signed in is spent for good: the record of
//! what was spent is kept in the store the party is handed, not in its
//! process, so a restart does not let the same signed login in again.

mod common;
#[path = "common/fork_mirror.rs"]
mod fork_mirror;
#[path = "common/gossip.rs"]
mod gossip;

use common::*;
use cyphr_net::{Refusal, login};
use fork_mirror::*;
use gossip::MemPins;

/// Claim: a challenge-free login that signed in is refused as `Replayed`
/// by a relying party rebuilt over the same store.
///
/// Turns red if the spent logins live in the relying party's fields, so a
/// restart forgets them.
#[tokio::test]
#[ignore = "RED(spent-login-survives-restart): a rebuilt relying party over the same store holds \
            no spent logins and signs the same login in again"]
async fn a_spent_login_is_refused_after_a_restart() {
    let (g, device) = (kp(), kp());
    let pg = g.pg();
    let mirror = Mirror::of(grown(&g, &[(&device, T0 + 50)]).await);
    set_clock(T0 + 100);
    let store = MemPins::default();
    let rig = peer("p1", &mirror, restart_clock).await;

    let mut rp = new_party(&pg, &g);
    rp.refresh(&[rig.as_peer()], &store).await;
    let request = login::sign_request(&device.signer(), AUDIENCE, &pg, restart_clock(), None, None)
        .await
        .expect("login signs");
    rp.sign_in(&request).expect("the first login signs in");
    drop(rp);

    let mut restarted = new_party(&pg, &g);
    restarted
        .refresh(&[rig.as_peer()], &store.restarted())
        .await;
    assert_eq!(
        restarted.sign_in(&request),
        Err(Refusal::Replayed),
        "a login spent before the restart signs in again"
    );
}

/// Claim: a challenge that signed a login in is refused as invalid by a
/// relying party rebuilt over the same store with the same site key (the
/// challenge verifies, so only the spent record can refuse it).
///
/// Turns red if the redeemed challenges live in the relying party's
/// fields, so a restart forgets them.
#[tokio::test]
#[ignore = "RED(spent-challenge-survives-restart): a rebuilt relying party over the same store \
            holds no redeemed challenges and redeems the same challenge again"]
async fn a_redeemed_challenge_is_refused_after_a_restart() {
    let (g, device) = (kp(), kp());
    let pg = g.pg();
    let mirror = Mirror::of(grown(&g, &[(&device, T0 + 50)]).await);
    set_clock(T0 + 100);
    let store = MemPins::default();
    let rig = peer("p1", &mirror, restart_clock).await;
    let site = config();

    let mut rp = party_with(&pg, &g, site.clone());
    rp.refresh(&[rig.as_peer()], &store).await;
    let c = rp.challenge().expect("challenge");
    let request = login(&device, &pg, &c);
    rp.sign_in(&request).expect("the first login signs in");
    drop(rp);

    let mut restarted = party_with(&pg, &g, site);
    restarted
        .refresh(&[rig.as_peer()], &store.restarted())
        .await;
    assert_eq!(
        restarted.sign_in(&request),
        Err(Refusal::ChallengeInvalid),
        "a challenge redeemed before the restart redeems again"
    );
}
