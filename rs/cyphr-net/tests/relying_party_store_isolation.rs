//! A fork one principal's relying party proved never reaches another
//! principal that shares its store: a server holds many principals in one
//! engine, and a fork proof kept without its principal would refuse them
//! all.

mod common;
#[path = "common/fork_mirror.rs"]
mod fork_mirror;
#[path = "common/gossip.rs"]
mod gossip;

use common::*;
use fork_mirror::*;
use gossip::MemPins;

/// Regression pin, green today (nothing is stored yet), for the store that
/// keeps fork evidence: a fork proved for one principal does not make a
/// second principal over the same store refuse sign-in, before or after a
/// restart. Turns red if evidence is keyed without its principal, or read
/// whole for any principal.
#[tokio::test]
async fn a_fork_of_one_principal_does_not_refuse_another() {
    let (g1, device1, rival_key) = (Kp::generate(), Kp::generate(), Kp::generate());
    let (g2, device2) = (Kp::generate(), Kp::generate());
    let (pg1, pg2) = (g1.pg(), g2.pg());
    let honest1 = Mirror::of(grown(&g1, &[(&device1, T0 + 50)]).await);
    let rival1 = Mirror::of(grown(&g1, &[(&rival_key, T0 + 60)]).await);
    let honest2 = Mirror::of(grown(&g2, &[(&device2, T0 + 50)]).await);
    set_clock(T0 + 100);

    let store = MemPins::default();
    let (h1, r1) = (
        peer("honest-1", &honest1, restart_clock).await,
        peer("rival-1", &rival1, restart_clock).await,
    );
    let mut first = new_party(&pg1, &g1, store.clone());
    let report = first.refresh(&[h1.as_peer(), r1.as_peer()]).await;
    assert!(
        !report.forks.is_empty(),
        "the first principal's fork is proved"
    );

    let h2 = peer("honest-2", &honest2, restart_clock).await;
    for (round, store) in [
        ("same process", store.clone()),
        ("after restart", store.restarted()),
    ] {
        let mut second = new_party(&pg2, &g2, store.clone());
        second.refresh(&[h2.as_peer()]).await;
        let c = second.challenge().expect("challenge");
        assert!(
            second.sign_in(&login(&device2, &pg2, &c)).await.is_ok(),
            "{round}: the clean principal signs in beside a forked one"
        );
    }
}
