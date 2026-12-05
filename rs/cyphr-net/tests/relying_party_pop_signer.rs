//! Who a resync proof can speak for at a fork a relying party sees: a key
//! in the key set at the shared `pre` selects a branch; a key introduced
//! on the branch it names (a rival-only signer) cannot. The fork rule
//! decides this in one place (`cyphr::fork::pop_speaks`); here it is read
//! through the relying party that holds the proofs peers serve.

mod common;
#[path = "common/fork_mirror.rs"]
mod fork_mirror;
#[path = "common/gossip.rs"]
mod gossip;

use common::*;
use cyphr_net::Refusal;
use fork_mirror::*;
use gossip::MemPins;

/// Chain `g`, `c1` by `device`, then a fork at height 2: `standing` adds
/// `k2`, `abandoned` adds `k3`; `resolved` extends `standing`.
struct Fork {
    standing: Line,
    abandoned: Line,
    resolved: Line,
}

async fn fork(g: &Kp, device: &Kp, k2: &Kp, k3: &Kp, k4: &Kp) -> Fork {
    let c1 = (device, T0 + 50);
    Fork {
        standing: grown(g, &[c1, (k2, T0 + 60)]).await,
        abandoned: grown(g, &[c1, (k3, T0 + 61)]).await,
        resolved: grown(g, &[c1, (k2, T0 + 60), (k4, T0 + 70)]).await,
    }
}

async fn sign_in_result(
    rp: &mut cyphr_net::RelyingParty<MemPins>,
    device: &Kp,
    pg: &cyphr::PrincipalGenesis,
) -> Result<coz::Thumbprint, Refusal> {
    let c = rp.challenge().expect("challenge");
    rp.sign_in(&login(device, pg, &c)).await.map(|s| s.key)
}

/// Claim (Rule F): a proof by a key that only the rival branch introduces,
/// naming that branch, does not pick it: the fork still stands and the
/// relying party refuses as `Forked`. Control: the same fork with a proof
/// by the genesis key (in the key set at the fork point) naming the
/// standing branch is resolved and signs in, so the proofs are read.
///
/// Pin: green today, closed by `cyphr::fork::pop_speaks` reading a
/// proof's signer against the keys the asserted line introduces. Turns red
/// if a proof by a key the named branch introduced is allowed to select it.
#[tokio::test]
async fn a_rival_only_signers_proof_does_not_pick_the_fork() {
    let (g, device, k2, k3, k4) = (kp(), kp(), kp(), kp(), kp());
    let pg = g.pg();
    let f = fork(&g, &device, &k2, &k3, &k4).await;
    set_clock(T0 + 100);

    let mut hostile = forked_peer(&pg, &f.standing, &f.abandoned, 2);
    hostile.resyncs = vec![resync_by(&k3, &f.abandoned.prs[2], T0 + 90)];
    let mut by_shared = forked_peer(&pg, &f.standing, &f.abandoned, 2);
    by_shared.resyncs = vec![resync_by(&g, &f.standing.prs[2], T0 + 90)];

    let mut rp = new_party(&pg, &g, MemPins::default());
    let rig = peer("p1", &hostile, restart_clock).await;
    rp.refresh(&[rig.as_peer()]).await;
    assert_eq!(
        sign_in_result(&mut rp, &device, &pg).await.err(),
        Some(Refusal::Forked),
        "a rival-only signer's proof must not settle the fork"
    );

    let mut control = new_party(&pg, &g, MemPins::default());
    let rig = peer("p2", &by_shared, restart_clock).await;
    control.refresh(&[rig.as_peer()]).await;
    assert!(
        sign_in_result(&mut control, &device, &pg).await.is_ok(),
        "control: a proof by a key in the shared key set settles the fork"
    );
}

/// Claim (Rule F, SPEC 15.8): once a commit extends the standing branch,
/// a proof by a key only the abandoned branch introduced, naming that
/// branch, does not reopen or flip the resolution: the relying party
/// signs in on the standing line.
///
/// Pin: green today, closed by `cyphr::fork::pop_speaks`. Turns red if
/// such a proof reads as selecting the abandoned branch, so the party
/// refuses as `LostBranch` or `Forked`.
#[tokio::test]
async fn a_rival_only_signers_proof_does_not_undo_a_resolved_fork() {
    let (g, device, k2, k3, k4) = (kp(), kp(), kp(), kp(), kp());
    let pg = g.pg();
    let f = fork(&g, &device, &k2, &k3, &k4).await;
    set_clock(T0 + 100);
    let proof = resync_by(&k3, &f.abandoned.prs[2], T0 + 90);

    let mut tied = forked_peer(&pg, &f.standing, &f.abandoned, 2);
    tied.resyncs = vec![proof.clone()];
    let mut settled = Mirror::of(f.resolved.clone());
    settled.resyncs = vec![proof];

    let store = MemPins::default();
    let mut rp = new_party(&pg, &g, store.clone());
    let first = peer("p1", &tied, restart_clock).await;
    rp.refresh(&[first.as_peer()]).await;
    let second = peer("p2", &settled, restart_clock).await;
    rp.refresh(&[second.as_peer()]).await;
    assert!(
        sign_in_result(&mut rp, &device, &pg).await.is_ok(),
        "the resolved line stands against a rival-only signer's proof"
    );
}

/// Claim (SPEC 15.8, 15.9): a proof a relying party accepted keeps deciding
/// the fork after a restart. A genesis-key proof names the abandoned
/// branch, and the standing branch is then extended: the standing line is
/// the lost one, and a relying party rebuilt over the same store and pulled
/// from only the extending peer still refuses its keys.
///
/// Turns red if an accepted proof lives only in the process, so the
/// restarted party reads the extended standing line as the principal's.
#[tokio::test]
async fn an_accepted_proof_still_decides_the_fork_after_a_restart() {
    let (g, device, k2, k3, k4) = (kp(), kp(), kp(), kp(), kp());
    let pg = g.pg();
    let f = fork(&g, &device, &k2, &k3, &k4).await;
    set_clock(T0 + 100);

    let mut proving = forked_peer(&pg, &f.standing, &f.abandoned, 2);
    proving.resyncs = vec![resync_by(&g, &f.abandoned.prs[2], T0 + 90)];
    let extending = Mirror::of(f.resolved.clone());
    let first = peer("p1", &proving, restart_clock).await;
    let second = peer("p2", &extending, restart_clock).await;

    let store = MemPins::default();
    let mut rp = new_party(&pg, &g, store.clone());
    rp.refresh(&[first.as_peer()]).await;
    rp.refresh(&[second.as_peer()]).await;
    assert_eq!(
        sign_in_result(&mut rp, &k2, &pg).await.err(),
        Some(Refusal::LostBranch),
        "control: before the restart"
    );
    drop(rp);

    let mut restarted = new_party(&pg, &g, store.restarted());
    restarted.refresh(&[second.as_peer()]).await;
    assert_eq!(
        sign_in_result(&mut restarted, &k2, &pg).await.err(),
        Some(Refusal::LostBranch),
        "the accepted proof outlives the process"
    );
}
