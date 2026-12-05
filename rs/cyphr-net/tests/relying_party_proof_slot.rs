//! A resync proof is kept by `(root, signer)`. A proof that names a commit
//! whose line a relying party cannot yet read keys from is unplaced: its
//! signature cannot be checked, so anyone can write one for any pair. It
//! must never hold the slot a genuine proof for the same pair needs.

mod common;
#[path = "common/fork_mirror.rs"]
mod fork_mirror;
#[path = "common/gossip.rs"]
mod gossip;

use common::*;
use cyphr_net::Refusal;
use fork_mirror::*;
use gossip::MemPins;

async fn sign_in_result(
    rp: &mut cyphr_net::RelyingParty<MemPins>,
    key: &Kp,
    pg: &cyphr::PrincipalGenesis,
) -> Result<coz::Thumbprint, Refusal> {
    let c = rp.challenge().expect("challenge");
    rp.sign_in(&login(key, pg, &c)).await.map(|s| s.key)
}

/// Both branches of a fork at height 2 are extended, so the fork is in
/// Error and only a proof by a key of the fork point decides it. `deep` is
/// the abandoned branch's second commit: a commit the relying party sees
/// only after it has kept the branch's first, so it is on no line it has
/// replayed until it restarts.
struct World {
    g: Kp,
    k2: Kp,
    pg: cyphr::PrincipalGenesis,
    standing: Line,
    shallow: Line,
    long: Line,
}

async fn world() -> World {
    let (g, device, k2, k3, k4, k5) = (kp(), kp(), kp(), kp(), kp(), kp());
    let c1 = (&device, T0 + 50);
    let standing = grown(&g, &[c1, (&k2, T0 + 60), (&k4, T0 + 70)]).await;
    let shallow = grown(&g, &[c1, (&k3, T0 + 61)]).await;
    let long = grown(&g, &[c1, (&k3, T0 + 61), (&k5, T0 + 65)]).await;
    set_clock(T0 + 100);
    World {
        pg: g.pg(),
        g,
        k2,
        standing,
        shallow,
        long,
    }
}

impl World {
    fn genuine(&self) -> serde_json::Value {
        resync_by(&self.g, &self.long.prs[3], T0 + 90)
    }

    /// The genuine proof's pair, its signature taken from another pay.
    fn forged(&self) -> serde_json::Value {
        let mut bad = self.genuine();
        bad["sig"] = resync_by(&self.g, &self.long.prs[1], T0 + 90)["sig"].clone();
        bad
    }

    /// A peer showing the fork at height 2 on the shallow rival.
    fn forked(&self, resyncs: Vec<serde_json::Value>) -> Mirror {
        let mut peer = forked_peer(&self.pg, &self.standing, &self.shallow, 2);
        peer.resyncs = resyncs;
        peer
    }

    /// A relying party that has kept the shallow rival, then sees the
    /// deeper commit of the abandoned branch with `resyncs` served beside it.
    async fn seen_with(&self, resyncs: Vec<serde_json::Value>, store: &MemPins) {
        let mut rp = new_party(&self.pg, &self.g, store.clone());
        let first = self.forked(vec![]);
        let mut deeper = Mirror::of(self.long.clone());
        deeper.resyncs = resyncs;
        let (p1, p2) = (
            peer("p1", &first, restart_clock).await,
            peer("p2", &deeper, restart_clock).await,
        );
        rp.refresh(&[p1.as_peer()]).await;
        rp.refresh(&[p2.as_peer()]).await;
        assert_eq!(
            sign_in_result(&mut rp, &self.k2, &self.pg).await.err(),
            Some(Refusal::Forked),
            "setup: the fork stands until a proof decides it"
        );
    }

    /// The verdict of a party started over `store` that is served `resyncs`
    /// with the fork.
    async fn restarted_verdict(
        &self,
        store: &MemPins,
        name: &str,
        resyncs: Vec<serde_json::Value>,
    ) -> Option<Refusal> {
        let served = self.forked(resyncs);
        let rig = peer(name, &served, restart_clock).await;
        let mut rp = new_party(&self.pg, &self.g, store.clone());
        rp.refresh(&[rig.as_peer()]).await;
        sign_in_result(&mut rp, &self.k2, &self.pg).await.err()
    }
}

/// Claim: the genuine proof by the genesis key on the abandoned branch's
/// second commit selects that branch, so `k2` (on the standing branch) is
/// `LostBranch`. Control: with no forgery ever written, the genuine proof,
/// once judged, outlives a restart.
///
/// Pin: green today; it fixes what the forgery test below is measured
/// against, so a red there is the slot and not the rig.
#[tokio::test]
async fn control_a_genuine_proof_alone_outlives_a_restart() {
    let w = world().await;
    let store = MemPins::default();
    w.seen_with(vec![], &store).await;

    let judged = store.restarted();
    assert_eq!(
        w.restarted_verdict(&judged, "p3", vec![w.genuine()]).await,
        Some(Refusal::LostBranch),
        "control: the genuine proof decides once its line is at hand"
    );
}

/// Claim: an unplaced forged proof, written first, does not hold the
/// `(root, signer)` slot from the genuine proof. The forgery is stored
/// while the deeper commit is unreadable; the genuine proof then arrives
/// after a restart and is judged; a second restart that is served no proofs
/// must still read the genuine proof as kept: `k2` is `LostBranch`.
///
/// Turns red because the pairs already kept are read off the stored bytes
/// before anything is judged: the genuine proof is judged to speak, finds
/// its pair already kept, is never written, and the forgery (refuted once
/// its line is at hand) is all the store holds, so the fork stands as
/// `Forked`.
#[tokio::test]
#[ignore = "RED(forged-proof-holds-slot): the stored forged proof's pair is read as kept, so the \
            judged genuine proof is not written"]
async fn an_unplaced_forged_proof_does_not_hold_the_slot_of_the_genuine_one() {
    let w = world().await;
    let store = MemPins::default();
    w.seen_with(vec![w.forged()], &store).await;

    let after_judging = store.restarted();
    assert_eq!(
        w.restarted_verdict(&after_judging, "p3", vec![w.genuine()])
            .await,
        Some(Refusal::LostBranch),
        "control: judged in memory, the genuine proof decides"
    );

    assert_eq!(
        w.restarted_verdict(&after_judging.restarted(), "p4", vec![])
            .await,
        Some(Refusal::LostBranch),
        "the genuine proof was kept, not the forgery's slot"
    );
}
