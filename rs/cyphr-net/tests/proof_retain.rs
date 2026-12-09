//! A resync proof is identified by `(root, signer)` (`cyphr::fork::Asserted`)
//! on every path a relying party keeps one, and every proof is judged when
//! it arrives: an input that can decide a verdict is never dropped
//! silently, and junk is never counted, stored, or a cause of refusal.
//! Each test reads the verdict through `sign_in`, the way a site sees it.

mod common;
#[path = "common/fork_mirror.rs"]
mod fork_mirror;
#[path = "common/gossip.rs"]
mod gossip;

use common::*;
use cyphr_net::{Refusal, VerifierStore as _};
use fork_mirror::*;
use gossip::MemPins;
use serde_json::Value;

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
    key: &Kp,
    pg: &cyphr::PrincipalGenesis,
) -> Result<coz::Thumbprint, Refusal> {
    let c = rp.challenge().expect("challenge");
    rp.sign_in(&login(key, pg, &c)).await.map(|s| s.key)
}

/// More parseable proofs than any cache a relying party keeps holds. Each differs in `now`, so no
/// two are equal.
fn junk(by: &Kp, count: usize) -> Vec<Value> {
    (0..count)
        .map(|i| resync_by(by, &digest(1), T0 + i64::try_from(i).expect("small")))
        .collect()
}

const JUNK: usize = 256;

/// Claim (R-P1): a proof is identified by `(root, signer)`. A rival-only
/// signer's proof on the abandoned root is silent (Rule F), and arrives
/// first; the genesis key's proof on the same root arrives second and
/// speaks, so the abandoned branch is the principal's and the standing
/// line's key `k2` is refused as `LostBranch`.
///
/// Turns red if a proof is identified by its root alone: the silent proof
/// takes the root, the speaking one is dropped as a duplicate, and the
/// fork stands as `Forked`.
#[tokio::test]
async fn a_rival_only_proof_does_not_mask_the_genesis_proof_on_one_root() {
    let (g, device, k2, k3, k4) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let pg = g.pg();
    let f = fork(&g, &device, &k2, &k3, &k4).await;
    set_clock(T0 + 100);

    let mut peer_a = forked_peer(&pg, &f.standing, &f.abandoned, 2);
    peer_a.resyncs = vec![
        resync_by(&k3, &f.abandoned.prs[2], T0 + 90),
        resync_by(&g, &f.abandoned.prs[2], T0 + 91),
    ];
    let mut alone = forked_peer(&pg, &f.standing, &f.abandoned, 2);
    alone.resyncs = vec![resync_by(&g, &f.abandoned.prs[2], T0 + 91)];
    let (rig, solo) = (
        peer("p1", &peer_a, restart_clock).await,
        peer("p2", &alone, restart_clock).await,
    );

    let mut control = new_party(&pg, &g, MemPins::default());
    control.refresh(&[solo.as_peer()]).await;
    assert_eq!(
        sign_in_result(&mut control, &k2, &pg).await.err(),
        Some(Refusal::LostBranch),
        "control: the genesis key's proof alone selects the abandoned branch"
    );

    let mut rp = new_party(&pg, &g, MemPins::default());
    rp.refresh(&[rig.as_peer()]).await;
    assert_eq!(
        sign_in_result(&mut rp, &k2, &pg).await.err(),
        Some(Refusal::LostBranch),
        "the genesis key's proof on the root speaks beside the silent one"
    );
}

/// Claim (R-P1, store): the same two proofs, served silent-first, are both
/// kept by the store, so a relying party rebuilt over it and served no
/// proofs still reads the speaking one: `k2` is `LostBranch`.
///
/// Turns red if the store keeps one proof per root: it holds the silent
/// proof and loses the speaking one, so the restarted party reads the fork
/// as standing (`Forked`).
///
/// The store holds the fork items beside the proofs, and an item the party
/// wrote is the one typed evidence item: it parses and writes back as the
/// same bytes, naming no first-seen times (a verifier does not know them;
/// the server's own items do, `/evidence`).
#[tokio::test]
async fn both_signers_proofs_on_one_root_survive_a_restart() {
    let (g, device, k2, k3, k4) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let pg = g.pg();
    let f = fork(&g, &device, &k2, &k3, &k4).await;
    set_clock(T0 + 100);

    let mut serving = forked_peer(&pg, &f.standing, &f.abandoned, 2);
    serving.resyncs = vec![
        resync_by(&k3, &f.abandoned.prs[2], T0 + 90),
        resync_by(&g, &f.abandoned.prs[2], T0 + 91),
    ];
    let mut silent = forked_peer(&pg, &f.standing, &f.abandoned, 2);
    // The peers number their entries as they like: the fork evidence the
    // party keeps is of its own commits, whatever a peer declares.
    serving.seq_shift = 100;
    silent.seq_shift = 100;
    let (first, second) = (
        peer("p1", &serving, restart_clock).await,
        peer("p2", &silent, restart_clock).await,
    );

    let store = MemPins::default();
    let mut rp = new_party(&pg, &g, store.clone());
    rp.refresh(&[first.as_peer()]).await;
    drop(rp);

    let items: Vec<Vec<u8>> = store
        .forks(&pg)
        .await
        .expect("reads")
        .into_iter()
        .filter(|bytes| {
            serde_json::from_slice::<Value>(bytes).is_ok_and(|v| v["kind"] == "principal-fork")
        })
        .collect();
    assert!(
        !items.is_empty(),
        "premise: the party kept the fork it proved"
    );
    for bytes in items {
        let item: cyphr_net::evidence::EvidenceItem =
            serde_json::from_slice(&bytes).expect("a kept item is an evidence item");
        assert_eq!(item.seen, None);
        assert_eq!(serde_json::to_vec(&item).expect("item"), bytes);
    }

    let mut restarted = new_party(&pg, &g, store.restarted());
    restarted.refresh(&[second.as_peer()]).await;
    assert_eq!(
        sign_in_result(&mut restarted, &k2, &pg).await.err(),
        Some(Refusal::LostBranch),
        "the speaking proof was kept beside the silent one"
    );
}

/// Claim (R-P3): parseable junk is never counted. A peer answers with
/// `JUNK` proofs on a root no commit holds and then the deciding genesis
/// proof, so the deciding one is the 257th in one answer; it is judged and
/// decides: `k2` is `LostBranch`.
///
/// Turns red if an answer is truncated before its proofs are judged: the
/// deciding proof is cut and the fork stands as `Forked`.
#[tokio::test]
async fn junk_in_one_answer_does_not_cut_the_deciding_proof() {
    let (g, device, k2, k3, k4, noise) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let pg = g.pg();
    let f = fork(&g, &device, &k2, &k3, &k4).await;
    set_clock(T0 + 100);

    let mut flooding = forked_peer(&pg, &f.standing, &f.abandoned, 2);
    flooding.resyncs = junk(&noise, JUNK);
    flooding
        .resyncs
        .push(resync_by(&g, &f.abandoned.prs[2], T0 + 90));
    let rig = peer("p1", &flooding, restart_clock).await;
    let mut rp = new_party(&pg, &g, MemPins::default());
    rp.refresh(&[rig.as_peer()]).await;
    assert_eq!(
        sign_in_result(&mut rp, &k2, &pg).await.err(),
        Some(Refusal::LostBranch),
        "the deciding proof, last behind the junk, was judged"
    );
}

/// Claim (R-P3): parseable junk is never kept. One refresh brings `JUNK`
/// proofs on a root no commit holds; the next brings the deciding genesis
/// proof, which is judged and decides: `k2` is `LostBranch`.
///
/// Turns red if junk fills the cache of proofs kept between refreshes: the
/// later deciding proof finds it full, is dropped, and the fork stands as
/// `Forked`.
#[tokio::test]
async fn junk_in_earlier_refreshes_does_not_crowd_out_the_deciding_proof() {
    let (g, device, k2, k3, k4, noise) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let pg = g.pg();
    let f = fork(&g, &device, &k2, &k3, &k4).await;
    set_clock(T0 + 100);

    let mut flooding = forked_peer(&pg, &f.standing, &f.abandoned, 2);
    flooding.resyncs = junk(&noise, JUNK);
    let mut proving = forked_peer(&pg, &f.standing, &f.abandoned, 2);
    proving.resyncs = vec![resync_by(&g, &f.abandoned.prs[2], T0 + 90)];
    let (first, second) = (
        peer("p1", &flooding, restart_clock).await,
        peer("p2", &proving, restart_clock).await,
    );

    let mut rp = new_party(&pg, &g, MemPins::default());
    rp.refresh(&[first.as_peer()]).await;
    rp.refresh(&[second.as_peer()]).await;
    assert_eq!(
        sign_in_result(&mut rp, &k2, &pg).await.err(),
        Some(Refusal::LostBranch),
        "the deciding proof, served after the junk, was judged"
    );
}

/// Claim (R-P2, R-P3): a proof whose signature fails on a kept branch root
/// whose line is at hand is junk: it can never verify, so it changes
/// nothing and does not refuse. The owner resolves the fork by extending
/// the standing branch; two later clean refreshes leave `k2` signing in,
/// as it does for a party that never saw the bad proof.
///
/// Turns red if such a proof is kept as unverified, which refuses sign-in
/// and is never cleared.
#[tokio::test]
async fn a_bad_signature_on_a_kept_branch_does_not_refuse_for_good() {
    let (g, device, k2, k3, k4) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let pg = g.pg();
    let f = fork(&g, &device, &k2, &k3, &k4).await;
    set_clock(T0 + 100);

    let mut bad = resync_by(&g, &f.abandoned.prs[2], T0 + 90);
    bad["sig"] = resync_by(&g, &f.abandoned.prs[1], T0 + 90)["sig"].clone();
    let mut tied = forked_peer(&pg, &f.standing, &f.abandoned, 2);
    tied.resyncs = vec![bad];
    let clean_tied = forked_peer(&pg, &f.standing, &f.abandoned, 2);
    let settled = Mirror::of(f.resolved.clone());
    let (p1, p2, p3) = (
        peer("p1", &tied, restart_clock).await,
        peer("p2", &settled, restart_clock).await,
        peer("p3", &clean_tied, restart_clock).await,
    );

    let mut control = new_party(&pg, &g, MemPins::default());
    control.refresh(&[p3.as_peer()]).await;
    control.refresh(&[p2.as_peer()]).await;
    assert_eq!(
        sign_in_result(&mut control, &k2, &pg).await.err(),
        None,
        "control: the resolved fork signs in without the bad proof"
    );

    let mut rp = new_party(&pg, &g, MemPins::default());
    rp.refresh(&[p1.as_peer()]).await;
    rp.refresh(&[p2.as_peer()]).await;
    rp.refresh(&[p2.as_peer()]).await;
    assert_eq!(
        sign_in_result(&mut rp, &k2, &pg).await.err(),
        None,
        "a bad signature is junk, not a standing refusal"
    );
}
