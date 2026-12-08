//! A record binds every commit's signers and introduced keys to that
//! commit's own cozies, whatever a peer interleaves among its `/patch`
//! entries. A commit entry is `txs`, `txs_meta` and `keys` (SPEC 4.6.2), so
//! an action-only entry or a rider is refused as a rider, at its position,
//! and the pull holds nothing: it can neither shift the bundle a later
//! commit is read from nor change a fork verdict (SPEC 15.8, Rule F: a key
//! a commit introduces cannot make its child count as an extension).

mod common;
#[path = "common/embedded.rs"]
mod embedded;
#[path = "common/gossip.rs"]
mod gossip;

use common::*;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::fork::{Consensus, Held, assessment};
use cyphr_net::{EntryDefect, PeerFailure, PeerStanding};
use embedded::*;

/// A data action signed by `by`, as the wire blob an entry carries.
fn action_blob(by: &Kp, now: i64) -> String {
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": by.alg.as_str(), "now": now,
        "tmb": by.tmb.to_b64(), "typ": "cyphr.me/app/post/create",
    }))
    .expect("pay json");
    let (sig, _) = coz::sign_json(&pay, by.alg.as_str(), by.prv(), &by.pubb).expect("sign");
    let coz = serde_json::json!({
        "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay"),
        "sig": Base64UrlUnpadded::encode_string(&sig),
    });
    Base64UrlUnpadded::encode_string(&serde_json::to_vec(&coz).expect("json"))
}

/// `line` with an action-only entry spliced in after position `after`.
fn with_action_entry(line: &Line, after: usize, action: String) -> Line {
    let mut l = line.clone();
    l.entries.insert(after + 1, vec![action]);
    l.prs.insert(after + 1, l.prs[after].clone());
    l.ids.insert(after + 1, l.ids[after].clone());
    l
}

/// Genesis by `alice`; then `signer` adds `new` at each step in order.
async fn chain(alice: &Kp, steps: &[(&Kp, &Kp)]) -> (Line, cyphr::PrincipalGenesis) {
    let (mut p, mut line, pg) = genesis_over(alice, &[]).await;
    for (i, (signer, new)) in steps.iter().enumerate() {
        let now = T0 + 10 * (i64::try_from(i).expect("small") + 1);
        add_key(&mut p, &mut line, signer, new, now)
            .await
            .expect("honest commit");
    }
    (line, pg)
}

/// What one pull from a peer serving `line` ended as: the commits the
/// record then holds, or the failure the pull met (and so nothing held).
async fn pulled(
    line: &Line,
    pg: &cyphr::PrincipalGenesis,
    alice: &Kp,
) -> Result<Vec<Held>, PeerFailure> {
    let peers = [Peer::serving(&[(pg, line)])];
    let (record, report) = pull_a(&peers, pg, alice).await;
    match report.peers.into_iter().next().map(|o| o.standing) {
        Some(PeerStanding::Failed(failure)) => Err(failure),
        _ => Ok(record.commits_from(0)),
    }
}

/// The refusal of an entry that carries data actions: exactly the rider
/// defect, at the entry's position.
fn is_rider_at(refused: &Result<Vec<Held>, PeerFailure>, at: usize) -> bool {
    matches!(
        refused,
        Err(PeerFailure::Entry {
            index,
            defect: EntryDefect::Rider,
        }) if *index == at
    )
}

/// Claim: an action-only entry among the commit entries is refused as the
/// rider it is, at its position, so it cannot shift the bundle a later
/// commit is read from. Control: the plain chain reads each commit's own
/// keys. Turns red if the entry is admitted, or refused as anything but a
/// rider.
#[tokio::test]
async fn an_action_only_entry_does_not_shift_a_commits_bundle() {
    let (alice, bob, dave) = (Kp::generate(), Kp::generate(), Kp::generate());
    let (line, pg) = chain(&alice, &[(&alice, &bob), (&bob, &dave)]).await;

    let plain = pulled(&line, &pg, &alice).await.expect("control: it pulls");
    assert_eq!(plain.len(), 3);
    let intro = |held: &[Held]| {
        held.iter()
            .map(|h| h.introduced.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        intro(&plain)[1..],
        [vec![bob.tmb.to_b64()], vec![dave.tmb.to_b64()]],
        "control: the plain chain reads each commit's own keys"
    );

    let spliced = with_action_entry(&line, 0, action_blob(&alice, T0 + 5));
    let refused = pulled(&spliced, &pg, &alice).await;
    assert!(is_rider_at(&refused, 1), "{refused:?}");
}

/// The fork verdict. A fork at position 1: the served branch has `c'`
/// (alice adds `ka`) and `d'` (`ka` adds `dave`); a rival to `c'` is
/// signed by alice. By Rule F `d'` is signed by a key `c'` introduced, so
/// it does not extend `c'`, and the contest stands in Error.
async fn verdict(line: &Line, pg: &cyphr::PrincipalGenesis, alice: &Kp) -> Consensus {
    let mut held = pulled(line, pg, alice).await.expect("the chain pulls");
    assert_eq!(held.len(), 3, "genesis, c', d'");
    let rival = Held {
        sequence: 1,
        id: "rival".to_owned(),
        pre: held[1].pre.clone(),
        pr: "rival-pr".to_owned(),
        signed: vec![alice.tmb.to_b64()],
        introduced: Vec::new(),
        via_embedded: false,
    };
    held.push(rival);
    assessment(&held, &[]).consensus
}

/// Claim: an action-only entry before `c'` is refused as a rider, so it
/// cannot make a post-fork key extend (Rule F). Control: the plain line
/// reads Error.
#[tokio::test]
async fn an_action_only_entry_cannot_make_a_post_fork_key_extend() {
    let (alice, ka, dave) = (Kp::generate(), Kp::generate(), Kp::generate());
    let (line, pg) = chain(&alice, &[(&alice, &ka), (&ka, &dave)]).await;
    assert_eq!(
        verdict(&line, &pg, &alice).await,
        Consensus::Error,
        "control"
    );
    let spliced = with_action_entry(&line, 0, action_blob(&alice, T0 + 5));
    let refused = pulled(&spliced, &pg, &alice).await;
    assert!(is_rider_at(&refused, 1), "{refused:?}");
}

/// A line whose extending commit (position 2) carries `bob`'s signed data
/// action beside alice's transactions, when `riding`.
async fn settled_by(
    keys: &(Kp, Kp, Kp),
    riding: bool,
) -> Result<(Vec<String>, bool, Option<String>), PeerFailure> {
    let (alice, bob, dave) = keys;
    let (mut line, pg) = chain(alice, &[(alice, bob), (alice, dave)]).await;
    if riding {
        line.entries[2].insert(0, action_blob(bob, T0 + 15));
    }
    let mut held = pulled(&line, &pg, alice).await?;
    assert_eq!(held.len(), 3, "genesis, c1, the extension");
    let signed = held[2].signed.clone();
    held.push(Held {
        sequence: 1,
        id: "rival".to_owned(),
        pre: held[1].pre.clone(),
        pr: "rival-pr".to_owned(),
        signed: vec![alice.tmb.to_b64()],
        introduced: Vec::new(),
        via_embedded: false,
    });
    let fork = assessment(&held, &[]).forks.remove(0);
    assert_eq!(fork.sequence, 1);
    Ok((signed, fork.kept.is_some(), fork.by))
}

/// Claim: the key that settled a fork is a signer of the extending
/// commit's transactions, never the signer of a data action riding its
/// bundle; a rider is refused as one, at its position. Control: the plain
/// commit names its two transaction signers and settles the fork.
#[tokio::test]
async fn a_riding_action_does_not_name_the_settling_key() {
    let keys = (Kp::generate(), Kp::generate(), Kp::generate());
    let (plain_signed, plain_kept, plain_by) =
        settled_by(&keys, false).await.expect("control: it pulls");
    assert_eq!(
        plain_signed.len(),
        2,
        "control: key/create and commit/create"
    );
    assert!(
        plain_kept && plain_by.is_some(),
        "control: the extension settles"
    );
    let refused = settled_by(&keys, true).await.map(|_| Vec::<Held>::new());
    assert!(is_rider_at(&refused, 2), "{refused:?}");
}

/// Two fork children over genesis, both extended; the honest child c
/// introduces `bob` and its extension d may carry a rider signed by `bob`.
/// The attacker's child e and its extension f are held beside the record's
/// chain.
async fn two_extended(riding: bool) -> Result<Consensus, PeerFailure> {
    let (alice, bob, dave) = (Kp::generate(), Kp::generate(), Kp::generate());
    let (mut line, pg) = chain(&alice, &[(&alice, &bob), (&alice, &dave)]).await;
    if riding {
        line.entries[2].insert(0, action_blob(&bob, T0 + 15));
    }
    let mut held = pulled(&line, &pg, &alice).await?;
    assert_eq!(held.len(), 3, "genesis, c, d");
    let child = |sequence, id: &str, pre: Option<String>, pr: &str| Held {
        sequence,
        id: id.to_owned(),
        pre,
        pr: pr.to_owned(),
        signed: vec![alice.tmb.to_b64()],
        introduced: Vec::new(),
        via_embedded: false,
    };
    held.push(child(1, "e", held[1].pre.clone(), "e-pr"));
    held.push(child(2, "f", Some("e-pr".to_owned()), "f-pr"));
    Ok(assessment(&held, &[]).consensus)
}

/// Claim: both fork children extended is Error, and a rider on the honest
/// extension is refused as one, at its position, so it cannot disqualify
/// the honest extension and make the attacker's child the kept one.
/// Control: the plain served line reads Error.
#[tokio::test]
async fn a_rider_cannot_make_the_attackers_child_the_kept_one() {
    assert_eq!(
        two_extended(false).await.expect("control: it pulls"),
        Consensus::Error,
        "control"
    );
    let refused = two_extended(true).await.map(|_| Vec::<Held>::new());
    assert!(is_rider_at(&refused, 2), "{refused:?}");
}

/// The chain a resumed record's state covers, as a store would serve it.
struct Stored(Vec<cyphr_net::PatchEntry>);

impl cyphr_net::ChainSource for Stored {
    fn first(
        &self,
        count: usize,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Vec<cyphr_net::PatchEntry>, String>>
                + Send
                + '_,
        >,
    > {
        Box::pin(async move { Ok(self.0[..count].to_vec()) })
    }
}

/// The verdict over `commits` (the record's own chain from genesis) and a
/// rival branch r, f over genesis: r is signed by alice and extended by f.
fn verdict_over(mut commits: Vec<Held>, alice: &Kp) -> Consensus {
    let held = |sequence, id: &str, pre: Option<String>, pr: &str| Held {
        sequence,
        id: id.to_owned(),
        pre,
        pr: pr.to_owned(),
        signed: vec![alice.tmb.to_b64()],
        introduced: Vec::new(),
        via_embedded: false,
    };
    commits.push(held(1, "r", commits[1].pre.clone(), "r-pr"));
    commits.push(held(2, "f", Some("r-pr".to_owned()), "f-pr"));
    assessment(&commits, &[]).consensus
}

/// Claim: a record resumed from a verified state reads the fork rule's
/// inputs for the commits below its state as a record that replayed the
/// chain does. A fork at position 1, c (alice adds bob) extended only by d
/// signed by `bob`, the key c introduced: by Rule F d does not extend c,
/// the rival r (extended by f) is kept and the verdict is Active. A
/// resumed record reads no signers below its state, the `all()` over them
/// is vacuous, d counts, both branches are extended and the verdict is
/// Error. Control: the replayed record reads Active.
#[tokio::test]
async fn a_resumed_record_reads_the_fork_inputs_below_its_state() {
    let (alice, bob, dave) = (Kp::generate(), Kp::generate(), Kp::generate());
    let (line, pg) = chain(&alice, &[(&alice, &bob), (&bob, &dave)]).await;
    let peers = [Peer::serving(&[(&pg, &line)])];
    let (full, ..) = pull_a(&peers, &pg, &alice).await;
    assert_eq!(
        verdict_over(full.commits_from(0), &alice),
        Consensus::Active,
        "control: d is signed by a key c introduced"
    );

    let state = full.principal().expect("held").fork().await.expect("copy");
    let store = std::sync::Arc::new(Stored(full.entries().to_vec()));
    let resumed = cyphr_net::Record::resume(&pg, state, clock, store).expect("resumes");
    assert_eq!(
        resumed.commits_from(0).len(),
        3,
        "the resumed record holds the chain"
    );
    assert_eq!(
        verdict_over(resumed.commits_from(0), &alice),
        Consensus::Active,
        "a resumed record must not read an unsigned commit as an extension"
    );
}
