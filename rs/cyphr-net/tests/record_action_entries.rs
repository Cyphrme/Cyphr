//! A record binds every commit's signers and introduced keys to that
//! commit's own cozies, whatever a peer interleaves among its `/patch`
//! entries. A commit entry is `txs`, `txs_meta` and `keys` (SPEC 4.6.2), so
//! an action-only entry or a rider is refused and the pull holds nothing;
//! if one were admitted it must neither shift the bundle a later commit is
//! read from nor change a fork verdict (SPEC 15.8, Rule F: a key a commit
//! introduces cannot make its child count as an extension). Each test
//! accepts the refusal and forbids the admitted-but-wrong reading.

mod common;
#[path = "common/embedded.rs"]
mod embedded;
#[path = "common/gossip.rs"]
mod gossip;

use common::*;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::fork::{Consensus, Held, assessment};
use embedded::*;

/// A data action signed by `by`, as the wire blob an entry carries.
fn action_blob(by: &Kp, now: i64) -> String {
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": by.kp.alg.name(), "now": now,
        "tmb": by.tmb.to_b64(), "typ": "cyphr.me/app/post/create",
    }))
    .expect("pay json");
    let (sig, _) =
        coz::sign_json(&pay, by.kp.alg.name(), &by.kp.prv_bytes, &by.kp.pub_bytes).expect("sign");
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

async fn pulled(line: &Line, pg: &cyphr::PrincipalGenesis, alice: &Kp) -> Vec<Held> {
    let peers = [Peer::serving(&[(pg, line)])];
    let (record, ..) = pull_a(&peers, pg, alice).await;
    record.commits_from(0)
}

/// Claim: each commit's signers and introduced keys are those of its own
/// bundle, with or without an action-only entry among the entries (which is
/// refused, so the pull holds nothing). Control: the plain chain reads each
/// commit's own keys. Turns red if an interleaved action-only entry is
/// admitted and shifts the bundle a later commit is read from.
#[tokio::test]
async fn an_action_only_entry_does_not_shift_a_commits_bundle() {
    let (alice, bob, dave) = (kp(), kp(), kp());
    let (line, pg) = chain(&alice, &[(&alice, &bob), (&bob, &dave)]).await;
    let read = |held: &[Held]| -> Vec<_> {
        held.iter()
            .map(|h| (h.signed.clone(), h.introduced.clone()))
            .collect()
    };

    let plain = pulled(&line, &pg, &alice).await;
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
    let held = pulled(&spliced, &pg, &alice).await;
    assert!(
        held.is_empty() || (held.len() == 3 && read(&held) == read(&plain)),
        "each commit keeps its own signers and introduced keys, or the entry is refused: {held:?}"
    );
}

/// The fork verdict. A fork at position 1: the served branch has `c'`
/// (alice adds `ka`) and `d'` (`ka` adds `dave`); a rival to `c'` is
/// signed by alice. By Rule F `d'` is signed by a key `c'` introduced, so
/// it does not extend `c'`, and the contest stands in Error. Turns red if
/// an action-only entry before `c'` makes `d'` read `c'`'s signers (alice),
/// so `d'` counts as an extension and the fork resolves to the branch
/// whose extender the thief `ka` holds.
async fn verdict(action_before_c: bool) -> Option<Consensus> {
    let (alice, ka, dave) = (kp(), kp(), kp());
    let (line, pg) = chain(&alice, &[(&alice, &ka), (&ka, &dave)]).await;
    let line = if action_before_c {
        with_action_entry(&line, 0, action_blob(&alice, T0 + 5))
    } else {
        line
    };
    let mut held = pulled(&line, &pg, &alice).await;
    if held.is_empty() {
        return None;
    }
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
    Some(assessment(&held, &[]).consensus)
}

/// Claim: an action-only entry before `c'` is refused or leaves the verdict
/// Error. Control: the plain line reads Error.
#[tokio::test]
async fn an_action_only_entry_cannot_make_a_post_fork_key_extend() {
    assert_eq!(verdict(false).await, Some(Consensus::Error), "control");
    let spliced = verdict(true).await;
    assert!(
        matches!(spliced, None | Some(Consensus::Error)),
        "an admitted action-only entry left the fork {spliced:?}"
    );
}

/// A line whose extending commit (position 2) carries `bob`'s signed data
/// action beside alice's transactions, when `riding`.
async fn settled_by(
    keys: &(Kp, Kp, Kp),
    riding: bool,
) -> Option<(Vec<String>, bool, Option<String>)> {
    let (alice, bob, dave) = keys;
    let (mut line, pg) = chain(alice, &[(alice, bob), (alice, dave)]).await;
    if riding {
        line.entries[2].insert(0, action_blob(bob, T0 + 15));
    }
    let mut held = pulled(&line, &pg, alice).await;
    if held.is_empty() {
        return None;
    }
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
    Some((signed, fork.kept.is_some(), fork.by))
}

/// Claim: the key that settled a fork is a signer of the extending
/// commit's transactions, never the signer of a data action riding its
/// bundle; a rider is refused (the pull holds nothing). Control: the plain
/// commit names alice. Turns red if an admitted rider's signer is read as a
/// signer of the commit.
#[tokio::test]
async fn a_riding_action_does_not_name_the_settling_key() {
    let keys = (kp(), kp(), kp());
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
    let Some((signed, kept, by)) = settled_by(&keys, true).await else {
        return;
    };
    assert_eq!(signed, plain_signed, "the action's signer is not a signer");
    assert!(kept, "the honest extension still settles the fork");
    assert_eq!(by, plain_by, "the settling key is the transaction signer");
}

/// Two fork children over genesis, both extended; the honest child c
/// introduces `bob` and its extension d may carry a rider signed by `bob`.
/// The attacker's child e and its extension f are held beside the record's
/// chain. `None` when the pull refuses the riding entry.
async fn two_extended(riding: bool) -> Option<Consensus> {
    let (alice, bob, dave) = (kp(), kp(), kp());
    let (mut line, pg) = chain(&alice, &[(&alice, &bob), (&alice, &dave)]).await;
    if riding {
        line.entries[2].insert(0, action_blob(&bob, T0 + 15));
    }
    let mut held = pulled(&line, &pg, &alice).await;
    if held.len() != 3 {
        return None;
    }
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
    Some(assessment(&held, &[]).consensus)
}

/// Claim: both fork children extended is Error, and a rider on the honest
/// extension changes nothing: it is refused with the entry, or it leaves
/// the verdict Error. Control: the plain served line reads Error. Turns red
/// if the rider's signer disqualifies the honest extension and the
/// attacker's child is kept (Active).
#[tokio::test]
async fn a_rider_cannot_make_the_attackers_child_the_kept_one() {
    assert_eq!(two_extended(false).await, Some(Consensus::Error), "control");
    let riding = two_extended(true).await;
    assert!(
        matches!(riding, None | Some(Consensus::Error)),
        "an admitted rider left the fork {riding:?}"
    );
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
    let (alice, bob, dave) = (kp(), kp(), kp());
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
