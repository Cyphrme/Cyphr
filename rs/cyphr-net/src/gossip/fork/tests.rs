//! `rival_commit` reads whether a commit of a rival line was authorized
//! through an embedded principal, against the keys of the rival's own
//! pre-state: the chain up to the fork, plus the keys the line's earlier
//! commits introduced. Every case here is over a hand-built line of
//! `HeldCommit`s whose bundles come from real commits; the chain's state
//! holds a key the standing chain added at the fork, which must not count.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::fork::{Held as HeldCommit, Via};
use cyphr::replay::CommitWire;
use cyphr::signer::SoftwareSigner;
use cyphr::{Key, Principal, Tip, TipSource, Tracking};
use serde_json::json;
use test_fixtures::fork::digest;

use super::rival_commit;

const T: i64 = 1_700_000_000;

struct Kp {
    pair: coz::KeyPair,
    tmb: coz::Thumbprint,
}

fn kp() -> Kp {
    let pair = coz::Alg::Ed25519.generate_keypair();
    let tmb = pair
        .alg
        .compute_thumbprint(&pair.pub_bytes)
        .expect("ed25519 thumbprint");
    Kp { pair, tmb }
}

impl Kp {
    fn key(&self) -> Key {
        Key::new(
            self.pair.alg.name().to_string(),
            self.tmb.clone(),
            self.pair.pub_bytes.clone(),
        )
        .expect("key binds its tmb")
    }

    fn signer(&self) -> SoftwareSigner {
        SoftwareSigner::new(
            self.pair.alg.name(),
            &self.pair.prv_bytes,
            &self.pair.pub_bytes,
            &self.tmb,
        )
    }

    fn b64(&self) -> String {
        Base64UrlUnpadded::encode_string(self.tmb.as_bytes())
    }
}

struct One(Option<Tip>);

impl TipSource for One {
    async fn tip(&mut self, _member: &str) -> Option<Tip> {
        self.0.take()
    }
}

/// `by` signs `typ` naming `id`, and finalizes the commit.
async fn commit(p: &mut Principal, by: &Kp, typ: &str, id: &str, new: Option<&Kp>, now: i64) {
    let pay = serde_json::to_vec(&json!({
        "alg": by.pair.alg.name(), "id": id, "now": now,
        "tmb": by.b64(), "typ": format!("cyphr.me/cyphr/{typ}"),
    }))
    .expect("pay");
    let (sig, cad) = coz::sign_json(
        &pay,
        by.pair.alg.name(),
        &by.pair.prv_bytes,
        &by.pair.pub_bytes,
    )
    .expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, by.pair.alg.name()).expect("czd");
    let mut scope = p.begin_commit();
    scope
        .verify_and_apply(&pay, &sig, czd, new.map(Kp::key))
        .expect("applies");
    scope
        .finalize_with_software(&by.signer(), now, "cyphr.me")
        .await
        .expect("finalizes");
}

/// A (`alice`) at its second commit: it embeds B (`bob`, `carol`) and
/// follows B's tip, so `carol` is a key an embedded principal has held.
async fn base(alice: &Kp, bob: &Kp, carol: &Kp) -> Principal {
    let mut b = Principal::implicit(bob.key()).await.expect("B");
    b.commit_genesis(&bob.signer(), &[carol.key()], T, "cyphr.me")
        .await
        .expect("B genesis");
    let mut a = Principal::implicit(alice.key()).await.expect("A");
    a.commit_genesis(&alice.signer(), &[], T, "cyphr.me")
        .await
        .expect("A genesis");
    let pr = b.pr_tagged().expect("B PR");
    commit(&mut a, alice, "AT/KT/nonce/create", &pr, None, T + 1).await;
    a.reveal_embedded(&pr, Tracking::Follow).expect("reveal");
    a.follow_embedded(&mut One(Some(Tip::new(&b, T + 2))), cyphr::DEFAULT_BUDGET)
        .await;
    a
}

/// The bundle of a third commit on `base`: `by` creates `new`.
async fn third(by: &Kp, new: &Kp, rig: &(Kp, Kp, Kp)) -> CommitWire {
    let mut a = base(&rig.0, &rig.1, &rig.2).await;
    commit(&mut a, by, "key/create", &new.b64(), Some(new), T + 10).await;
    CommitWire::of_commit(a.commits().last().expect("a commit")).expect("a commit bundle")
}

/// The spelling of the digest a label stands for.
fn d(label: &str) -> String {
    digest(label).to_string()
}

/// The first commit of a rival line: `id` over `pre`, its PR `{id}-pr`.
fn line_commit(
    sequence: usize,
    id: &str,
    pre: &str,
    bundle: &CommitWire,
    state: &cyphr::PrincipalState,
) -> HeldCommit {
    rival_commit(
        sequence,
        d(id),
        Some(d(pre)),
        d(&format!("{id}-pr")),
        bundle,
        state,
        &[],
    )
    .expect("a commit")
}

/// The standing chain's state: `base`, then `alice` adds `carol` directly
/// at position 2, the position the rival forks at. Returns the rig keys.
async fn standing() -> (Principal, (Kp, Kp, Kp)) {
    let rig = (kp(), kp(), kp());
    let mut a = base(&rig.0, &rig.1, &rig.2).await;
    commit(
        &mut a,
        &rig.0,
        "key/create",
        &rig.2.b64(),
        Some(&rig.2),
        T + 5,
    )
    .await;
    (a, rig)
}

/// Claim: a rival's first commit signed by a key an embedded principal
/// holds is read as through the embedded principal, though the standing
/// chain added that key directly at the same position. The key was no key
/// of the pre-state the rival sits on.
///
/// Pin for `rival_commit`'s read of `key_before` at the fork: turns red if
/// the commit's own position, or the chain's tip state, answers for it.
#[tokio::test]
async fn a_key_the_standing_chain_adds_at_the_fork_is_not_direct_on_the_rival() {
    let (a, rig) = standing().await;
    let (alice, _, carol) = (&rig.0, &rig.1, &rig.2);
    let x = kp();
    let bundle = third(carol, &x, &rig).await;
    let r1 = rival_commit(
        2,
        d("r1"),
        Some(d("pr1")),
        d("r1-pr"),
        &bundle,
        a.state(),
        &[],
    )
    .expect("a commit");
    assert_eq!(
        r1.authorship().via(),
        Via::Embedded,
        "carol signs through B on the rival line"
    );

    let direct = third(alice, &x, &rig).await;
    let control = rival_commit(
        2,
        d("c1"),
        Some(d("pr1")),
        d("c1-pr"),
        &direct,
        a.state(),
        &[],
    )
    .expect("a commit");
    assert_eq!(
        control.authorship().via(),
        Via::Direct,
        "control: alice is a key of the fork point"
    );
}

/// Claim: a deeper rival commit is read against the keys at the fork, not
/// at its own position: with the line's first commit below it and the
/// standing chain holding `carol` directly from position 2, a commit at
/// position 3 signed by `carol` is still through B.
///
/// Pin for the `parent_of` walk to the line's first commit: turns red if
/// the walk stops early and the commit's own position is read as the fork
/// (`carol` is active at position 2 of the standing chain).
#[tokio::test]
async fn a_deeper_rival_commit_reads_keys_at_the_fork_not_at_itself() {
    let (a, rig) = standing().await;
    let (alice, _, carol) = (&rig.0, &rig.1, &rig.2);
    let (x, z) = (kp(), kp());
    let first = line_commit(2, "r1", "pr1", &third(alice, &x, &rig).await, a.state());
    let deeper = third(carol, &z, &rig).await;
    let line = [first];
    let r2 = rival_commit(
        3,
        d("r2"),
        Some(d("r1-pr")),
        d("r2-pr"),
        &deeper,
        a.state(),
        &line,
    )
    .expect("a commit");
    assert_eq!(
        r2.authorship().via(),
        Via::Embedded,
        "carol is no key of the pre-state at the fork"
    );
}

/// Claim: a key an earlier commit of the same rival line introduced is
/// direct for the commits after it: `alice` adds `carol` on the rival at
/// position 2, and `carol`'s commit at position 3 is not through B.
///
/// Pin for the keys introduced `below` in `rival_commit`: turns red if the
/// line's earlier commits are not read.
#[tokio::test]
async fn a_key_the_rival_line_introduced_is_direct_after_it() {
    let (a, rig) = standing().await;
    let (alice, _, carol) = (&rig.0, &rig.1, &rig.2);
    let z = kp();
    let first = line_commit(2, "r1", "pr1", &third(alice, carol, &rig).await, a.state());
    let deeper = third(carol, &z, &rig).await;
    let line = [first];
    let r2 = rival_commit(
        3,
        d("r2"),
        Some(d("r1-pr")),
        d("r2-pr"),
        &deeper,
        a.state(),
        &line,
    )
    .expect("a commit");
    assert_eq!(
        r2.authorship().via(),
        Via::Direct,
        "the line itself made carol a key of A"
    );
}
