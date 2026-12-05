//! Two merge refusals `merge.rs` does not reach (SPEC 11.5.1). `merge.rs`
//! varies an ack's `merge_from` and its `merge_to_pr` against a PR the target
//! never held, but not an ack naming a *different PR the target did hold*,
//! and tests a merge only against its own source's PRs.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::signer::SoftwareSigner;
use cyphr::{Error, Key, MergeStatus, Principal, merge_status};
use serde_json::{Value, json};

const MERGE_TYP: &str = "cyphr.me/cyphr/principal/merge";
const ACK_TYP: &str = "cyphr.me/cyphr/principal/merge-ack";
const T: i64 = 1_700_000_000;

struct Peer {
    alg: String,
    pubb: Vec<u8>,
    prv: Vec<u8>,
    tmb: coz::Thumbprint,
    principal: Principal,
}

impl Peer {
    async fn new() -> Self {
        let k = coz::Alg::Ed25519.generate_keypair();
        let tmb = k.alg.compute_thumbprint(&k.pub_bytes).expect("thumbprint");
        let key = Key::new(k.alg.name().to_string(), tmb.clone(), k.pub_bytes.clone())
            .expect("key binds its tmb");
        let mut peer = Self {
            alg: k.alg.name().to_string(),
            pubb: k.pub_bytes,
            prv: k.prv_bytes,
            tmb,
            principal: Principal::implicit(key).await.expect("implicit"),
        };
        peer.principal
            .commit_genesis(&peer.software(), &[], T, "cyphr.me")
            .await
            .expect("genesis commit");
        peer
    }

    fn software(&self) -> SoftwareSigner {
        SoftwareSigner::new(&self.alg, &self.prv, &self.pubb, &self.tmb)
    }

    fn pr(&self) -> String {
        self.principal.pr_tagged().expect("principal root")
    }

    /// One commit of `pay`, signed and closed by this peer.
    async fn commit(&mut self, pay: Value, sidecar: Option<Key>, now: i64) -> Result<(), Error> {
        let mut pay = pay;
        pay.as_object_mut().expect("pay object").sort_keys();
        let bytes = serde_json::to_vec(&pay).expect("serialize pay");
        let (sig, cad) = coz::sign_json(&bytes, &self.alg, &self.prv, &self.pubb).expect("sign");
        let czd = coz::czd_for_alg(&cad, &sig, &self.alg).expect("czd");
        let signer = self.software();
        let mut scope = self.principal.begin_commit();
        scope.verify_and_apply(&bytes, &sig, czd, sidecar)?;
        scope
            .finalize_with_software(&signer, now, "cyphr.me")
            .await
            .map(|_| ())
    }

    fn merge_shaped(&self, typ: &str, from: &[String], to_pr: &str, now: i64) -> Value {
        json!({"alg": self.alg, "merge_from": from, "merge_to_pr": to_pr, "now": now,
               "tmb": Base64UrlUnpadded::encode_string(self.tmb.as_bytes()), "typ": typ})
    }

    /// An ordinary commit, so the peer holds one more PR than before.
    async fn advance(&mut self, now: i64) {
        let k = coz::Alg::Ed25519.generate_keypair();
        let tmb = k.alg.compute_thumbprint(&k.pub_bytes).expect("thumbprint");
        let pay = json!({"alg": self.alg, "id": Base64UrlUnpadded::encode_string(tmb.as_bytes()),
            "now": now, "tmb": Base64UrlUnpadded::encode_string(self.tmb.as_bytes()),
            "typ": "cyphr.me/cyphr/key/create"});
        let key = Key::new(k.alg.name().to_string(), tmb, k.pub_bytes).expect("key binds its tmb");
        self.commit(pay, Some(key), now)
            .await
            .expect("an ordinary commit advances the peer");
    }
}

/// Claim: an ack matches a merge only when `merge_to_pr` is equal too. The
/// target held two PRs; the source's merge names the current one and the
/// target acks the earlier one, with `merge_from` equal. Both are accepted
/// into their own chains (the target did hold both), but the status stays
/// `Pending`: the ack answers a merge into a different PR. Control: the ack
/// naming the same PR is `Merged`.
///
/// Pin for the `to_pr` comparison in `MergeClaim::matches` (`merge.rs`): red
/// if it is removed, which `merge.rs` does not catch because its acks name
/// the PR the merge names, or one the target never held.
#[tokio::test]
async fn an_ack_naming_another_pr_the_target_held_is_pending() {
    let mut source = Peer::new().await;
    let from = [source.pr()];

    let mut bob = Peer::new().await;
    let earlier = bob.pr();
    bob.advance(T + 5).await;
    let current = bob.pr();
    assert_ne!(earlier, current, "premise: the target holds two PRs");

    let merge = source.merge_shaped(MERGE_TYP, &from, &current, T + 10);
    source
        .commit(merge, None, T + 10)
        .await
        .expect("the source's merge into the target's current PR");

    let ack = bob.merge_shaped(ACK_TYP, &from, &earlier, T + 20);
    bob.commit(ack, None, T + 20)
        .await
        .expect("the target did hold the earlier PR");
    assert_eq!(
        merge_status(&source.principal, &bob.principal),
        MergeStatus::Pending,
        "an ack into another PR is not an ack of this merge"
    );

    let ack = bob.merge_shaped(ACK_TYP, &from, &current, T + 30);
    bob.commit(ack, None, T + 30)
        .await
        .expect("the matching ack");
    assert_eq!(
        merge_status(&source.principal, &bob.principal),
        MergeStatus::Merged,
        "control: an ack of the same PR merges"
    );
}

/// Claim: a `principal/merge` names only PRs its signer held: one it never
/// held, alone or beside a held one, is `StateMismatch` and leaves no
/// commit. Control: the source's own held PR is accepted.
///
/// Pin for the `all(has_held)` check in the `Merge` arm of `apply.rs`: red if
/// it is removed or weakened to `any`. `merge.rs` checks held PRs only for
/// the target's ack.
#[tokio::test]
async fn a_merge_naming_a_pr_the_source_never_held_is_refused() {
    let stranger = Peer::new().await.pr();
    for beside_held in [false, true] {
        let mut source = Peer::new().await;
        let to = Peer::new().await.pr();
        let mut from = vec![stranger.clone()];
        if beside_held {
            from.insert(0, source.pr());
        }
        let pay = source.merge_shaped(MERGE_TYP, &from, &to, T + 10);
        let r = source.commit(pay, None, T + 10).await;
        assert!(
            matches!(r, Err(Error::StateMismatch)),
            "merge_from {from:?}: {r:?}"
        );
        assert_eq!(
            source.principal.commits().count(),
            1,
            "a refused merge leaves no commit behind the genesis"
        );
    }

    let mut source = Peer::new().await;
    let to = Peer::new().await.pr();
    let pay = source.merge_shaped(MERGE_TYP, &[source.pr()], &to, T + 10);
    source
        .commit(pay, None, T + 10)
        .await
        .expect("control: a merge from its own held PR");
}
