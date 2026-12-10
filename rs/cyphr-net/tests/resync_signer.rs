//! A resync proof's signer is judged by the state the proof names, never
//! by the date the signer put on it: a key removed from the chain cannot
//! backdate a proof to before its removal and pick a fork's winner
//! (SPEC 15.9).

mod common;
#[path = "common/gossip.rs"]
mod gossip;

use common::{Chain, Kp, sign_as};
use cyphr_net::{Anchor, Record, verify_patch_body};
use gossip::MemPins;
use serde_json::json;

const T0: i64 = 1_700_000_000;

/// The roots the proofs judged to speak assert.
fn roots(judged: &cyphr_net::Asserted) -> Vec<String> {
    judged
        .proofs
        .iter()
        .map(|proof| proof.asserted().pr.to_string())
        .collect()
}

fn clock() -> i64 {
    T0 + 1_000_000
}

/// Claim: a proof by a key that is active in the state it names verifies;
/// a proof by the same key naming a state after the key's removal is
/// refused although it is dated before the removal.
///
/// Turns red if the signer is judged by the proof's `now` rather than by
/// the named state.
#[tokio::test]
async fn a_removed_key_cannot_backdate_a_proof_of_a_later_state() {
    let (g, k1) = (Kp::generate(), Kp::generate());
    let pg = g.pg();
    let mut chain = Chain::new(&g).await;
    let added = chain.commit(&k1, T0 + 100).await;
    let pr_with_key = chain.principal.pr_tagged().expect("pr");
    // The key is removed at position 2, dated T0 + 200.
    let removed = chain.revoke(&k1, T0 + 200).await;
    let pr_after = chain.principal.pr_tagged().expect("pr");

    let body = chain.patch(&[added, removed]);
    let patch = verify_patch_body(&body, &pg, None).expect("the patch verifies");
    let record = Record::from_entries(
        &pg,
        Anchor::GenesisKey(g.key().with_first_seen(T0)),
        clock,
        &patch.entries,
        &patch.actions,
    )
    .await
    .expect("the chain replays");

    let proof = |naming: &str, now: i64| {
        let signed = sign_as(
            &k1,
            json!({
                "alg": k1.alg.as_str(),
                "id": naming,
                "now": now,
                "tmb": k1.tmb.to_b64(),
                "typ": "cyphr.me/cyphr/resync/create",
            }),
        );
        serde_json::value::to_raw_value(&signed).expect("a raw proof")
    };
    let before_removal = T0 + 150;

    let store = MemPins::default();
    let control = record
        .asserted(&[proof(&pr_with_key, before_removal)], &[], &[], &store)
        .await
        .expect("a healthy store judges");
    assert_eq!(
        roots(&control),
        vec![pr_with_key.clone()],
        "active in that state"
    );

    let backdated = record
        .asserted(&[proof(&pr_after, before_removal)], &[], &[], &store)
        .await
        .expect("a healthy store judges");
    assert!(
        backdated.proofs.is_empty(),
        "a key removed at the named state signs nothing for it: {backdated:?}"
    );
}
