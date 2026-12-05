//! A resync proof is identified by `(root, signer)` (`cyphr::fork::Asserted`):
//! a proof by one signer on a root the engine already holds a proof for is
//! a new proof when its signer differs, because whether a proof speaks
//! depends on its signer (Rule F), and a speaking proof can go silent when
//! a lower contest appears.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_storage::engine::Consensus;

mod common;

use common::*;

fn pop_over(signer: &Kp, id: &str, now: i64) -> serde_json::Value {
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": signer.alg, "id": id, "now": now,
        "tmb": signer.tmb.to_b64(), "typ": "cyphr.me/cyphr/resync/create"
    }))
    .expect("pay");
    let (sig, _) = coz::sign_json(&pay, &signer.alg, &signer.prv, &signer.pubb).expect("sign");
    serde_json::json!({
        "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay"),
        "sig": Base64UrlUnpadded::encode_string(&sig),
    })
}

/// Claim: the chain G, k0, k1, k2 holds `keys[2]`'s proof for its tip X
/// (it speaks: no contest yet). A rival line over the state after k0,
/// extended twice as the chain is, makes the fork Error and `keys[2]`'s
/// proof silent (it introduced a key after the contest). The genesis
/// key's proof for X is a different `(root, signer)`: it is stored, speaks,
/// and selects X, so the principal is Active on X.
///
/// Turns red if the engine drops a proof for a root it already holds a
/// proof for: the receipt says `stored: false` and the fork stays Error.
#[tokio::test]
#[ignore = "RED(proof-retain)"]
async fn a_second_signers_proof_on_a_held_root_is_stored_and_selects_it() {
    let rig = Rig::new(4).await;
    let tip = &rig.states[3];
    let x = tip.pr_tagged().expect("pr").to_string();
    let a = &rig.keys[2];
    let e = rig.fed(3).await;

    let first = e
        .submit_resync_json(&rig.id, &pop_over(a, &x, NOW + 900), &[])
        .await
        .expect("premise: a speaking proof is accepted");
    assert!(
        first.stored,
        "premise: the first proof is stored: {first:?}"
    );

    let rival = rig.line(1, 2, NOW + 200).await;
    for p in &rival {
        let _ = rig.submit(&e, &last(p)).await;
    }
    assert!(
        rig.verdict(&e).await.0,
        "premise: both branches extended is Error"
    );

    let got = e
        .submit_resync_json(&rig.id, &pop_over(&rig.golden, &x, NOW + 901), &[])
        .await
        .expect("a proof by another signer on the same root is accepted");
    assert!(
        got.stored,
        "a different signer on a held root is a new proof: {got:?}"
    );
    let assessed = e.assess(&rig.id).await.expect("assess");
    assert_eq!(
        (assessed.consensus, assessed.heads),
        (Consensus::Active, vec![commit_id(tip)]),
        "the genesis key's proof selects the root"
    );
}
