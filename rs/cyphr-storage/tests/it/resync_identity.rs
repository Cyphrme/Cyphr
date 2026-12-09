//! A resync proof is identified by `(root, signer)` (`cyphr::fork::Asserted`):
//! a proof by one signer on a root the engine already holds a proof for is
//! a new proof when its signer differs, because whether a proof speaks
//! depends on its signer (Rule F), and a speaking proof can go silent when
//! a lower contest appears.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::StateDigest as _;
use cyphr_storage::engine::Consensus;
use test_fixtures::PushWire as _;
use test_fixtures::kit::pop_over;

use crate::common::*;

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
        first.stored(),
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
        got.stored(),
        "a different signer on a held root is a new proof: {got:?}"
    );
    let assessed = e.assess(&rig.id).await.expect("assess");
    assert_eq!(
        (
            assessed.consensus,
            assessed
                .heads
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        ),
        (Consensus::Active, vec![commit_id(tip)]),
        "the genesis key's proof selects the root"
    );
}

/// Claim (SPEC 3.7.1/12.1: every hash variant of a root names it): a proof
/// asserting the tip by a later hash-family spelling of its PR is
/// resolved to the held tip as the first spelling is. Both are stored for
/// the same tip, and the second spelling is no tip "not held".
///
/// Turns red if: the proof's `id` is matched to held tips by the first
/// spelling alone, so the other spelling is refused `NotFound`.
#[tokio::test]
async fn a_proof_naming_any_hash_variant_of_a_held_pr_is_resolved() {
    let m = Mixed::new().await;
    let variants = m.base.pr().as_multihash().variants();
    assert_eq!(variants.len(), 2, "premise: one PR spelling per family");
    let spellings: Vec<String> = variants
        .iter()
        .map(|(alg, d)| format!("{alg}:{}", Base64UrlUnpadded::encode_string(d)))
        .collect();

    let mut got = Vec::new();
    for spelling in &spellings {
        let e = m.engine(&[&m.base]).await;
        let proof = pop_over(&m.golden, spelling, NOW + 900);
        got.push(
            e.submit_resync_json(&m.id, &proof, &[])
                .await
                .map(|r| r.stored())
                .map_err(|err| format!("{spelling}: {err}")),
        );
    }
    assert_eq!(got[0], Ok(true), "premise: the first spelling is accepted");
    assert_eq!(got[1], got[0], "{got:?}");
}

/// Claim (SPEC 3.7.1/12.1): a proof asserting a retained rival's root by
/// its other hash family's spelling is resolved to the rival as the first
/// spelling is: the same receipt, and the rival becomes the chain.
///
/// Turns red if retained rivals are matched by their first spelling alone:
/// the other spelling names a tip "not held" and nothing is stored.
#[tokio::test]
async fn a_proof_naming_any_hash_variant_of_a_retained_rival_is_resolved() {
    let m = Mixed::new().await;
    let new = |s: &str| test_fixtures::kit::Kp::pool(s);
    let mut canonical = m.base.fork().await.expect("fork");
    create_key(&mut canonical, &m.golden, &new("key_b"), NOW + 1).await;
    let mut rival = m.base.fork().await.expect("fork");
    create_key(&mut rival, &m.golden, &new("alice"), NOW + 2).await;
    let spellings: Vec<String> = rival
        .pr()
        .as_multihash()
        .variants()
        .iter()
        .map(|(alg, d)| format!("{alg}:{}", Base64UrlUnpadded::encode_string(d)))
        .collect();
    assert_eq!(spellings.len(), 2, "premise: one PR spelling per family");

    let mut got = Vec::new();
    for spelling in &spellings {
        let e = m.engine(&[&m.base, &canonical]).await;
        let _ = e.push_wire(&m.id, None, &last(&rival)).await;
        let proof = pop_over(&m.golden, spelling, NOW + 900);
        got.push(
            e.submit_resync_json(&m.id, &proof, &[])
                .await
                .map(|r| (r.stored(), r.promoted()))
                .map_err(|err| format!("{spelling}: {err}")),
        );
    }
    assert_eq!(
        got[0],
        Ok((true, true)),
        "premise: the first spelling selects the rival"
    );
    assert_eq!(got[1], got[0], "{got:?}");
}
