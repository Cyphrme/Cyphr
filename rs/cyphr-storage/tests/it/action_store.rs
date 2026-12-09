//! Data actions are read from storage, not held by the engine: a
//! per-action size cap, and the ceiling still bounds them. An action up to
//! the cap is read back byte for byte, and the ceiling refuses an action
//! that would pass it (`store_actions` calls `ensure_room`).
//!
//! The per-principal count quota has no storage seam: it lives in
//! `cyphr-server/src/rate_limit.rs` and reads the index's commit count.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::replay::WireBundle;
use cyphr_storage::engine::EngineError;
use proptest::prelude::*;
use test_fixtures::PushWire as _;

use crate::common::*;

/// The per-action size cap, in bytes of the wire blob.
const CAP: usize = 64 * 1024;

/// A data action by `k` at `now` whose wire blob is exactly `len` bytes
/// (`msg` pads it), or the shortest one when `len` is smaller.
fn action_of_len(k: &Kp, now: i64, len: usize) -> Vec<u8> {
    let build = |pad: usize| {
        let pay = serde_json::json!({
            "alg": k.alg, "msg": "x".repeat(pad), "now": now, "tmb": k.tmb.to_b64(),
            "typ": "cyphr.me/app/post/create",
        });
        let bytes = serde_json::to_vec(&pay).expect("pay");
        let (sig, _) = test_fixtures::sign_unchecked(&k.alg, k.prv(), &bytes).expect("sign");
        serde_json::to_vec(&serde_json::json!({
            "pay": pay, "sig": Base64UrlUnpadded::encode_string(&sig),
        }))
        .expect("blob")
    };
    let shortest = build(0);
    build(len.saturating_sub(shortest.len()))
}

fn run<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
        .block_on(f)
}

async fn stored_actions(rig: &Rig, e: &Engine) -> Vec<Vec<Vec<u8>>> {
    e.get_patch(&rig.id, None, None)
        .await
        .expect("patch")
        .actions
        .into_iter()
        .map(|a| a.blobs)
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(12))]

    /// An action of any size up to the cap is stored and read back
    /// byte for byte (the bytes the engine serves are the bytes pushed).
    #[test]
    fn an_action_up_to_the_cap_reads_back_byte_equal(
        len in prop_oneof![1usize..2_000, (CAP - 64)..=CAP],
    ) {
        run(async {
            let rig = Rig::new(1).await;
            let e = rig.fed(0).await;
            let blob = action_of_len(&rig.golden, NOW + 10, len);
            prop_assert!(blob.len() <= CAP);
            e.push_wire(
                &rig.id,
                Some(rig.genesis.clone()),
                &WireBundle::actions(vec![blob.clone()]),
            )
            .await
            .expect("an action up to the cap is accepted");
            prop_assert_eq!(stored_actions(&rig, &e).await, vec![vec![blob]]);
            Ok(())
        })?;
    }
}

/// One byte over the cap is refused and nothing of it is stored.
#[tokio::test]
async fn an_action_over_the_cap_is_refused() {
    let rig = Rig::new(1).await;
    let e = rig.fed(0).await;
    let before = e.stored_bytes();
    let blob = action_of_len(&rig.golden, NOW + 10, CAP + 1);
    assert_eq!(blob.len(), CAP + 1, "the harness builds the exact size");
    let answer = e
        .push_wire(
            &rig.id,
            Some(rig.genesis.clone()),
            &WireBundle::actions(vec![blob]),
        )
        .await;
    assert!(answer.is_err(), "an over-cap action was accepted");
    assert_eq!(e.stored_bytes(), before, "a refusal stores nothing");
    assert!(stored_actions(&rig, &e).await.is_empty());
}

/// Control: the ceiling refuses an action that would pass it, storing
/// nothing; an action under it is accepted.
#[tokio::test]
async fn an_action_that_passes_the_ceiling_is_refused() {
    let rig = Rig::new(1).await;
    let mut e = rig.fed(0).await;
    let blob = action_of_len(&rig.golden, NOW + 10, 4_000);
    e.set_storage_ceiling(Some(e.stored_bytes() + 1_000));
    let before = e.stored_bytes();
    let answer = e
        .push_wire(
            &rig.id,
            Some(rig.genesis.clone()),
            &WireBundle::actions(vec![blob.clone()]),
        )
        .await;
    assert!(
        matches!(answer, Err(EngineError::StorageFull { .. })),
        "{answer:?}"
    );
    assert_eq!(e.stored_bytes(), before);
    e.set_storage_ceiling(None);
    e.push_wire(
        &rig.id,
        Some(rig.genesis.clone()),
        &WireBundle::actions(vec![blob]),
    )
    .await
    .expect("with room, the same action is accepted");
}

/// Claim: a data action is indexed as an action, whatever its `typ`
/// (`cyphr.me/app/post/create` names no "action"), at ingest and after a
/// rebuild.
///
/// Turns red if: the label is read off the `typ` string, so an action of
/// an ordinary application type is held as a transaction.
#[tokio::test]
async fn a_data_action_is_held_as_an_action_whatever_its_typ() {
    use cyphr_storage::index::{EntityType, Indexer as _};
    let rig = Rig::new(1).await;
    let e = rig.fed(0).await;
    let blob = action_of_len(&rig.golden, NOW + 10, 0);
    e.push_wire(
        &rig.id,
        Some(rig.genesis.clone()),
        &WireBundle::actions(vec![blob.clone()]),
    )
    .await
    .expect("the action is accepted");

    let v: serde_json::Value = serde_json::from_slice(&blob).expect("blob");
    let pay = serde_json::to_vec(&v["pay"]).expect("pay");
    let sig = Base64UrlUnpadded::decode_vec(v["sig"].as_str().expect("sig")).expect("sig");
    let alg = rig.golden.alg.clone();
    let cad = coz::canonical_hash_for_alg(&pay, &alg, None).expect("cad");
    let czd = coz::czd_for_alg(&cad, &sig, &alg).expect("czd");
    let czd = cyphr::state::TaggedDigest::new(rig.golden.key().hash_alg(), czd.as_bytes().to_vec())
        .expect("czd digest");

    let labels = async |e: &Engine| {
        e.indexer()
            .resolve_digest_holders(&czd)
            .await
            .expect("holders")
            .iter()
            .map(|h| h.entity_type)
            .collect::<Vec<_>>()
    };
    assert_eq!(labels(&e).await, [EntityType::Action], "at ingest");
    e.rebuild_index_from_scratch().await.expect("rebuild");
    assert_eq!(labels(&e).await, [EntityType::Action], "after a rebuild");
}
