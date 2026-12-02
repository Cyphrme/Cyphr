//! Data actions are read from storage, not held by the engine: no map of
//! every accepted action bundle (D4), a per-action size cap, and the
//! ceiling still bounds them.
//!
//! Red at eefca3e8:
//! - `an_action_over_the_cap_is_refused` fails on its assertion (the engine stores any size);
//! - `actions_do_not_grow_what_the_engine_holds` does not compile:
//!   `StorageEngine::action_cache_len` (test-utils; the number of action bundles the engine holds
//!   in memory) is missing. It must count the real structure, whatever replaces `ActionStore`; if
//!   the structure is gone the accessor returns what the engine still holds per action (0), and the
//!   test stays as the regression that none comes back.
//!
//! Not red, and kept as controls: an action up to the cap is read back
//! byte for byte, and the ceiling already refuses an action that would
//! pass it (`store_actions` calls `ensure_room`).
//!
//! The "quota" half of the frame's red test 2 has no storage seam: the
//! per-principal count quota lives in `cyphr-server/src/rate_limit.rs`
//! and reads the index's commit count, so it belongs to node V.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::replay::WireBundle;
use cyphr_storage::engine::EngineError;
use proptest::prelude::*;

mod common;
use common::*;

/// The per-action size cap, in bytes of the wire blob: the frame's default.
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
        let (sig, _) = coz::sign_json(&bytes, &k.alg, &k.prv, &k.pubb).expect("sign");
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
            e.submit_commit(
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
        .submit_commit(
            &rig.id,
            Some(rig.genesis.clone()),
            &WireBundle::actions(vec![blob]),
        )
        .await;
    assert!(answer.is_err(), "an over-cap action was accepted");
    assert_eq!(e.stored_bytes(), before, "a refusal stores nothing");
    assert!(stored_actions(&rig, &e).await.is_empty());
}

/// What the engine holds in memory for actions is the same whether it has
/// taken 1, 100 or 10,000 of them.
#[tokio::test(flavor = "multi_thread")]
async fn actions_do_not_grow_what_the_engine_holds() {
    let mut held = Vec::new();
    for (n, per_bundle) in [(1usize, 1usize), (100, 1), (10_000, 5_000)] {
        let rig = Rig::new(1).await;
        let e = rig.fed(0).await;
        let mut at = NOW + 10;
        for _ in 0..(n / per_bundle) {
            let blobs: Vec<_> = (0..per_bundle)
                .map(|_| {
                    at += 1;
                    action_of_len(&rig.golden, at, 0)
                })
                .collect();
            e.submit_commit(
                &rig.id,
                Some(rig.genesis.clone()),
                &WireBundle::actions(blobs),
            )
            .await
            .expect("an action is accepted");
        }
        held.push((n, e.action_cache_len()));
    }
    assert!(
        held.windows(2).all(|w| w[0].1 == w[1].1),
        "memory held for actions varies with their number (n, bundles held): {held:?}"
    );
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
        .submit_commit(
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
    e.submit_commit(
        &rig.id,
        Some(rig.genesis.clone()),
        &WireBundle::actions(vec![blob]),
    )
    .await
    .expect("with room, the same action is accepted");
}
