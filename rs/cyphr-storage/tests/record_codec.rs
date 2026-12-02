//! One encode and one decode per record kind (F17). The engine writes
//! seven kinds of record into the blob store beside the wire blobs
//! (commit, branch and action manifests; revoke, resync, pin and position
//! records). For each kind: the decode of an encode is the value, and the
//! blob of one kind is refused by every other kind's decoder.
//!
//! The blobs under test are the ones a real engine writes (a scenario
//! that produces every kind), so the codec is held to the bytes already
//! stored, not to a value the test invents.
//!
//! Red at eefca3e8: does not compile. The missing API, public (the
//! prefixes already are):
//! - `cyphr_storage::engine::RecordKind`: the seven kinds, with `RecordKind::ALL: [RecordKind; 7]`
//!   and `prefix(self) -> &'static [u8]`;
//! - `cyphr_storage::engine::Record`: a decoded record (`Debug`, `PartialEq`), with `kind(&self) ->
//!   RecordKind`;
//! - `cyphr_storage::engine::decode_record(kind: RecordKind, blob: &[u8]) -> Result<Record,
//!   EngineError>`, which refuses a blob whose prefix is not `kind`'s;
//! - `cyphr_storage::engine::encode_record(record: &Record) -> Result<Vec<u8>, EngineError>`.
//! At that tip each kind is written by its own ad hoc code and read back
//! by its own `strip_prefix` site in `rebuild.rs`, with no function to
//! name.

use std::collections::BTreeMap;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::replay::WireBundle;
use cyphr_storage::blob::BlobStore;
use cyphr_storage::engine::{HeldPosition, Record, RecordKind, decode_record, encode_record};

mod common;
use common::*;

fn wall() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs(),
    )
    .expect("secs")
}

fn naked_revoke(k: &Kp, rvk: i64) -> serde_json::Value {
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": k.alg, "now": rvk, "rvk": rvk, "tmb": k.tmb.to_b64(),
        "typ": "cyphr.me/cyphr/key/revoke"
    }))
    .expect("pay");
    let (sig, _) = coz::sign_json(&pay, &k.alg, &k.prv, &k.pubb).expect("sign");
    serde_json::json!({
        "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay json"),
        "sig": Base64UrlUnpadded::encode_string(&sig),
        "keys": [{"alg": k.alg, "pub": Base64UrlUnpadded::encode_string(&k.pubb)}],
    })
}

fn pop_over(signer: &Kp, id: &str, now: i64) -> serde_json::Value {
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": signer.alg, "id": id, "now": now,
        "tmb": signer.tmb.to_b64(), "typ": "cyphr.me/cyphr/resync/create"
    }))
    .expect("pay");
    let (sig, _) = coz::sign_json(&pay, &signer.alg, &signer.prv, &signer.pubb).expect("sign");
    serde_json::json!({
        "pay": serde_json::from_slice::<serde_json::Value>(&pay).expect("pay json"),
        "sig": Base64UrlUnpadded::encode_string(&sig),
    })
}

fn action_blob(k: &Kp, now: i64) -> Vec<u8> {
    let pay = serde_json::json!({
        "alg": k.alg, "now": now, "tmb": k.tmb.to_b64(), "typ": "cyphr.me/app/post/create",
    });
    let bytes = serde_json::to_vec(&pay).expect("pay");
    let (sig, _) = coz::sign_json(&bytes, &k.alg, &k.prv, &k.pubb).expect("sign");
    serde_json::to_vec(&serde_json::json!({
        "pay": pay, "sig": Base64UrlUnpadded::encode_string(&sig),
    }))
    .expect("blob")
}

/// An engine that has written one record of every kind, and its blobs by
/// kind.
async fn one_of_each() -> BTreeMap<usize, Vec<u8>> {
    let rig = Rig::new(3).await;
    let e = rig.fed(2).await;
    // An action manifest.
    e.submit_commit(
        &rig.id,
        Some(rig.genesis.clone()),
        &WireBundle::actions(vec![action_blob(&rig.golden, NOW + 5)]),
    )
    .await
    .expect("an action");
    // A revoke record, of a key no principal holds.
    e.record_revoke_json(&naked_revoke(&fresh_kp(), NOW), wall())
        .await
        .expect("revoke");
    // A resync record: a proof over the canonical tip.
    let pop = pop_over(
        &rig.golden,
        &rig.states[2].pr_tagged().expect("pr"),
        NOW + 400,
    );
    e.submit_resync_json(&rig.id, &pop, &[])
        .await
        .expect("a resync proof over a held tip");
    // A pin record and a position record.
    let held = HeldPosition {
        pg: rig.id.clone(),
        height: 3,
        tip: rig.states[2].pr().clone(),
        latest_now: NOW + 3,
    };
    e.advance_position("https://peer.example", None, &held, b"evidence")
        .await
        .expect("a verifier's position");
    // A branch manifest: a rival to the third commit, kept as evidence.
    // Last, since a principal in Error takes no further action.
    let rival = rig.line(1, 1, NOW + 100).await;
    let _ = rig.submit(&e, &last(&rival[0])).await;

    let mut by_kind = BTreeMap::new();
    for hash in e.blob_store().iter().await.expect("iter") {
        let blob = e
            .blob_store()
            .get(&hash.expect("hash"))
            .await
            .expect("get")
            .expect("blob");
        for (i, kind) in RecordKind::ALL.iter().enumerate() {
            if blob.starts_with(kind.prefix()) {
                by_kind.entry(i).or_insert(blob.clone());
            }
        }
    }
    by_kind
}

/// The harness holds one blob of each of the seven kinds, so the two
/// properties below range over all of them.
#[tokio::test]
async fn the_scenario_writes_every_record_kind() {
    let blobs = one_of_each().await;
    assert_eq!(
        blobs.keys().copied().collect::<Vec<_>>(),
        (0..RecordKind::ALL.len()).collect::<Vec<_>>(),
        "a kind was never written: {:?}",
        RecordKind::ALL
            .iter()
            .enumerate()
            .filter(|(i, _)| !blobs.contains_key(i))
            .map(|(_, k)| k)
            .collect::<Vec<_>>()
    );
    assert_eq!(RecordKind::ALL.len(), 7);
}

/// Decode of encode is the value, and encode of decode is the stored
/// bytes: one canonical form per kind.
#[tokio::test]
async fn decode_of_encode_is_the_value_for_every_kind() {
    for (i, blob) in one_of_each().await {
        let kind = RecordKind::ALL[i];
        let record = decode_record(kind, &blob)
            .unwrap_or_else(|e| panic!("{kind:?}: the engine's own blob is refused: {e}"));
        assert_eq!(record.kind(), kind);
        let bytes = encode_record(&record).unwrap_or_else(|e| panic!("{kind:?}: encode: {e}"));
        assert_eq!(bytes, blob, "{kind:?}: encode is not the stored form");
        assert_eq!(
            decode_record(kind, &bytes).expect("decodes again"),
            record,
            "{kind:?}: decode of encode"
        );
    }
}

/// A blob of one kind is refused by every other kind's decoder.
#[tokio::test]
async fn a_blob_of_one_kind_is_refused_by_every_other_decoder() {
    let blobs = one_of_each().await;
    for (i, blob) in &blobs {
        for kind in RecordKind::ALL
            .iter()
            .filter(|k| **k != RecordKind::ALL[*i])
        {
            assert!(
                decode_record(*kind, blob).is_err(),
                "a {:?} blob was read as {kind:?}",
                RecordKind::ALL[*i]
            );
        }
    }
}
