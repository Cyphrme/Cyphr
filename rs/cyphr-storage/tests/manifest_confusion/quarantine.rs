//! Unindexable manifests and replayed cozes are quarantined without splitting a czd.

use cyphr_storage::blob::Blake3Hash;
use cyphr_storage::engine::{EngineError, QuarantineReason};
use cyphr_storage::index::Indexer;
use test_fixtures::kit::Kp;

use crate::replay;
use crate::support::{
    engine, fake_pg, forged, genesis_of, load_golden, plant_manifest, principals,
    raw_blobs_disclosing_genesis, submit_as_witness, submit_honest,
};

/// Claim: a manifest the rebuild cannot index is quarantined with a typed
/// reason; it never fails the rebuild or hides the honest manifests beside
/// it, and the report is the same on every run. Here a prefixed blob that is
/// not JSON, and a well-formed manifest naming a blob the store does not
/// hold. Turns red if either aborts the rebuild.
#[tokio::test]
async fn rebuild_quarantines_unindexable_manifests() {
    let e = engine();
    submit_honest(&e, &load_golden("edge_cases", "transaction_replay_order")).await;
    let honest = principals(&e).await;
    let mut garbage = cyphr_storage::engine::COMMIT_MANIFEST_PREFIX.to_vec();
    garbage.extend_from_slice(b"not json");
    cyphr_storage::blob::BlobStore::put(e.blob_store(), &garbage)
        .await
        .unwrap();
    let mut missing = forged(&fake_pg(0x80), 0, 0x81);
    missing.blob_hashes = vec![Blake3Hash::from_bytes([0x82; 32])];
    missing.cozies[0].blob_hash = Blake3Hash::from_bytes([0x82; 32]);
    plant_manifest(&e, &missing).await;

    let first = e
        .rebuild_index_with_report()
        .await
        .expect("rebuild survives");
    let again = e.rebuild_index_with_report().await.expect("and again");
    assert_eq!(first, again, "the report is deterministic");
    let reasons: Vec<_> = first.quarantined.iter().map(|q| &q.reason).collect();
    assert_eq!(reasons.len(), 2, "{first:?}");
    assert!(
        reasons
            .iter()
            .any(|r| matches!(r, QuarantineReason::Malformed(_)))
    );
    assert!(
        reasons
            .iter()
            .any(|r| matches!(r, QuarantineReason::Unsupported(_)))
    );
    assert_eq!(first.indexed, 3, "the honest commits are indexed");
    assert_eq!(principals(&e).await, honest);
}

/// Claim (`/e/{czd}` stays content-addressed): the unsigned `key` member
/// is kept only on a key-introducing coz, so two holders replaying one
/// action with different `key` members store exactly one blob, and the
/// bytes `/e/{czd}` serves are the same whichever holder arrived first
/// and carry no `key`. Turns red if a holder's copy keeps its own `key`
/// (then the served bytes are whatever the first or last replayer chose).
#[tokio::test]
async fn replay_key_member_does_not_split_a_czd_into_two_blobs() {
    let typ = "cyphr.me/action";
    let mut served = Vec::new();
    for attacker_first in [false, true] {
        let e = replay::mem_engine();
        let o = replay::replay_action_ordered(&e, attacker_first, "bob", typ).await;
        assert!(o.victim_push.is_ok(), "{:?}", o.victim_push);
        let holders = e.indexer().resolve_digest_holders(&o.czd).await.unwrap();
        assert_eq!(holders.len(), 2, "both principals hold the action");
        assert_eq!(
            holders[0].blob_hash, holders[1].blob_hash,
            "one czd, two blobs"
        );
        let bytes = e.get_entity(&o.czd).await.unwrap().expect("served");
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(v.get("key").is_none(), "an action keeps no key member");
        served.push(bytes);
    }
    assert_eq!(served[0], served[1], "/e/{{czd}} depends on arrival order");
}

/// Claim (SPEC 2.3.2, "data actions require DT commit inclusion"): a new
/// principal cannot be created by an action-only bundle. The action's
/// disclosed `key` is not kept (an action introduces no key), so with
/// no caller genesis and no `commit/create` in the bundle the push gets a
/// typed refusal and leaves no principal and no tip. Turns red if a
/// disclosed key on an action still bootstraps a principal.
#[tokio::test]
async fn action_only_bundle_cannot_create_a_principal() {
    let e = engine();
    let fx = load_golden("errors", "action_without_genesis_fails");
    let (_, aid) = genesis_of(&fx);
    let blobs: Vec<Vec<u8>> = raw_blobs_disclosing_genesis(&fx, &fx["commits"][0])
        .iter()
        .map(|b| serde_json::to_vec(b).unwrap())
        .collect();
    // The disclosed key rides an action-only bundle: refused, as the
    // server is stricter than the emitter, before it could bootstrap anything.
    let err = submit_as_witness(&e, &aid, &blobs)
        .await
        .expect_err("refused");
    assert!(
        matches!(&err, EngineError::MalformedBlob(why) if why.contains("carries keys") || why.contains("introduced by no coz")),
        "{err:?}"
    );
    // The same actions without the key are the typed refusal: no genesis.
    let bare: Vec<Vec<u8>> = blobs
        .iter()
        .map(|b| {
            let mut v: serde_json::Value = serde_json::from_slice(b).unwrap();
            v.as_object_mut().unwrap().remove("key");
            serde_json::to_vec(&v).unwrap()
        })
        .collect();
    let err = submit_as_witness(&e, &aid, &bare)
        .await
        .expect_err("refused");
    assert!(
        matches!(err, EngineError::Protocol(cyphr::Error::GenesisIncomplete)),
        "{err:?}"
    );
    assert!(e.get_tip(&aid).await.unwrap().is_none());
    assert!(principals(&e).await.is_empty());
}

/// F-E claim: whatever key material a replayer attaches to a replayed
/// key/create, one czd stores one blob. The attacker replays the victim's
/// signed key/create with a `keys` entry carrying a chosen `tag` and `now`
/// (neither is signed); the victim's blob and the attacker's are the same
/// blob, which holds no key, and the stored key keeps only `alg`, `pub`
/// and `tmb`. Turns red if any unsigned key member survives
/// canonicalization.
#[tokio::test]
async fn replayed_key_create_sidecar_cannot_split_the_czd() {
    use crate::replay::*;
    let e = mem_engine();
    let p = pool();
    let (alice, golden, bob) = (
        &Kp::of(&p, "alice"),
        &Kp::of(&p, "golden"),
        &Kp::of(&p, "bob"),
    );
    let (vid, mut vclient) = established(&e, alice).await;
    let (xpb, xsig, xczd) = sign(
        alice,
        serde_json::json!({
            "alg": alice.alg, "id": golden.tmb.to_b64(), "now": T + 10,
            "tmb": alice.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/create"}),
    );
    let honest = blob(&xpb, &xsig, Some(kj(golden)));
    let mut sidecar = kj(golden);
    sidecar["tag"] = "ATTACKER-CHOSEN".into();
    sidecar["now"] = 1.into();
    let evil = blob(&xpb, &xsig, Some(sidecar));
    let mut vs = vclient.begin_commit();
    vs.verify_and_apply(&xpb, &xsig, xczd.clone(), Some(golden.key()))
        .unwrap();
    let vc = vs
        .finalize_with_software(&alice.signer(), T + 11, "cyphr.me")
        .await
        .unwrap();
    let victim = push(&e, &vid, &[honest, cc_blob(vc)]).await.unwrap();

    let (aid, mut aclient) = attacker_with_victim_key(&e).await;
    let mut s = aclient.begin_commit();
    s.verify_and_apply(&xpb, &xsig, xczd, Some(golden.key()))
        .unwrap();
    let c = s
        .finalize_with_software(&bob.signer(), T + 12, "cyphr.me")
        .await
        .unwrap();
    let attacker = push(&e, &aid, &[evil, cc_blob(c)]).await.unwrap();

    assert_eq!(
        victim.blob_hashes()[0],
        attacker.blob_hashes()[0],
        "one czd, two blobs"
    );
    let stored = cyphr_storage::blob::BlobStore::get(e.blob_store(), &victim.blob_hashes()[0])
        .await
        .unwrap()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&stored).unwrap();
    assert!(v.get("key").is_none(), "a stored coz holds no key: {v}");
    let served = e.get_patch(&aid, None, None).await.unwrap();
    let keys = &served.entries.last().unwrap().bundle.wire().keys;
    assert_eq!(keys.len(), 1, "{keys:?}");
    assert!(
        keys[0].tag.is_none() && keys[0].now.is_none(),
        "unsigned key members kept: {keys:?}"
    );
}

/// F-F claim: a `commit/create` keeps no `key` (it introduces none; a
/// genesis is read only from its commit's `key/create`s, SPEC 5.1). A
/// relayer attaches Bob's self-consistent key to the victim's signed
/// later `commit/create`; it must be stored without it. Turns red if a
/// foreign key survives on a commit/create.
#[tokio::test]
async fn relayed_commit_create_cannot_carry_a_foreign_key() {
    use crate::replay::*;
    let e = mem_engine();
    let p = pool();
    let (alice, golden, bob) = (
        &Kp::of(&p, "alice"),
        &Kp::of(&p, "golden"),
        &Kp::of(&p, "bob"),
    );
    let (vid, mut vclient) = established(&e, alice).await;
    let (xpb, xsig, xczd) = sign(
        alice,
        serde_json::json!({
            "alg": alice.alg, "id": golden.tmb.to_b64(), "now": T + 10,
            "tmb": alice.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/create"}),
    );
    let x = blob(&xpb, &xsig, Some(kj(golden)));
    let mut s = vclient.begin_commit();
    s.verify_and_apply(&xpb, &xsig, xczd, Some(golden.key()))
        .unwrap();
    let c = s
        .finalize_with_software(&alice.signer(), T + 11, "cyphr.me")
        .await
        .unwrap();
    push(&e, &vid, &[x, cc_blob(c)]).await.unwrap();

    let (dpb, dsig, dczd) = sign(
        alice,
        serde_json::json!({
            "alg": alice.alg, "id": golden.tmb.to_b64(), "now": T + 20,
            "tmb": alice.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/delete"}),
    );
    let del = blob(&dpb, &dsig, None);
    let mut s = vclient.begin_commit();
    s.verify_and_apply(&dpb, &dsig, dczd, None).unwrap();
    let c = s
        .finalize_with_software(&alice.signer(), T + 21, "cyphr.me")
        .await
        .unwrap();
    let mut relayed_cc: serde_json::Value = serde_json::from_slice(&cc_blob(c)).unwrap();
    relayed_cc["key"] = kj(bob);
    let relayed_cc = serde_json::to_vec(&relayed_cc).unwrap();
    // The server is stricter than the emitter: a key no coz of the commit
    // introduces is refused, so none is kept.
    let relayed = push(&e, &vid, &[del, relayed_cc]).await;
    assert!(
        matches!(&relayed, Err(EngineError::MalformedBlob(why)) if why.contains("introduced by no coz")),
        "a foreign key was relayed: {relayed:?}"
    );
    let served = e.get_patch(&vid, None, None).await.unwrap();
    let keys = &served.entries.last().unwrap().bundle.wire().keys;
    assert!(
        keys.iter().all(|k| k.tmb != bob.tmb.to_b64()),
        "a foreign key was kept for the commit: {keys:?}"
    );
}
