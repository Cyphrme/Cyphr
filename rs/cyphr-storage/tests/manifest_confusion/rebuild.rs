//! Rebuild quarantines manifest-shaped or unbound blobs, under hostile inputs.

use cyphr_storage::blob::Blake3Hash;
use cyphr_storage::engine::QuarantineReason;
use cyphr_storage::index::Indexer;
use proptest::prelude::*;

use crate::support::{
    Engine, Hostile, MANIFEST_KIND, config, craft, engine, fake_digest, fake_pg, fake_tagged,
    forged, genesis_of, hostile, load_golden, plant_manifest, principals, push_genesis, raw_blobs,
    submit, submit_honest,
};

/// c-i1. Claim: a manifest-shaped blob in the wire store (a forged coz,
/// or one a pushed blob could be made to be) is never read as a manifest
/// and never halts a rebuild: it is quarantined, the rebuild continues,
/// and nothing is indexed from it. Turns red if: rebuild indexes it,
/// ignores it without a report, or fails whole.
#[tokio::test]
async fn rebuild_quarantines_manifest_shaped_wire_blobs() {
    let e = engine();
    let legacy = serde_json::to_vec(&serde_json::json!({
        "kind": MANIFEST_KIND,
        "commit": forged(&fake_pg(0x60), 0, 0x61),
    }))
    .unwrap();
    cyphr_storage::blob::BlobStore::put(e.blob_store(), &legacy)
        .await
        .unwrap();

    let report = e
        .rebuild_index_with_report()
        .await
        .expect("a manifest-shaped wire blob does not fail the rebuild");
    assert!(
        report.quarantined.iter().any(|q| matches!(
            q.reason,
            cyphr_storage::engine::QuarantineReason::Malformed(_)
        )),
        "it is quarantined: {:?}",
        report.quarantined
    );
    assert!(principals(&e).await.is_empty());
    assert!(e.indexer().get_tip(&fake_pg(0x60)).await.unwrap().is_none());
}

/// The index state a hostile blob could try to move.
async fn snapshot(e: &Engine, probes: &[String]) -> String {
    let mut lines = Vec::new();
    for p in principals(e).await {
        let tip = e.indexer().get_tip(&p.0).await.unwrap();
        let mut chain = e
            .indexer()
            .get_commit_chain(&p.0, None, None)
            .await
            .unwrap();
        // The manifest a commit names carries the time it was first seen,
        // so two ingests of one history name different manifests; every
        // other field of the commit is what a hostile blob could move.
        for c in &mut chain {
            c.manifest = None;
        }
        lines.push(format!("{p:?} {tip:?} {chain:?}"));
    }
    for d in probes {
        let alias = match d.parse::<cyphr::PrincipalGenesis>() {
            Ok(pg) => e.indexer().get_tip(&pg).await.unwrap(),
            Err(_) => None,
        };
        let entity = match d.parse::<cyphr::state::TaggedDigest>() {
            Ok(t) => e.indexer().resolve_digest(&t).await.unwrap(),
            Err(_) => None,
        };
        lines.push(format!("{d} {alias:?} {entity:?}"));
    }
    lines.join("\n")
}

/// Serialize `blobs` with the manifest members; optionally spell the
/// `kind` key with a JSON escape so no byte-string match can find it.
fn craft_with(
    blobs: Vec<serde_json::Value>,
    h: &Hostile,
    victim: &cyphr::PrincipalGenesis,
    own: &cyphr::PrincipalGenesis,
) -> Vec<Vec<u8>> {
    let target = [victim.clone(), own.clone(), fake_pg(0x70)][h.target].clone();
    let mut commit = forged(&target, h.sequence, h.tag);
    if h.pg_victim {
        commit.pg = vec![victim.clone(), fake_pg(h.tag ^ 9)];
    }
    let mut bytes = craft(blobs, &commit);
    if h.escaped_key {
        let last = bytes.last_mut().unwrap();
        let text = String::from_utf8(std::mem::take(last)).unwrap();
        *last = text.replacen("\"kind\"", "\"\\u006bind\"", 1).into_bytes();
    }
    bytes
}

/// Run honest victim history plus the attacker's three commits, each
/// optionally carrying a hostile manifest-shaped blob.
async fn run(
    plan: &[Option<Hostile>],
    hostile_on: bool,
) -> (Engine, cyphr::PrincipalGenesis, Vec<String>) {
    let e = engine();
    let (_, victim) =
        submit_honest(&e, &load_golden("edge_cases", "transaction_replay_order")).await;
    let fx = load_golden("mutations", "transaction_sequence_replay");
    let (g, aid) = genesis_of(&fx);
    for (i, c) in fx["commits"].as_array().unwrap().iter().enumerate() {
        let honest = raw_blobs(c);
        let blobs = match plan.get(i).cloned().flatten() {
            Some(h) if hostile_on => craft_with(honest, &h, &victim, &aid),
            _ => honest
                .iter()
                .map(|b| serde_json::to_vec(b).unwrap())
                .collect(),
        };
        let _ = submit(&e, &aid, &g, &blobs).await;
    }
    let probes = (0u8..16)
        .map(fake_digest)
        .chain([victim.to_string()])
        .collect();
    (e, victim, probes)
}

proptest! {
    #![proptest_config(config())]

    /// Claim: rebuild trusts only what the blobs
    /// support. For random hostile manifest-shaped members on random
    /// commits of an honest history (random target principal, sequence,
    /// forged PG alias, escaped member spelling): the index after ingest
    /// equals the index of the same history without hostile members, and
    /// equals the index after a scratch rebuild; no probed forged digest or
    /// alias resolves. Turns red if: any hostile member moves a tip, alias
    /// or digest, at ingest or on rebuild.
    #[test]
    fn rebuild_ignores_hostile_manifest_shaped_blobs(
        plan in proptest::collection::vec(hostile(), 3),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(async {
            let (attacked, _, probes) = run(&plan, true).await;
            let (clean, _, _) = run(&plan, false).await;
            let ingest = snapshot(&attacked, &probes).await;
            prop_assert_eq!(&ingest, &snapshot(&clean, &probes).await);

            attacked.rebuild_index_from_manifests().await.unwrap();
            prop_assert_eq!(&ingest, &snapshot(&attacked, &probes).await);
            attacked.rebuild_index_from_scratch().await.unwrap();
            prop_assert_eq!(&ingest, &snapshot(&attacked, &probes).await);
            Ok(())
        })?;
    }
}

/// Claim: rebuild binds each principal's manifests to the blobs they name:
/// a prefixed manifest whose principal id is not the genesis-derived id of
/// its sequence-0 blobs is quarantined with a typed reason and indexes nothing, while the rest of
/// the store rebuilds. Turns red if: a manifest naming real blobs re-points a principal (here
/// a phantom id) without any replay.
#[tokio::test]
async fn rebuild_quarantines_manifest_not_bound_to_its_blobs() {
    let e = engine();
    submit_honest(&e, &load_golden("edge_cases", "transaction_replay_order")).await;
    let fx = load_golden("mutations", "transaction_sequence_replay");
    // Genuine coz blobs that no manifest owns, so only the binding check
    // (not the index's digest-conflict check) can refuse the manifest.
    // They are a genesis commit's `key/create`, `principal/create` and
    // closing `commit/create`, which disclose a genesis (SPEC 5.1), so the
    // binding check derives the key they bind and refuses the phantom id.
    let mut genuine = Vec::new();
    for b in raw_blobs(&fx["commits"][0]).iter().take(3) {
        let bytes = serde_json::to_vec(b).unwrap();
        genuine.push(
            cyphr_storage::blob::BlobStore::put(e.blob_store(), &bytes)
                .await
                .unwrap(),
        );
    }
    let phantom = fake_pg(0x70);
    let mut foreign = forged(&phantom, 0, 0x71);
    for czd in [0x72, 0x73] {
        let mut more = foreign.cozies[0].clone();
        more.czd = fake_tagged(czd);
        foreign.cozies.push(more);
    }
    for (coz, hash) in foreign.cozies.iter_mut().zip(&genuine) {
        coz.blob_hash = *hash;
    }
    foreign.blob_hashes = genuine;
    plant_manifest(&e, &foreign).await;

    let report = e
        .rebuild_index_with_report()
        .await
        .expect("rebuild survives");
    assert_eq!(report.quarantined.len(), 1, "{report:?}");
    assert!(
        matches!(report.quarantined[0].reason, QuarantineReason::Unbound(_)),
        "{report:?}"
    );
    assert_eq!(report.quarantined[0].principal_id.as_ref(), Some(&phantom));
    assert!(
        principals(&e).await.iter().any(|p| p.0 != phantom),
        "the honest principal still rebuilt"
    );
    assert!(e.indexer().get_tip(&phantom).await.unwrap().is_none());
    assert!(principals(&e).await.iter().all(|p| p.0 != phantom));
}

/// Hostile-input shapes for the single-writer property: arbitrary bytes,
/// and bytes that open with the manifest prefix or a manifest-shaped JSON.
fn hostile_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..64),
        proptest::collection::vec(any::<u8>(), 0..32).prop_map(|mut tail| {
            let mut v = cyphr_storage::engine::COMMIT_MANIFEST_PREFIX.to_vec();
            v.append(&mut tail);
            v
        }),
        Just(format!(r#"{{"kind":"{MANIFEST_KIND}","commit":{{}}}}"#).into_bytes()),
    ]
}

proptest! {
    #![proptest_config(config())]

    /// Claim: only the engine's manifest writer ever stores a blob that
    /// starts with the manifest prefix. Over honest commits plus arbitrary
    /// hostile submissions on every path that stores caller bytes (a
    /// transaction bundle and an action-only bundle, each with hostile
    /// bytes in any slot), the stored prefixed blobs are exactly one per
    /// accepted commit and every other stored blob is a canonical coz
    /// (a JSON object of pay, sig and key only). Import and export take no
    /// blob store, so by type they cannot write one. Turns red if: any
    /// path stores caller bytes verbatim or writes a prefixed blob.
    #[test]
    fn rebuild_prefixed_blobs_only_from_the_manifest_writer(
        junk in proptest::collection::vec(hostile_bytes(), 1..4),
        slot in 0usize..3,
    ) {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(async {
            let e = engine();
            let mut accepted = 0usize;
            let tx = load_golden("edge_cases", "transaction_replay_order");
            let (g, id) = genesis_of(&tx);
            for c in tx["commits"].as_array().unwrap() {
                let mut blobs: Vec<Vec<u8>> = raw_blobs(c)
                    .iter()
                    .map(|b| serde_json::to_vec(b).unwrap())
                    .collect();
                for (i, j) in junk.iter().enumerate() {
                    let at = (slot + i) % (blobs.len() + 1);
                    blobs.insert(at, j.clone());
                }
                if submit(&e, &id, &g, &blobs).await.is_ok() {
                    accepted += 1;
                }
                let clean: Vec<Vec<u8>> = raw_blobs(c)
                    .iter()
                    .map(|b| serde_json::to_vec(b).unwrap())
                    .collect();
                if submit(&e, &id, &g, &clean).await.is_ok() {
                    accepted += 1;
                }
            }
            let act = load_golden("actions", "action_alone_leaves_pr");
            let (ag, aid) = push_genesis(&e, &act).await;
            accepted += 1;
            let mut blobs: Vec<Vec<u8>> = raw_blobs(&act["commits"][1])
                .iter()
                .map(|b| serde_json::to_vec(b).unwrap())
                .collect();
            blobs.extend(junk.iter().cloned());
            let _ = submit(&e, &aid, &ag, &blobs).await;
            let clean: Vec<Vec<u8>> = raw_blobs(&act["commits"][1])
                .iter()
                .map(|b| serde_json::to_vec(b).unwrap())
                .collect();
            let _ = submit(&e, &aid, &ag, &clean).await;

            let store = e.blob_store();
            let hashes: Vec<Blake3Hash> = cyphr_storage::blob::BlobStore::iter(store)
                .await
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            let (mut prefixed, mut wire) = (0usize, 0usize);
            for h in hashes {
                let data = cyphr_storage::blob::BlobStore::get(store, &h)
                    .await
                    .unwrap()
                    .unwrap();
                if data.starts_with(cyphr_storage::engine::COMMIT_MANIFEST_PREFIX) {
                    prefixed += 1;
                } else if data.starts_with(cyphr_storage::engine::ACTION_MANIFEST_PREFIX) {
                    // An accepted action-only bundle's record; not a commit.
                } else {
                    wire += 1;
                    let v: serde_json::Value = serde_json::from_slice(&data).unwrap();
                    prop_assert_eq!(data[0], 0x7b);
                    for k in v.as_object().unwrap().keys() {
                        prop_assert!(["pay", "sig", "key"].contains(&k.as_str()), "member {}", k);
                    }
                }
            }
            prop_assert_eq!(prefixed, accepted);
            prop_assert!(wire > 0);
            Ok(())
        })?;
    }
}
