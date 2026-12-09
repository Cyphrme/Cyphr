//! A crafted caller blob cannot pass as a manifest through any ingest path.

use cyphr_storage::index::Indexer;

use crate::support::{
    craft, engine, fake_digest, fake_pg, forged, genesis_of, load_golden, principals, push_genesis,
    raw_blobs, raw_blobs_disclosing_genesis, submit, submit_as_witness, submit_honest,
};

/// engine-level scenario, transaction path (also witness sync's
/// path). Attacker principal A's validly signed commit carries a forged
/// manifest naming the honest principal B. Mutant caught: today's
/// rebuild, and any fix that keys trust on `kind` alone.
#[tokio::test]
async fn crafted_transaction_blob_cannot_rewrite_another_principals_tip() {
    let e = engine();
    let victim_fx = load_golden("edge_cases", "transaction_replay_order");
    let (_, victim) = submit_honest(&e, &victim_fx).await;
    let before = e.get_tip(&victim).await.unwrap().unwrap();
    let before_others = principals(&e).await;

    let attacker_fx = load_golden("mutations", "transaction_sequence_replay");
    let (ag, aid) = genesis_of(&attacker_fx);
    let first = &attacker_fx["commits"][0];
    let blobs = craft(raw_blobs(first), &forged(&before.principal_id, 2, 0x10));
    let _accepted_or_refused = submit(&e, &aid, &ag, &blobs).await;

    e.rebuild_index_from_manifests().await.unwrap();

    assert_eq!(
        e.get_tip(&victim).await.unwrap().unwrap(),
        before,
        "victim tip untouched"
    );
    let others: Vec<_> = principals(&e)
        .await
        .into_iter()
        .filter(|p| p.0 != aid)
        .collect();
    assert_eq!(others, before_others);
}

/// engine-level scenario, action-only path. An action-only
/// bundle is stored raw with no manifest of its own, yet its blob lands in
/// the manifest-scanned store. A forged manifest in a signed action must
/// not invent a principal. Mutant caught: a fix that guards only the
/// transaction path, and the "only unindexed principals" non-fix (the
/// phantom is unindexed).
#[tokio::test]
async fn crafted_action_blob_cannot_invent_a_principal() {
    let e = engine();
    let victim_fx = load_golden("edge_cases", "transaction_replay_order");
    let (_, victim) = submit_honest(&e, &victim_fx).await;
    let before = e.get_tip(&victim).await.unwrap().unwrap();
    let phantom = fake_pg(0x20);

    let fx = load_golden("actions", "action_alone_leaves_pr");
    let (ag, aid) = push_genesis(&e, &fx).await;
    let blobs = craft(raw_blobs(&fx["commits"][1]), &forged(&phantom, 0, 0x21));
    let _accepted_or_refused = submit(&e, &aid, &ag, &blobs).await;

    e.rebuild_index_from_manifests().await.unwrap();

    assert!(
        e.get_tip(&phantom).await.unwrap().is_none(),
        "phantom principal must have no tip"
    );
    assert!(principals(&e).await.iter().all(|p| p.0 != phantom));
    assert_eq!(e.get_tip(&victim).await.unwrap().unwrap(), before);

    // Scratch variant: after `clear`, nothing is indexed, so a
    // "trust only unindexed principals" non-fix would accept the phantom.
    e.rebuild_index_from_scratch().await.unwrap();
    assert!(
        e.get_tip(&phantom).await.unwrap().is_none(),
        "phantom survives a scratch rebuild"
    );
}

/// Green control. Claim: rebuild recovers EXACTLY the engine's own
/// manifests (one per honest commit, 4 + 3 here, each chain's genesis
/// commit included) and a scratch rebuild
/// restores byte-equal tips and principal list. Mutants caught: a rebuild
/// blinded to manifests (count 0 / tips lost after clear), over- or
/// under-counting, and a rebuild that perturbs honest state.
#[tokio::test]
async fn rebuild_recovers_exactly_the_honest_manifests() {
    let e = engine();
    let (_, a) = submit_honest(&e, &load_golden("mutations", "transaction_sequence_replay")).await;
    let (_, b) = submit_honest(&e, &load_golden("edge_cases", "transaction_replay_order")).await;
    let (ta, tb, listed) = (
        e.get_tip(&a).await.unwrap().unwrap(),
        e.get_tip(&b).await.unwrap().unwrap(),
        principals(&e).await,
    );
    assert_eq!((ta.commit_count, tb.commit_count), (4, 3));

    assert_eq!(e.rebuild_index_from_manifests().await.unwrap(), 7);
    assert_eq!(e.rebuild_index_from_scratch().await.unwrap(), 7);
    assert_eq!(e.get_tip(&a).await.unwrap().unwrap(), ta);
    assert_eq!(e.get_tip(&b).await.unwrap().unwrap(), tb);
    assert_eq!(principals(&e).await, listed);
}

/// engine-level scenario, witness-sync call shape. Claim: a
/// manifest-shaped member on a coz the witness replicates from an
/// authority cannot move any tip on rebuild: not the victim's, not the
/// replicating principal's own. Turns red if: rebuild trusts the member.
#[tokio::test]
async fn via_witness_sync_crafted_blob_cannot_move_any_tip() {
    let e = engine();
    let victim_fx = load_golden("edge_cases", "transaction_replay_order");
    let (_, victim) = submit_honest(&e, &victim_fx).await;
    let attacker_fx = load_golden("mutations", "transaction_sequence_replay");
    let (_, aid) = genesis_of(&attacker_fx);
    let first: Vec<Vec<u8>> =
        raw_blobs_disclosing_genesis(&attacker_fx, &attacker_fx["commits"][0])
            .iter()
            .map(|b| serde_json::to_vec(b).unwrap())
            .collect();
    submit_as_witness(&e, &aid, &first).await.expect("commit 0");
    let (victim_tip, own_tip) = (
        e.get_tip(&victim).await.unwrap().unwrap(),
        e.get_tip(&aid).await.unwrap().unwrap(),
    );

    // Commit 1 arrives by witness sync, forging a rewind of its own
    // principal and a rewrite of the victim.
    for target in [&victim, &aid] {
        let blobs = craft(
            raw_blobs_disclosing_genesis(&attacker_fx, &attacker_fx["commits"][1]),
            &forged(target, 0, 0x30),
        );
        let _accepted_or_refused = submit_as_witness(&e, &aid, &blobs).await;
    }
    let own_after_ingest = e.get_tip(&aid).await.unwrap().unwrap();

    e.rebuild_index_from_manifests().await.unwrap();
    e.rebuild_index_from_scratch().await.unwrap();

    assert_eq!(e.get_tip(&victim).await.unwrap().unwrap(), victim_tip);
    assert_eq!(
        e.get_tip(&aid).await.unwrap().unwrap(),
        own_after_ingest,
        "own tip must be what ingest computed, not a forged value"
    );
    assert!(own_after_ingest.commit_count >= own_tip.commit_count);
}

/// engine-level scenario, action-only call shape with no caller
/// genesis. Claim: a manifest-shaped action blob cannot plant a PG alias
/// that resolves to the victim, nor a digest, on rebuild. Turns red if:
/// rebuild indexes the forged `pg` or digests.
#[tokio::test]
async fn via_action_only_bundle_cannot_plant_aliases_or_digests() {
    let e = engine();
    let victim_fx = load_golden("edge_cases", "transaction_replay_order");
    let (_, victim) = submit_honest(&e, &victim_fx).await;
    let fx = load_golden("actions", "action_alone_leaves_pr");
    let (_, aid) = push_genesis(&e, &fx).await;
    let own = e.get_tip(&aid).await.unwrap();
    let before = principals(&e).await;

    let mut hostile = forged(&aid, 0, 0x40);
    hostile.pg = vec![victim.clone(), fake_pg(0x41)];
    let blobs = craft(
        raw_blobs_disclosing_genesis(&fx, &fx["commits"][1]),
        &hostile,
    );
    let _accepted_or_refused = submit_as_witness(&e, &aid, &blobs).await;

    e.rebuild_index_from_scratch().await.unwrap();

    assert!(e.get_tip(&fake_pg(0x41)).await.unwrap().is_none());
    assert_eq!(
        e.get_tip(&victim).await.unwrap().unwrap().principal_id,
        victim,
        "the victim id must still name the victim"
    );
    assert_eq!(
        e.get_tip(&aid).await.unwrap(),
        own,
        "an action moves no tip of its own principal"
    );
    assert_eq!(principals(&e).await, before);
    for tag in [0x40u8, 0x41, 0x42, 0x43, 0x44, 0x45] {
        let d: cyphr::state::TaggedDigest = fake_digest(tag).parse().unwrap();
        assert!(e.indexer().resolve_digest(&d).await.unwrap().is_none());
    }
}
