//! The CLI verifier's `VerifierStore`, over a real engine on disk: the same
//! conformance suite the server's store passes, run
//! over the CLI's own thin adapter. The logic is in the engine; the adapter
//! converts types and errors and nothing else, so both adapters meet one
//! contract.
//!
//! Names assumed, as in `cyphr-server/tests/verifier_store.rs`:
//! `cyphr_cli::commands::verifier::CliStore<B, I, S = MemoryStorage>`, built
//! by `CliStore::new(Arc<StorageEngine<B, I, S>>)`.

#[path = "../../cyphr-net/tests/common/mod.rs"]
mod common;
#[path = "../../cyphr-server/tests/common/disk_store.rs"]
mod disk_store;
#[path = "../../cyphr-server/tests/common/faulty.rs"]
mod faulty;
#[path = "../../cyphr-net/tests/common/gossip.rs"]
mod gossip;
#[path = "../../cyphr-net/tests/common/store_conformance.rs"]
mod store_conformance;

use std::marker::PhantomData;
use std::sync::Arc;

use common::{Chain, Kp, naked_revoke};
use cyphr_net::gossip::{PinError, VerifierStore};
use cyphr_net::{Anchor, ExchangeBundle, Record, import_bundle, verify_patch_body};
use disk_store::{Adapter, Disk, Eng, Held};
use gossip::rig_clock;

type CliStore = cyphr_cli::commands::verifier::CliStore<
    faulty::FaultBlobs<cyphr_blob_fjall::FjallBlobStore>,
    faulty::Faulty<cyphr_index_fjall::FjallIndexer>,
>;

impl Adapter for CliStore {
    fn over(engine: Arc<Eng>) -> Self {
        cyphr_cli::commands::verifier::CliStore::new(engine)
    }
}

crate::store_conformance!(Disk::<CliStore>(PhantomData));

/// Claim (I1): the fork evidence a store kept is in the blob store, so an
/// index lost and rebuilt from the blobs reads back the same items and the
/// same overflow fact.
///
/// Turns red if a fork record is not refilled by a rebuild, or the rebuilt
/// store reads another set.
#[tokio::test]
async fn a_rebuild_from_the_blobs_reproduces_the_fork_evidence() {
    let pos = store_conformance::Positions::build().await;
    let store = Held::<CliStore>::fresh();
    for item in [&b"item-b"[..], b"item-a"] {
        store.note_fork(&pos.pg, item).await.expect("notes");
    }
    store.note_fork_overflow(&pos.pg).await.expect("notes");
    let before = store.forks(&pos.pg).await.expect("reads");
    assert_eq!(before.len(), 2);

    let store = store.rebuilt();
    assert_eq!(store.forks(&pos.pg).await.expect("reads"), before);
    assert!(store.fork_overflowed(&pos.pg).await.expect("reads"));
}

const T0: i64 = 1_700_000_000;

/// A record that holds the genesis chain of `g` (a revoke can only be judged
/// against the chain, so the importer is built from it), and a bundle carrying only a naked
/// revoke of `g`'s key.
async fn record_and_revoke_bundle(g: &common::Kp) -> (Record, ExchangeBundle) {
    let chain = Chain::new(g).await;
    let patch = verify_patch_body(&chain.patch(&[]), &g.pg(), None).expect("the patch verifies");
    let record = Record::from_entries(
        &g.pg(),
        Anchor::GenesisKey(g.key().with_first_seen(T0)),
        rig_clock,
        &patch.entries,
        &patch.actions,
    )
    .await
    .expect("the chain replays");
    let mut bundle = ExchangeBundle::export(
        &record,
        &[],
        vec![serde_json::value::to_raw_value(&naked_revoke(g, T0 + 10)).expect("raw")],
    );
    bundle.chains.clear();
    (record, bundle)
}

/// A revoke imported through the CLI's store is a durable record: after a
/// restart a fresh record of the chain still honours the key until it has
/// loaded the store's cutoffs, and refuses it once it has (every caller of
/// `authorizes` loads them first; the readers answer from what was loaded).
#[tokio::test]
async fn a_revoke_in_a_bundle_is_honoured_after_the_cutoffs_are_loaded() {
    let g = Kp::generate();
    let (mut importer, bundle) = record_and_revoke_bundle(&g).await;
    let store = Held::<CliStore>::fresh();
    let report = import_bundle(&mut importer, &bundle, &store)
        .await
        .expect("a healthy store imports");
    assert_eq!(report.revoked.len(), 1, "the bundle's revoke verified");

    let store = store.restarted();
    let (mut fresh, _) = record_and_revoke_bundle(&g).await;
    assert!(
        fresh.authorizes(&g.tmb, rig_clock()),
        "a record that has loaded nothing knows nothing of the revoke"
    );
    fresh
        .load_cutoffs(&store)
        .await
        .expect("a healthy store reads");
    assert!(
        !fresh.authorizes(&g.tmb, rig_clock()),
        "after load_cutoffs the revoke is honoured"
    );
}

/// An import whose store write fails is `Err`, which is no verdict: the
/// import reports the fault, and the store holds no cutoff for the key.
#[tokio::test]
async fn a_failed_store_write_is_an_error_and_notes_no_cutoff() {
    let g = Kp::generate();
    let (mut importer, bundle) = record_and_revoke_bundle(&g).await;
    let store = Held::<CliStore>::fresh();
    store
        .dirs
        .down
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let outcome = import_bundle(&mut importer, &bundle, &store).await;
    assert!(
        matches!(outcome, Err(PinError::Store(_))),
        "{:?}",
        outcome.map(drop)
    );
    store
        .dirs
        .down
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        store.cutoff(&g.tmb).await.expect("reads"),
        None,
        "nothing noted"
    );
}
