//! The CLI verifier's `VerifierStore`, over a real engine on disk: the same
//! conformance suite the server's store passes (FIX-FRAME 2.5, test 2), run
//! over the CLI's own thin adapter. The logic is in the engine; the adapter
//! converts types and errors and nothing else, so both adapters meet one
//! contract.
//!
//! Names assumed, as in `cyphr-server/tests/verifier_store.rs`:
//! `cyphr_cli::commands::verifier::CliStore<B, I, S = MemoryStorage>`, built
//! by `CliStore::new(Arc<StorageEngine<B, I, S>>)`.
//!
//! Red at 56ecf8e5: `cyphr-cli` does not build there (4 errors, the adoption
//! sites of 2.5), and then `CliStore` does not exist.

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

use common::{Chain, kp, naked_revoke};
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

const T0: i64 = 1_700_000_000;

/// A record of the genesis chain of `g`, and a bundle carrying only a naked
/// revoke of `g`'s key.
async fn record_and_revoke_bundle(g: &common::Kp) -> (Record, ExchangeBundle) {
    let chain = Chain::new(g).await;
    let patch = verify_patch_body(&chain.patch(&[]), &g.pg(), None).expect("the patch verifies");
    let record = Record::from_entries(
        &g.pg(),
        Anchor::GenesisKey(g.domain_key(T0)),
        rig_clock,
        &patch.entries,
        &patch.actions,
    )
    .await
    .expect("the chain replays");
    let mut bundle = ExchangeBundle::export(&record, &[], vec![naked_revoke(g, T0 + 10)]);
    bundle.chains.clear();
    (record, bundle)
}

/// A revoke imported through the CLI's store is a durable record: after a
/// restart a fresh record of the chain still honours the key until it has
/// loaded the store's cutoffs, and refuses it once it has (every caller of
/// `authorizes` loads them first; the readers answer from what was loaded).
///
/// Fails at 56ecf8e5: `CliStore` does not exist; once it does, a store that
/// kept the cutoff in memory, or an engine that refused the revoke record,
/// leaves the key authorized after the load.
#[tokio::test]
async fn a_revoke_in_a_bundle_is_honoured_after_the_cutoffs_are_loaded() {
    let g = kp();
    let (_, bundle) = record_and_revoke_bundle(&g).await;
    let store = Held::<CliStore>::fresh();
    let mut importer =
        Record::new(&g.pg(), Anchor::GenesisKey(g.domain_key(T0))).with_clock(rig_clock);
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
///
/// Fails at 56ecf8e5: `CliStore` does not exist. The command itself stops
/// with that record on this `Err` and prints no standing; a store fault
/// cannot be induced under a running `cyphr gossip import` from outside, so
/// the contract is pinned here, at the adapter the command runs over.
#[tokio::test]
async fn a_failed_store_write_is_an_error_and_notes_no_cutoff() {
    let g = kp();
    let (_, bundle) = record_and_revoke_bundle(&g).await;
    let store = Held::<CliStore>::fresh();
    store
        .dirs
        .down
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let mut importer =
        Record::new(&g.pg(), Anchor::GenesisKey(g.domain_key(T0))).with_clock(rig_clock);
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
