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
#[path = "../../cyphr-net/tests/common/store_conformance.rs"]
mod store_conformance;

use std::marker::PhantomData;
use std::sync::Arc;

use disk_store::{Adapter, Disk, Eng};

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
