//! A verifier store over a real engine on disk, for the conformance suite
//! and the record tests of the server and the CLI (each includes this file
//! by path, beside `faulty.rs`, the suite and the net crate's `common`).
//!
//! The one thing a crate supplies is its adapter: an [`Adapter`] built over
//! an `Arc` of the engine below. The adapter is generic over the engine's
//! three backends, so this file can put its fault seam under them; an
//! adapter fixed to one concrete engine type cannot run the suite's fault
//! item against a real disk.
#![allow(dead_code)]

use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use cyphr::PrincipalGenesis;
use cyphr::revoke::Cutoff;
use cyphr_blob_fjall::FjallBlobStore;
use cyphr_index_fjall::FjallIndexer;
use cyphr_net::gossip::{ChallengeStore, PinError, Pinned, VerifierStore};
use cyphr_storage::blob::BlobStore;
use cyphr_storage::engine::StorageEngine;

use crate::faulty::{Down, FaultBlobs, Faulty};
use crate::store_conformance::Harness;

/// The engine every adapter runs over: the durable stores, each behind the
/// fault seam.
pub type Eng = StorageEngine<FaultBlobs<FjallBlobStore>, Faulty<FjallIndexer>>;

/// A crate's adapter: the `VerifierStore` its production code builds over
/// the engine, and nothing else.
pub trait Adapter: VerifierStore + ChallengeStore + Send + Sync + Sized {
    fn over(engine: Arc<Eng>) -> Self;
}

/// Where one store lives, and whether its disk is down.
#[derive(Clone)]
pub struct Dirs {
    root: Arc<tempfile::TempDir>,
    pub down: Down,
}

impl Dirs {
    pub fn blobs(&self) -> PathBuf {
        self.root.path().join("blobs")
    }

    pub fn index(&self) -> PathBuf {
        self.root.path().join("index")
    }
}

/// An adapter and the engine under it, on the disk `dirs` names.
pub struct Held<A> {
    pub adapter: A,
    pub engine: Arc<Eng>,
    pub dirs: Dirs,
}

fn open<A: Adapter>(dirs: Dirs) -> Held<A> {
    let engine = Arc::new(StorageEngine::new(
        FaultBlobs {
            inner: FjallBlobStore::open(&dirs.blobs()).expect("blobs open"),
            down: dirs.down.clone(),
        },
        Faulty {
            inner: FjallIndexer::open(&dirs.index()).expect("index opens"),
            down: dirs.down.clone(),
        },
    ));
    Held {
        adapter: A::over(engine.clone()),
        engine,
        dirs,
    }
}

impl<A: Adapter> Held<A> {
    /// An empty store on a fresh disk.
    pub fn fresh() -> Self {
        let root = Arc::new(tempfile::tempdir().expect("tempdir"));
        open(Dirs {
            root,
            down: Arc::new(AtomicBool::new(false)),
        })
    }

    /// The process restarts: every handle dropped, the disk kept.
    pub fn restarted(self) -> Self {
        let dirs = self.dirs.clone();
        drop(self);
        open(dirs)
    }

    /// The index is lost and the store rebuilt from the blobs alone.
    pub fn rebuilt(self) -> Self {
        let dirs = self.dirs.clone();
        drop(self);
        std::fs::remove_dir_all(dirs.index()).expect("delete the index");
        open(dirs)
    }

    /// How many blobs the blob store holds.
    pub async fn blob_count(&self) -> usize {
        self.engine
            .blob_store()
            .iter()
            .await
            .expect("iterates")
            .count()
    }

    /// A copy of the index as it is now: what a crash before a later index
    /// write would leave behind, the blobs being the later ones.
    pub fn index_snapshot(&self, into: &Path) {
        copy_dir(&self.dirs.index(), into);
    }

    /// The process restarts over the index `from` and the blobs as they are.
    pub fn restarted_over(self, from: &Path) -> Self {
        let dirs = self.dirs.clone();
        drop(self);
        std::fs::remove_dir_all(dirs.index()).expect("delete the index");
        copy_dir(from, &dirs.index());
        open(dirs)
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("mkdir");
    for entry in std::fs::read_dir(from).expect("readdir") {
        let entry = entry.expect("entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("type").is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("copy");
        }
    }
}

impl<A: Adapter> VerifierStore for Held<A> {
    async fn pinned(&self, url: &str) -> Result<Option<Pinned>, PinError> {
        self.adapter.pinned(url).await
    }

    async fn position(&self, pg: &PrincipalGenesis) -> Result<Option<Pinned>, PinError> {
        self.adapter.position(pg).await
    }

    async fn advance(
        &self,
        url: &str,
        from: Option<&Pinned>,
        to: &Pinned,
        evidence: &[u8],
    ) -> Result<(), PinError> {
        self.adapter.advance(url, from, to, evidence).await
    }

    async fn forget(&self, url: &str) -> Result<(), PinError> {
        self.adapter.forget(url).await
    }

    async fn cutoff(&self, tmb: &coz::Thumbprint) -> Result<Option<Cutoff>, PinError> {
        self.adapter.cutoff(tmb).await
    }

    async fn note_death(
        &self,
        tmb: &coz::Thumbprint,
        cutoff: Cutoff,
        envelope: &[u8],
    ) -> Result<(), PinError> {
        self.adapter.note_death(tmb, cutoff, envelope).await
    }

    async fn accepted(
        &self,
        pg: &PrincipalGenesis,
    ) -> Result<Vec<cyphr::fork::Asserted>, PinError> {
        self.adapter.accepted(pg).await
    }

    async fn accept(
        &self,
        pg: &PrincipalGenesis,
        proof: &cyphr::resync::VerifiedResync,
    ) -> Result<(), PinError> {
        self.adapter.accept(pg, proof).await
    }

    async fn forks(&self, pg: &PrincipalGenesis) -> Result<Vec<Vec<u8>>, PinError> {
        self.adapter.forks(pg).await
    }

    async fn note_fork(&self, pg: &PrincipalGenesis, item: &[u8]) -> Result<(), PinError> {
        self.adapter.note_fork(pg, item).await
    }

    async fn fork_overflowed(&self, pg: &PrincipalGenesis) -> Result<bool, PinError> {
        self.adapter.fork_overflowed(pg).await
    }

    async fn note_fork_overflow(&self, pg: &PrincipalGenesis) -> Result<(), PinError> {
        self.adapter.note_fork_overflow(pg).await
    }
}

impl<A: Adapter> ChallengeStore for Held<A> {
    async fn spend_challenge(&self, nonce: &str, until: i64) -> Result<bool, PinError> {
        self.adapter.spend_challenge(nonce, until).await
    }
}

/// The suite's harness over a real engine on disk.
pub struct Disk<A>(pub PhantomData<A>);

impl<A: Adapter> Harness for Disk<A> {
    type Store = Held<A>;

    fn fresh(&self) -> Held<A> {
        Held::fresh()
    }

    fn restart(&self, store: Held<A>) -> Held<A> {
        store.restarted()
    }

    fn fault(&self, store: &Held<A>, on: bool) {
        store.dirs.down.store(on, Ordering::SeqCst);
    }
}
