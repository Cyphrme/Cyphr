//! The server's verifier state: the engine behind the network library's
//! [`VerifierStore`].
//!
//! The logic is the engine's (`cyphr_storage::engine`): pins and positions
//! are records in the blob store with index rows that name them, deaths and
//! accepted proofs are the engine's own death and resync tables. This
//! adapter converts types and errors and does nothing else.

use std::sync::Arc;

use coz::Thumbprint;
use cyphr::resync::Resync;
use cyphr::revoke::Cutoff;
use cyphr::{Key, PrincipalGenesis};
use cyphr_net::gossip::{PinError, Pinned, VerifierStore};
use cyphr_storage::blob::BlobStore;
use cyphr_storage::engine::{Advance, EngineError, HeldPosition, StorageEngine};
use cyphr_storage::index::{Indexer, IndexerWrite};

/// A [`VerifierStore`] over the engine the server stores its principals in.
pub struct EngineStore<B, I, S: cyphr::eml::Storage = cyphr::eml::MemoryStorage> {
    engine: Arc<StorageEngine<B, I, S>>,
}

impl<B, I, S: cyphr::eml::Storage> EngineStore<B, I, S> {
    /// The store over `engine`.
    #[must_use]
    pub fn new(engine: Arc<StorageEngine<B, I, S>>) -> Self {
        Self { engine }
    }
}

fn fault(err: EngineError) -> PinError {
    PinError::Store(err.to_string())
}

fn pinned_of(held: HeldPosition) -> Pinned {
    Pinned::new(held.pg, held.height, held.tip, held.latest_now)
}

fn held_of(pinned: &Pinned) -> HeldPosition {
    HeldPosition {
        pg: pinned.pg.clone(),
        height: pinned.height,
        tip: pinned.tip.clone(),
        latest_now: pinned.latest_now,
    }
}

impl<B, I, S> VerifierStore for EngineStore<B, I, S>
where
    B: BlobStore + 'static,
    I: Indexer + IndexerWrite + 'static,
    S: cyphr::eml::Storage + 'static,
    StorageEngine<B, I, S>: Send + Sync,
{
    async fn pinned(&self, url: &str) -> Result<Option<Pinned>, PinError> {
        let held = self.engine.pinned(url).await.map_err(fault)?;
        Ok(held.map(pinned_of))
    }

    async fn position(&self, pg: &PrincipalGenesis) -> Result<Option<Pinned>, PinError> {
        let held = self.engine.position(pg).await.map_err(fault)?;
        Ok(held.map(pinned_of))
    }

    async fn advance(
        &self,
        url: &str,
        from: Option<&Pinned>,
        to: &Pinned,
        evidence: &[u8],
    ) -> Result<(), PinError> {
        let from = from.map(held_of);
        match self
            .engine
            .advance_position(url, from.as_ref(), &held_of(to), evidence)
            .await
            .map_err(fault)?
        {
            Advance::Applied => Ok(()),
            Advance::Moved => Err(PinError::Moved {
                url: url.to_owned(),
            }),
        }
    }

    async fn forget(&self, url: &str) -> Result<(), PinError> {
        self.engine.forget_pin(url).await.map_err(fault)
    }

    async fn cutoff(&self, tmb: &Thumbprint) -> Result<Option<Cutoff>, PinError> {
        self.engine.cutoff_of(tmb).await.map_err(fault)
    }

    async fn note_death(
        &self,
        tmb: &Thumbprint,
        cutoff: Cutoff,
        envelope: &[u8],
    ) -> Result<(), PinError> {
        self.engine
            .note_revoke(tmb, envelope, cutoff)
            .await
            .map_err(fault)
    }

    async fn accepted(&self, pg: &PrincipalGenesis) -> Result<Vec<Resync>, PinError> {
        let held = self.engine.resyncs(pg).await.map_err(fault)?;
        Ok(held.into_iter().map(|h| h.resync).collect())
    }

    async fn accept(
        &self,
        pg: &PrincipalGenesis,
        proof: &Resync,
        envelope: &[u8],
        key: &Key,
    ) -> Result<(), PinError> {
        self.engine
            .record_resync(pg, proof, envelope, key)
            .await
            .map_err(fault)
    }

    async fn forks(&self, pg: &PrincipalGenesis) -> Result<Vec<Vec<u8>>, PinError> {
        self.engine.fork_items(pg).await.map_err(fault)
    }

    async fn note_fork(&self, pg: &PrincipalGenesis, item: &[u8]) -> Result<(), PinError> {
        self.engine.note_fork_item(pg, item).await.map_err(fault)
    }

    async fn fork_overflowed(&self, pg: &PrincipalGenesis) -> Result<bool, PinError> {
        self.engine.fork_overflowed(pg).await.map_err(fault)
    }

    async fn note_fork_overflow(&self, pg: &PrincipalGenesis) -> Result<(), PinError> {
        self.engine.note_fork_overflow(pg).await.map_err(fault)
    }

    async fn spend_challenge(&self, nonce: &str, _until: i64) -> Result<bool, PinError> {
        self.engine.spend_challenge(nonce).await.map_err(fault)
    }
}
