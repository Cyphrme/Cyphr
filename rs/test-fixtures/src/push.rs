//! A push of a wire bundle, as the server's push route makes it: the edge
//! decodes the bundle once, and the engine takes the decoded kind. Tests
//! build wire bundles (some on purpose malformed) and push them through
//! here, so a defective bundle is refused by the same decode a server uses.

use cyphr::PrincipalGenesis;
use cyphr::replay::{Bundle, WireBundle};
use cyphr_storage::Genesis;
use cyphr_storage::blob::BlobStore;
use cyphr_storage::engine::{EngineError, IngestResult, StorageEngine};
use cyphr_storage::index::{Indexer, IndexerWrite};

/// The engine's submits, from a wire bundle.
pub trait PushWire {
    /// Decode `bundle` and submit it as the kind it is: a commit, or data
    /// actions.
    ///
    /// # Errors
    ///
    /// The engine's answer to a bundle that does not decode, or to the write.
    fn push_wire(
        &self,
        id: &PrincipalGenesis,
        genesis: Option<Genesis>,
        bundle: &WireBundle,
    ) -> impl std::future::Future<Output = Result<IngestResult, EngineError>> + Send;

    /// [`Self::push_wire`] of the extension `bundle` of a rival root
    /// `parent`, as one offer.
    ///
    /// # Errors
    ///
    /// As [`Self::push_wire`]; a bundle of data actions is no commit.
    fn push_pair_wire(
        &self,
        id: &PrincipalGenesis,
        genesis: Option<Genesis>,
        parent: &WireBundle,
        bundle: &WireBundle,
    ) -> impl std::future::Future<Output = Result<IngestResult, EngineError>> + Send;

    /// [`Self::push_wire`] of a commit that spends an invite.
    ///
    /// # Errors
    ///
    /// As [`Self::push_wire`]; a bundle of data actions is no commit.
    fn push_invited_wire(
        &self,
        id: &PrincipalGenesis,
        genesis: Option<Genesis>,
        bundle: &WireBundle,
        token_hash: &[u8; 32],
    ) -> impl std::future::Future<Output = Result<IngestResult, EngineError>> + Send;
}

impl<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage> PushWire
    for StorageEngine<B, I, S>
{
    async fn push_wire(
        &self,
        id: &PrincipalGenesis,
        genesis: Option<Genesis>,
        bundle: &WireBundle,
    ) -> Result<IngestResult, EngineError> {
        if bundle.is_empty() {
            return Err(EngineError::InvalidInput("empty commit bundle".into()));
        }
        match bundle.decode()? {
            Bundle::Commit(commit) => self.submit_commit(id, genesis, &commit).await,
            Bundle::Actions(actions) => self.submit_actions(id, genesis, &actions).await,
        }
    }

    async fn push_pair_wire(
        &self,
        id: &PrincipalGenesis,
        genesis: Option<Genesis>,
        parent: &WireBundle,
        bundle: &WireBundle,
    ) -> Result<IngestResult, EngineError> {
        self.submit_pair(
            id,
            genesis,
            &parent.decode_commit()?,
            &bundle.decode_commit()?,
        )
        .await
    }

    async fn push_invited_wire(
        &self,
        id: &PrincipalGenesis,
        genesis: Option<Genesis>,
        bundle: &WireBundle,
        token_hash: &[u8; 32],
    ) -> Result<IngestResult, EngineError> {
        self.submit_invited_commit(id, genesis, &bundle.decode_commit()?, token_hash)
            .await
    }
}
