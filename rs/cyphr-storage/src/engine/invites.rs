//! # Spent invites
//!
//! An invite is good for one admission. Spending it writes one record, whose
//! blob address is a function of the invite's token hash, so that the blob
//! store alone says whether it is spent: no index row, no second store to
//! disagree with it, and a rebuild has nothing to restore (I1).

use super::StorageEngine;
use super::error::EngineError;
use super::locks::LockKey;
use super::records::spent_invite_record;
use crate::blob::{Blake3Hash, BlobStore};
use crate::index::{Indexer, IndexerWrite};

impl<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage> StorageEngine<B, I, S> {
    /// Spend the invite whose token hashes (SHA-256) to `token_hash`, once:
    /// durable before this returns.
    ///
    /// # Errors
    ///
    /// [`EngineError::InviteSpent`] for a hash already spent, however long
    /// ago and across restarts; [`EngineError::StorageFull`] when the record
    /// would pass the ceiling; a storage error otherwise.
    pub async fn spend_invite(&self, token_hash: &[u8; 32]) -> Result<(), EngineError> {
        if self
            .spend_once(
                LockKey::Invite(*token_hash),
                &spent_invite_record(token_hash),
            )
            .await?
        {
            Ok(())
        } else {
            Err(EngineError::InviteSpent)
        }
    }

    /// Spend what `record` names once, under `lock`: durable before this
    /// returns, `true` when this call spent it and `false` when it was
    /// already spent. The one spend of invites and login challenges.
    pub(super) async fn spend_once(
        &self,
        lock: LockKey,
        record: &[u8],
    ) -> Result<bool, EngineError> {
        // Held across the check and the write, so two spends of one record
        // cannot both find it unspent.
        let lock = self.named_lock(lock);
        let _one_spend = lock.lock().await;
        if !self.put_once(record).await? {
            return Ok(false);
        }
        self.persist_record().await?;
        Ok(true)
    }

    /// Put the spent record of `token_hash`, refusing a token already spent.
    /// The caller holds the token's [`LockKey::Invite`] lock and persists:
    /// the invited genesis write puts this before the commit's manifest and
    /// syncs once for both.
    pub(super) async fn put_spent(&self, token_hash: &[u8; 32]) -> Result<(), EngineError> {
        if self.put_once(&spent_invite_record(token_hash)).await? {
            Ok(())
        } else {
            Err(EngineError::InviteSpent)
        }
    }

    /// Put the spent record `bytes` unless its blob is already held: `true`
    /// when this call wrote it. The one check-and-write of every spend path;
    /// the caller holds the record's lock, so two spends cannot both find it
    /// unheld, and persists.
    pub(super) async fn put_once(&self, bytes: &[u8]) -> Result<bool, EngineError> {
        let address = Blake3Hash::from_bytes(*blake3::hash(bytes).as_bytes());
        if self.blob_store.exists(&address).await? {
            return Ok(false);
        }
        self.ensure_room(u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
        self.put_counted(bytes).await?;
        Ok(true)
    }

    /// Whether the invite whose token hashes to `token_hash` was spent.
    ///
    /// # Errors
    ///
    /// A storage error reading the blob store.
    pub async fn is_invite_spent(&self, token_hash: &[u8; 32]) -> Result<bool, EngineError> {
        let address =
            Blake3Hash::from_bytes(*blake3::hash(&spent_invite_record(token_hash)).as_bytes());
        Ok(self.blob_store.exists(&address).await?)
    }
}
