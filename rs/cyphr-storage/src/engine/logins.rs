//! # Spent login challenges
//!
//! A login challenge is good for one login. Redeeming it writes one record
//! whose blob address is a function of the challenge's nonce, so the blob
//! store alone says whether it is spent and a restart forgets nothing (I1).
//! The record is kept past the challenge's expiry: a challenge no longer
//! verifies then, so the record is dead weight a later sweep may drop, but
//! nothing depends on its going.

use super::*;

impl<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage> StorageEngine<B, I, S> {
    /// Spend the login challenge with `nonce`, once: durable before this
    /// returns. `true` when this call spent it, `false` when it was already
    /// spent.
    ///
    /// Records are kept: one is dead weight once its challenge expires but
    /// is never dropped, and growth is bounded by authenticated redemptions,
    /// since only a login signed by an active key reaches this.
    ///
    /// # Errors
    ///
    /// [`EngineError::StorageFull`] when the record would pass the ceiling;
    /// a storage error otherwise.
    pub async fn spend_challenge(&self, nonce: &str) -> Result<bool, EngineError> {
        let bytes = spent_challenge_record(nonce);
        // Held across the check and the write, so two redemptions of one
        // nonce cannot both find it unspent.
        let lock = self.named_lock(LockKey::Challenge(*blake3::hash(&bytes).as_bytes()));
        let _one_spend = lock.lock().await;
        if !self.put_once(&bytes).await? {
            return Ok(false);
        }
        self.persist_record().await?;
        Ok(true)
    }
}
