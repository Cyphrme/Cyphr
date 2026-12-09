//! # A verifier's kept fork evidence
//!
//! What a verifier that is not the host of a principal keeps of that
//! principal's fork: the evidence items its peers served and it checked, and
//! the fact that it could not keep every commit it was shown. Both are
//! records in the blob store (I1) that an index row names per principal, so a
//! rebuild refills the rows and a restart forgets nothing.
//!
//! The engine does not read an item. Its branch table holds the rivals of a
//! principal the engine stores, replayed from the chain it holds; a verifier
//! holds only a pulled view of the principal, so what it keeps is the
//! evidence itself, and the verifier checks it again against the chain it
//! replays each time it reads it back.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::PrincipalGenesis;

use super::StorageEngine;
use super::error::EngineError;
use super::records::{ForkEntry, ForkRecord, RecordKind, decode_as, encode_as};
use crate::blob::{Blake3Hash, BlobStore};
use crate::index::{DeriveToken, Indexer, IndexerWrite};

impl<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage> StorageEngine<B, I, S> {
    /// Keep `item` as evidence of a fork of `pg`, exactly as given. Noting
    /// the same bytes again keeps one.
    ///
    /// # Errors
    ///
    /// [`EngineError::StorageFull`] when the record would pass the ceiling;
    /// a storage or index error otherwise.
    pub async fn note_fork_item(
        &self,
        pg: &PrincipalGenesis,
        item: &[u8],
    ) -> Result<(), EngineError> {
        self.keep_fork_entry(pg, ForkEntry::Item(Base64UrlUnpadded::encode_string(item)))
            .await
    }

    /// Keep that the verifier could not keep every commit it was shown for
    /// `pg`. Noting it again keeps one.
    ///
    /// # Errors
    ///
    /// As [`Self::note_fork_item`].
    pub async fn note_fork_overflow(&self, pg: &PrincipalGenesis) -> Result<(), EngineError> {
        self.keep_fork_entry(pg, ForkEntry::Overflow).await
    }

    /// The evidence items kept for `pg`, in byte order, each exactly as it
    /// was noted.
    ///
    /// # Errors
    ///
    /// [`EngineError::MalformedBlob`] when a record the index names is
    /// missing or is not a fork record of `pg`: a fault, never an absence.
    pub async fn fork_items(&self, pg: &PrincipalGenesis) -> Result<Vec<Vec<u8>>, EngineError> {
        let mut items = Vec::new();
        for entry in self.fork_entries(pg).await? {
            if let ForkEntry::Item(text) = entry {
                let item = Base64UrlUnpadded::decode_vec(&text).map_err(|e| {
                    EngineError::MalformedBlob(format!("fork record item is not base64url: {e}"))
                })?;
                items.push(item);
            }
        }
        items.sort();
        Ok(items)
    }

    /// Whether the verifier noted that it could not keep every commit it
    /// was shown for `pg`.
    ///
    /// # Errors
    ///
    /// As [`Self::fork_items`].
    pub async fn fork_overflowed(&self, pg: &PrincipalGenesis) -> Result<bool, EngineError> {
        Ok(self.fork_entries(pg).await?.contains(&ForkEntry::Overflow))
    }

    async fn keep_fork_entry(
        &self,
        pg: &PrincipalGenesis,
        entry: ForkEntry,
    ) -> Result<(), EngineError> {
        self.writable()?;
        self.ensure_healed().await?;
        let bytes = encode_as(
            RecordKind::Fork,
            &ForkRecord {
                pg: pg.clone(),
                entry,
            },
        )?;
        let record = Blake3Hash::from_bytes(*blake3::hash(&bytes).as_bytes());
        // The record before the row that names it, durable (I1); one that is
        // already held costs the store nothing.
        if !self.blob_store.exists(&record).await? {
            self.ensure_room(u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
            self.put_counted(&bytes).await?;
            self.persist_record().await?;
        }
        self.indexer
            .keep_fork_record(pg, &record, &DeriveToken::new())
            .await?;
        Ok(())
    }

    async fn fork_entries(&self, pg: &PrincipalGenesis) -> Result<Vec<ForkEntry>, EngineError> {
        self.ensure_healed().await?;
        let mut entries = Vec::new();
        for hash in self.indexer.fork_records(pg).await? {
            let data = self.blob_store.get(&hash).await?.ok_or_else(|| {
                EngineError::MalformedBlob(format!("fork record {hash} is not in the blob store"))
            })?;
            let record: ForkRecord = decode_as(RecordKind::Fork, &data)
                .map_err(|e| EngineError::MalformedBlob(format!("fork record {hash}: {e}")))?;
            if record.pg != *pg {
                return Err(EngineError::MalformedBlob(format!(
                    "fork record {hash} is of {}, not {pg}",
                    record.pg
                )));
            }
            entries.push(record.entry);
        }
        Ok(entries)
    }
}
