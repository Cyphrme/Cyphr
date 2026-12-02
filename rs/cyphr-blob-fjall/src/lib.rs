//! fjall-backed [`BlobStore`] implementation.
//!
//! Also provides [`EmlLogs`], which keeps every principal's EML log in the
//! *same* fjall [`Database`] a [`FjallBlobStore`] uses — one physical
//! database (one WAL, atomic cross-keyspace batches) shared by the blob
//! and EML keyspaces, per docs/specs/blob-store-fjall.md's
//! `[fjall-single-keyspace]` mandate.

use std::path::Path;

use cyphr::PrincipalGenesis;
use cyphr_storage::blob::{Blake3Hash, BlobStore, BlobStoreError};
use cyphr_storage::engine::LogError;
use fjall::{Database, Keyspace, KeyspaceCreateOptions};
/// Re-exported so a caller wiring up a shared-database
/// [`StorageEngine`](cyphr_storage::engine::StorageEngine) (via
/// [`EmlLogs`]) can name `storage_fjall::FjallStorage` without
/// taking its own direct Cargo dependency on `storage-fjall`.
pub use storage_fjall;
use storage_fjall::LogKeyspaces;

/// Production blob store backed by fjall (LSM-tree).
pub struct FjallBlobStore {
    db: Database,
    blobs: Keyspace,
    max_blob_size: Option<usize>,
}

impl FjallBlobStore {
    /// Open or create a blob store at `path`, owning a dedicated database.
    pub fn open(path: &Path) -> Result<Self, BlobStoreError> {
        let db = Database::builder(path)
            .open()
            .map_err(|e| BlobStoreError::Backend(format!("fjall database open: {e}")))?;
        Self::from_database(db)
    }

    /// Create a fresh disk-backed blob store in a temp dir, for tests.
    #[cfg(test)]
    pub fn temp() -> Result<(Self, tempfile::TempDir), BlobStoreError> {
        let dir =
            tempfile::tempdir().map_err(|e| BlobStoreError::Backend(format!("tempdir: {e}")))?;
        let store = Self::open(dir.path())?;
        Ok((store, dir))
    }

    /// Create a blob store from an existing database (supporting shared-database cooperation).
    pub fn from_database(db: Database) -> Result<Self, BlobStoreError> {
        let blobs = db
            .keyspace("blobs", KeyspaceCreateOptions::default)
            .map_err(|e| BlobStoreError::Backend(format!("fjall keyspace open: {e}")))?;
        Ok(Self {
            db,
            blobs,
            max_blob_size: None,
        })
    }

    /// Configure a maximum blob size limit.
    pub fn with_max_blob_size(mut self, max: usize) -> Self {
        self.max_blob_size = Some(max);
        self
    }

    /// Get the underlying [`Database`] reference, so a caller can open
    /// further keyspaces sharing this same
    /// physical database.
    pub fn database(&self) -> &Database {
        &self.db
    }
}

/// The per-principal EML logs of one database, by generation: a
/// [`LogFactory`](cyphr_storage::engine::LogFactory) for
/// [`StorageEngine::with_log_factory`](cyphr_storage::engine::StorageEngine::with_log_factory).
///
/// Every log of every principal and generation lives in one fixed
/// keyspace triplet ([`LogKeyspaces`]), told apart by a key scope: the
/// principal id bytes followed by the generation as a `u64` big-endian.
/// A keyspace is never created per principal: creating one costs about
/// fourteen fsyncs under a database-wide lock. The current generation is
/// recorded in the `eml_generations` keyspace beside the logs; it names a
/// cache, not chain state (I1).
pub struct EmlLogs {
    keyspaces: LogKeyspaces,
    generations: Keyspace,
    /// Principals whose older generations this process has swept, at most
    /// [`SWEPT_CAPACITY`]. A crash can only leave an older generation
    /// behind in a process that has since died, so one sweep per principal
    /// per process recovers it, and later opens skip the prefix scans a
    /// sweep costs. A cache: a principal that falls out is swept once more
    /// on its next open, which is idempotent.
    swept: std::sync::Mutex<Swept>,
}

/// How many principals [`EmlLogs`] remembers having swept.
pub const SWEPT_CAPACITY: usize = 4096;

/// A set of principals that evicts the longest-held when full.
#[derive(Default)]
struct Swept {
    held: std::collections::HashSet<PrincipalGenesis>,
    order: std::collections::VecDeque<PrincipalGenesis>,
}

impl Swept {
    fn insert(&mut self, principal_id: &PrincipalGenesis) {
        if !self.held.insert(principal_id.clone()) {
            return;
        }
        self.order.push_back(principal_id.clone());
        while self.order.len() > SWEPT_CAPACITY {
            if let Some(oldest) = self.order.pop_front() {
                self.held.remove(&oldest);
            }
        }
    }
}

/// Why [`EmlLogs::new`] failed.
#[derive(Debug)]
pub struct EmlLogsError(String);

impl std::fmt::Display for EmlLogsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for EmlLogsError {}

impl EmlLogs {
    /// The logs of `db`, opening the fixed keyspaces once.
    ///
    /// # Errors
    ///
    /// A keyspace does not open.
    pub fn new(db: Database) -> Result<Self, EmlLogsError> {
        let err = |what: &str| {
            let what = what.to_owned();
            move |e: &dyn std::fmt::Display| EmlLogsError(format!("{what}: {e}"))
        };
        let generations = db
            .keyspace("eml_generations", KeyspaceCreateOptions::default)
            .map_err(|e| err("opening the generation record")(&e))?;
        let keyspaces =
            LogKeyspaces::open(db.clone()).map_err(|e| err("opening the log keyspaces")(&e))?;
        Ok(Self {
            keyspaces,
            generations,
            swept: std::sync::Mutex::default(),
        })
    }

    /// Whether this process has swept `principal_id`'s older generations.
    /// The set only skips work; a poisoned lock holds a usable set.
    fn has_swept(&self, principal_id: &PrincipalGenesis) -> bool {
        self.swept
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .held
            .contains(principal_id)
    }

    /// How many principals the sweep record holds now, at most
    /// [`Self::swept_capacity`].
    pub fn swept_len(&self) -> usize {
        self.swept
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .held
            .len()
    }

    /// The most principals the sweep record holds.
    pub fn swept_capacity(&self) -> usize {
        SWEPT_CAPACITY
    }

    fn mark_swept(&self, principal_id: &PrincipalGenesis) {
        self.swept
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(principal_id);
    }

    /// The key scope of generation `generation` of `principal_id`'s log.
    /// Fixed-width tail, so injective; `FjallStorage` length-prefixes it.
    fn scope(principal_id: &PrincipalGenesis, generation: u64) -> Vec<u8> {
        let id = principal_id.to_string();
        let mut scope = Vec::with_capacity(id.len() + 8);
        scope.extend_from_slice(id.as_bytes());
        scope.extend_from_slice(&generation.to_be_bytes());
        scope
    }

    fn scoped(
        &self,
        principal_id: &PrincipalGenesis,
        generation: u64,
    ) -> Result<storage_fjall::FjallStorage, LogError> {
        storage_fjall::FjallStorage::scoped(&self.keyspaces, &Self::scope(principal_id, generation))
            .map_err(|e| LogError::Open(e.to_string()))
    }

    /// Delete generation `generation` of `principal_id`'s log, if held.
    fn retire(&self, principal_id: &PrincipalGenesis, generation: u64) -> Result<(), LogError> {
        self.scoped(principal_id, generation)?
            .drop_scope()
            .map_err(|e| LogError::Retire(format!("generation {generation}: {e}")))
    }
}

impl cyphr_storage::engine::LogFactory<storage_fjall::FjallStorage> for EmlLogs {
    fn generation(&self, principal_id: &PrincipalGenesis) -> Result<u64, LogError> {
        let held = self
            .generations
            .get(principal_id.to_string().as_bytes())
            .map_err(|e| {
                LogError::Record(format!("reading the log generation of {principal_id}: {e}"))
            })?;
        match held {
            None => Ok(0),
            Some(bytes) => <[u8; 8]>::try_from(bytes.as_ref())
                .map(u64::from_be_bytes)
                .map_err(|_| {
                    LogError::Record(format!("the log generation of {principal_id} is not a u64"))
                }),
        }
    }

    fn open(
        &self,
        principal_id: &PrincipalGenesis,
        generation: u64,
    ) -> Result<storage_fjall::FjallStorage, LogError> {
        let current = self.generation(principal_id)?;
        // A generation above the current one is being regenerated: what an
        // interrupted regeneration left there is discarded.
        if generation > current {
            self.retire(principal_id, generation)?;
        }
        // A crash between recording a generation and retiring the one it
        // superseded leaves that one behind; the first open of the current
        // log in this process retires every older generation still held.
        if generation == current && current > 0 && !self.has_swept(principal_id) {
            // The sweep is synchronous fjall IO, so no lock is held across
            // it. Two opens racing here both sweep; a sweep is idempotent
            // (retiring a generation that is gone deletes nothing).
            for older in 0..current {
                self.retire(principal_id, older)?;
            }
            self.mark_swept(principal_id);
        }
        self.scoped(principal_id, generation)
    }

    fn retire_below(
        &self,
        principal_id: &PrincipalGenesis,
        generation: u64,
    ) -> Result<(), LogError> {
        let retired = self.generation(principal_id)?;
        self.generations
            .insert(
                principal_id.to_string().as_bytes(),
                generation.to_be_bytes(),
            )
            .map_err(|e| {
                LogError::Record(format!(
                    "recording the log generation of {principal_id}: {e}"
                ))
            })?;
        // Older generations were retired when their successors became
        // current, or are swept by the next open if a crash intervened.
        if retired < generation {
            self.retire(principal_id, retired)?;
        }
        Ok(())
    }
}

impl BlobStore for FjallBlobStore {
    fn put(
        &self,
        data: &[u8],
    ) -> impl std::future::Future<Output = Result<Blake3Hash, BlobStoreError>> + Send {
        let max_blob_size = self.max_blob_size;
        let blobs = self.blobs.clone();
        let data = data.to_vec();
        async move {
            if let Some(max) = max_blob_size
                && data.len() > max
            {
                return Err(BlobStoreError::BlobTooLarge {
                    size: data.len(),
                    max,
                });
            }
            let hash = Blake3Hash::from_bytes(*blake3::hash(&data).as_bytes());
            tokio::task::spawn_blocking(move || {
                blobs
                    .insert(hash.as_bytes(), data)
                    .map_err(|e| BlobStoreError::Backend(format!("fjall insert: {e}")))?;
                Ok(hash)
            })
            .await
            .map_err(|e| BlobStoreError::Backend(format!("spawn_blocking join failed: {e}")))?
        }
    }

    fn persist(&self) -> impl std::future::Future<Output = Result<(), BlobStoreError>> + Send {
        // One journal serves every keyspace of the database, the blobs and
        // the commit logs ([`EmlLogs`]) alike, so one sync covers both.
        // Data only: file metadata is not needed to find the journal again.
        let db = self.db.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                db.persist(fjall::PersistMode::SyncData)
                    .map_err(|e| BlobStoreError::Backend(format!("fjall persist: {e}")))
            })
            .await
            .map_err(|e| BlobStoreError::Backend(format!("spawn_blocking join failed: {e}")))?
        }
    }

    fn get(
        &self,
        hash: &Blake3Hash,
    ) -> impl std::future::Future<Output = Result<Option<Vec<u8>>, BlobStoreError>> + Send {
        let hash = *hash;
        let blobs = self.blobs.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let result = blobs
                    .get(hash.as_bytes())
                    .map_err(|e| BlobStoreError::Backend(format!("fjall get: {e}")))?;
                Ok(result.map(|slice| slice.to_vec()))
            })
            .await
            .map_err(|e| BlobStoreError::Backend(format!("spawn_blocking join failed: {e}")))?
        })
    }

    fn exists(
        &self,
        hash: &Blake3Hash,
    ) -> impl std::future::Future<Output = Result<bool, BlobStoreError>> + Send {
        let hash = *hash;
        let blobs = self.blobs.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                blobs
                    .contains_key(hash.as_bytes())
                    .map_err(|e| BlobStoreError::Backend(format!("fjall contains_key: {e}")))
            })
            .await
            .map_err(|e| BlobStoreError::Backend(format!("spawn_blocking join failed: {e}")))?
        })
    }

    fn iter(
        &self,
    ) -> impl std::future::Future<
        Output = Result<
            Box<dyn Iterator<Item = Result<Blake3Hash, BlobStoreError>> + Send>,
            BlobStoreError,
        >,
    > + Send {
        let blobs = self.blobs.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let iter = blobs.iter();
                let mut hashes = Vec::new();
                for guard in iter {
                    let key = guard
                        .key()
                        .map_err(|e| BlobStoreError::Backend(format!("fjall iter: {e}")))?;
                    let key_bytes: [u8; 32] = key.as_ref().try_into().map_err(|_| {
                        BlobStoreError::Backend(format!(
                            "fjall key length {}, expected 32",
                            key.len()
                        ))
                    })?;
                    hashes.push(Blake3Hash::from_bytes(key_bytes));
                }
                let iter: Box<dyn Iterator<Item = Result<Blake3Hash, BlobStoreError>> + Send> =
                    Box::new(hashes.into_iter().map(Ok));
                Ok(iter)
            })
            .await
            .map_err(|e| BlobStoreError::Backend(format!("spawn_blocking join failed: {e}")))?
        })
    }
}

#[cfg(test)]
mod tests;
