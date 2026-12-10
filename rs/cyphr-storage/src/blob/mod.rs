//! # Content-Addressed Blob Storage
//!
//! Backend-agnostic trait for content-addressed byte storage using BLAKE3.
//!
//! BLAKE3 is deliberately disjoint from the protocol's hash algorithms
//! (SHA-256, SHA-512). Storage hashes identify raw bytes for persistence;
//! protocol digests identify semantic objects for verification. Conflating
//! the two is a design error.
//!
//! ## Implementations
//!
//! - [`FjallBlobStore`] — LSM-tree backend (production)
//! - [`MemoryBlobStore`] — `HashMap`-backed (testing)

#[cfg(any(test, feature = "conformance-tests"))]
pub mod conformance;
mod memory;

use std::fmt;
use std::str::FromStr;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
pub use memory::MemoryBlobStore;

/// 32-byte BLAKE3 digest used as content address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Blake3Hash([u8; 32]);

impl Blake3Hash {
    /// Wrap a raw 32-byte array.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Access the underlying bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The label of a blob address: BLAKE3 is not a protocol `HashAlg`, so its
/// spelling lives here and nowhere else.
const LABEL: &str = "BLAKE3";

/// Text form: `BLAKE3:<b64ut>`, the one place a blob address is built.
impl fmt::Display for Blake3Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{LABEL}:{}", Base64UrlUnpadded::encode_string(&self.0))
    }
}

impl fmt::Debug for Blake3Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Blake3Hash({self})")
    }
}

/// Parses `BLAKE3:<b64ut>` only: a bare digest is refused, never guessed.
impl FromStr for Blake3Hash {
    type Err = Blake3HashParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let tail = s
            .strip_prefix(LABEL)
            .and_then(|t| t.strip_prefix(':'))
            .ok_or(Blake3HashParseError::Unlabelled)?;
        let mut bytes = [0u8; 32];
        let decoded = Base64UrlUnpadded::decode(tail, &mut bytes)
            .map_err(|_| Blake3HashParseError::InvalidDigest)?;
        if decoded.len() != bytes.len() {
            return Err(Blake3HashParseError::InvalidDigest);
        }
        Ok(Self(bytes))
    }
}

/// Error parsing a [`Blake3Hash`] from its text form.
#[derive(Debug, thiserror::Error)]
pub enum Blake3HashParseError {
    #[error("a blob address is `BLAKE3:<b64ut>`, not a bare or otherwise labelled digest")]
    Unlabelled,
    #[error("a blob address is 32 bytes of canonical unpadded base64url after `BLAKE3:`")]
    InvalidDigest,
}

/// Errors from [`BlobStore`] operations.
#[derive(Debug, thiserror::Error)]
pub enum BlobStoreError {
    /// I/O error from the underlying storage.
    #[error("blob store I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Backend-specific error (fjall, redb, etc.).
    #[error("blob store backend error: {0}")]
    Backend(String),

    /// Blob size exceeds maximum allowed size.
    #[error("blob too large: size {size} exceeds maximum allowed size {max}")]
    BlobTooLarge { size: usize, max: usize },
}

/// Content-addressed blob storage.
///
/// Implementations store raw bytes keyed by their BLAKE3 digest.
pub trait BlobStore: Send + Sync {
    /// Store a blob in the content store and return its BLAKE3 digest.
    ///
    /// The store computes the BLAKE3 hash internally and returns it.
    /// Deduplication is automatic (idempotent write).
    fn put(
        &self,
        data: &[u8],
    ) -> impl std::future::Future<Output = Result<Blake3Hash, BlobStoreError>> + Send;

    /// Retrieve raw bytes by their BLAKE3 digest.
    ///
    /// Returns `None` if the hash is not present.
    fn get(
        &self,
        hash: &Blake3Hash,
    ) -> impl std::future::Future<Output = Result<Option<Vec<u8>>, BlobStoreError>> + Send;

    /// Check whether a blob exists without retrieving it.
    fn exists(
        &self,
        hash: &Blake3Hash,
    ) -> impl std::future::Future<Output = Result<bool, BlobStoreError>> + Send;

    /// Make every write this store has accepted survive power loss before
    /// returning.
    ///
    /// A `put` that returned is visible to readers of this store and
    /// survives a process crash, but only a `persist` that returned makes
    /// it, and every record sharing this store's journal (the commit
    /// logs), survive a power cut. The engine calls it once per accepted
    /// commit, after the record is written and before the index is: an
    /// index row must never outlive the record it points at, and nothing
    /// may sign over (or release) a commit that a power cut can still
    /// erase.
    ///
    /// A backend with no volatile window (memory) has nothing to flush and
    /// returns `Ok`. There is deliberately no default: a wrapper that
    /// forgot to forward this would silently drop durability.
    fn persist(&self) -> impl std::future::Future<Output = Result<(), BlobStoreError>> + Send;

    /// Iterate over all stored blobs' digests.
    ///
    /// Used for index recovery.
    fn iter(
        &self,
    ) -> impl std::future::Future<
        Output = Result<
            Box<dyn Iterator<Item = Result<Blake3Hash, BlobStoreError>> + Send>,
            BlobStoreError,
        >,
    > + Send;
}

#[cfg(test)]
mod tests;
