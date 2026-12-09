//! Error types for the storage engine.

use crate::blob::BlobStoreError;
use crate::index::IndexerError;

/// Errors from [`super::StorageEngine`] operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EngineError {
    /// Propagated from the blob store backend.
    #[error("blob store: {0}")]
    BlobStore(#[from] BlobStoreError),

    /// Propagated from the indexer backend.
    #[error("indexer: {0}")]
    Indexer(#[from] IndexerError),

    /// The record could not be made durable, now or at an earlier write.
    /// Until the process restarts the engine refuses every write: a sync
    /// that failed may have dropped the pages it covered, so a later sync
    /// that succeeds proves nothing about them, and a signature over a
    /// commit those pages held would attest state a power cut can erase.
    #[error("record not durable, writes refused until restart: {0}")]
    DurabilityLost(String),

    /// Requested resource was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Caller-provided input was invalid.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// A lookup key names several principals (a Principal Root held by
    /// more than one, or a resync anchor held at several positions of one
    /// chain), so no single one can be chosen. Address the principal by a
    /// key that is unique to it, its PG.
    #[error("ambiguous: {0}")]
    Ambiguous(String),

    /// Propagated from Principal replay (import/load).
    #[error("load: {0}")]
    Load(#[from] crate::import::LoadError),

    /// Propagated from the Cyphr protocol layer.
    #[error("protocol: {0}")]
    Protocol(#[from] cyphr::Error),

    /// Raw blob bytes failed JSON parsing.
    #[error("malformed blob: {0}")]
    MalformedBlob(String),

    /// A coz dated at or after its key's naked revoke is signed by that
    /// key (SPEC 6.4).
    #[error("signed by a revoked key: {key}")]
    DeadKey {
        /// Thumbprint of the revoked key (base64url).
        key: String,
    },

    /// A rival signed by `key` is refused and nothing of it stored: `key`
    /// already holds [`BRANCH_PER_KEY`](super::BRANCH_PER_KEY) retained
    /// rivals of this principal, or the principal already holds
    /// [`BRANCH_LIMIT`](super::BRANCH_LIMIT) in all. The per-key quota is
    /// what stops one key from filling the slots other keys' rivals need.
    #[error("branch limit reached: no slot left for a rival signed by key {key}")]
    BranchLimit {
        /// Thumbprint of the key that signed the refused rival.
        key: String,
    },

    /// The death table holds the operator's ceiling of keys, so the revoke
    /// of a key no stored principal holds is refused and nothing of it
    /// stored. The revoke of a held key is still recorded (SPEC 6.4).
    #[error("death set is full ({ceiling} keys)")]
    DeathSetFull {
        /// The configured ceiling, in keys.
        ceiling: u64,
    },

    /// The operator's storage ceiling is reached: the write would take the
    /// stored bytes past it, so it is refused and nothing of it stored.
    /// Storage pressure is relieved by refusal, never by pruning history.
    #[error("storage is full: {stored} of {ceiling} bytes stored, and this write adds {incoming}")]
    StorageFull {
        /// The configured ceiling, in bytes.
        ceiling: u64,
        /// What the engine holds.
        stored: u64,
        /// What the refused write would add (an upper bound).
        incoming: u64,
    },

    /// The filesystem under the store would be left with less free space
    /// than the floor requires (no fixed ceiling is set): the write is
    /// refused and nothing of it stored. `free` is as last read, so it may
    /// lag the disk by up to the re-read interval.
    #[error(
        "this write would leave storage below its free-space floor: {free} bytes free, the floor \
         is {line}, and this write adds {incoming}"
    )]
    FreeSpaceFloor {
        /// Free bytes on the filesystem, as last read.
        free: u64,
        /// Free bytes that must remain: the floor's line.
        line: u64,
        /// What the refused write would add (an upper bound).
        incoming: u64,
    },

    /// A commit was admitted through the embedded principal `member` at its
    /// PR `b`, and the commits `b` descends from are not all held: blobs were
    /// lost. The commit is not replayable; it is never read as opaque.
    #[error("embedded principal {member} at PR {b} is not replayable: its ancestry is not held")]
    EmbeddedPinLost {
        /// The digest in the embedding principal's Key Tree.
        member: String,
        /// The PR the commit was admitted against.
        b: String,
    },

    /// The principal is in Error (SPEC 15.5: an unresolved fork) and the
    /// bundle does not resolve it, so it is refused. A refused commit that
    /// verifies on a held branch is kept as evidence.
    #[error("principal {principal_id} is in Error: only a fork resolution is admitted")]
    Errored {
        /// The principal's storage key.
        principal_id: cyphr::PrincipalGenesis,
    },

    /// The engine takes only the chain and the bundle carries data actions:
    /// nothing of it is stored.
    #[error("this server does not accept data actions")]
    DataActionsOff,

    /// A data action is over the engine's action cap
    /// ([`StorageEngine::with_max_action_bytes`](super::StorageEngine::with_max_action_bytes)):
    /// nothing of the bundle is stored.
    #[error("action {index} is {size} bytes, over the {max}-byte limit")]
    ActionTooLarge {
        /// The action's position in the bundle.
        index: usize,
        /// Its size in bytes.
        size: usize,
        /// The limit.
        max: usize,
    },

    /// The genesis the caller names is not the one the principal stands
    /// on, whether the store's record or the genesis its first commit
    /// discloses: the offered chain is not held under an id its genesis
    /// does not derive.
    #[error("the genesis offered is not the principal's: {0}")]
    GenesisMismatch(String),

    /// The invite was already spent: a token is good for one admission.
    #[error("the invite is already spent")]
    InviteSpent,

    /// The engine's commit-tree storage factory failed to produce a fresh
    /// storage instance for a `Principal`.
    #[error("storage: {0}")]
    Storage(String),
}

impl EngineError {
    /// Whether this is a fault of the store rather than its verdict on what
    /// it was offered. A refusal is an answer (a held commit, a fork kept as
    /// evidence); a fault, a failed sync included, means nothing a round
    /// reports as kept is durable.
    #[must_use]
    pub fn is_store_fault(&self) -> bool {
        matches!(
            self,
            Self::BlobStore(_) | Self::Indexer(_) | Self::Storage(_) | Self::DurabilityLost(_)
        )
    }
}

impl From<cyphr::replay::BundleWireError> for EngineError {
    /// The one answer to a wire bundle the core refuses to decode: the
    /// core's own protocol refusal where it names one (an unsupported
    /// algorithm, a key that is not its `tmb`, a shape that is no commit),
    /// else a malformed blob naming the coz or the keys at fault.
    fn from(e: cyphr::replay::BundleWireError) -> Self {
        use cyphr::replay::WireError;
        match e.error {
            WireError::Key(p) | WireError::Protocol(p) => Self::Protocol(p),
            WireError::Shape(shape) => Self::Protocol(shape.into()),
            other @ (WireError::NotJson
            | WireError::MissingPay
            | WireError::BadSig
            | WireError::Header(_)
            | WireError::KeyFields
            | WireError::Misplaced
            | WireError::EmptyTransaction
            | WireError::EmptyBundle
            | WireError::Rider
            | WireError::StrayKeys
            | WireError::MissingKey
            | WireError::CzdMismatch
            | WireError::CadMismatch
            | WireError::StrayKey { .. }
            | WireError::DuplicateKeyEntry { .. }) => match e.coz {
                Some(i) => Self::MalformedBlob(format!("blob {i}: {other}")),
                None => Self::MalformedBlob(format!("keys: {other}")),
            },
        }
    }
}
