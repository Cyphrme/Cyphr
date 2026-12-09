//! # Storage Engine
//!
//! Coordination layer that joins [`BlobStore`] and [`Indexer`] into
//! coherent read and write paths.
//!
//! The engine does not own storage or indexing logic — it orchestrates
//! both to serve assembled responses. This is the layer that the HTTP
//! server programs against.
//!
//! ## Read Path
//!
//! - [`StorageEngine::get_tip`] — current principal state (index only)
//! - [`StorageEngine::get_patch`] — commit chain + blob content (index → blobs)
//! - [`StorageEngine::get_entity`] — digest resolution + blob fetch (index → blob)
//!
//! ## Write Path
//!
//! - [`StorageEngine::ingest_commit`] — store blobs, build index entry

mod branches;
mod ceiling;
mod death;
mod error;
mod forks;
mod ingest;
mod invites;
mod kept;
mod logins;
mod read;
mod rebuild;
mod records;
mod resync;
mod verifier;

use std::sync::Arc;

pub use branches::{
    BRANCH_DEPTH, BRANCH_LIMIT, BRANCH_PER_KEY, BranchEntry, BranchTip, ErrorState, ForkEvidence,
    ForkView, HeldHead, PatchBranch, Recovery, Review,
};
use branches::{BranchStore, PairKept, Retained, held_of, in_error, stays_errored};
use ceiling::Ceiling;
pub use ceiling::{
    DEFAULT_MIN_FREE_FRACTION, DEFAULT_RECHECK_EVERY_WRITES, FilesystemSpace, FixedSpace,
    FreeSpace, FreeSpaceSource,
};
use cyphr::PrincipalGenesis;
pub use cyphr::fork::{Assessment, Consensus, Contest, ForkPoint};
use cyphr::fork::{Held, assessed_from, assessment};
use cyphr::replay::{CommitBundle, CommitWire, WireBundle};
use cyphr::revoke::Cutoff;
use cyphr::state::{StateDigest, TaggedDigest};
pub use death::HeldRevoke;
use death::{self_revoked_keys, thumbprint_of};
pub use error::EngineError;
pub use ingest::{
    BundleAnswer, CommittedTip, DEFAULT_MAX_ACTION_BYTES, IngestResult, PulledAnswers, PulledOffer,
    ResyncOffer,
};
use ingest::{
    Durability, LockKey, PrincipalLocks, StagedBuild, disclosed_genesis, no_disclosed_genesis,
    record_key,
};
pub use kept::AtTip;
use kept::{
    BoundedCache, Counter, Counters, DEFAULT_KEPT_CAPACITY, Kept, KeptStates, ROOTS_MEMO_CAPACITY,
    Verified, VerifiedFuture,
};
use read::{
    ActionHistory, HeldActions, HeldCache, HeldRead, HeldTips, PinSource, StoredChain,
    action_bundle, replay_first, replay_order, signed_of,
};
pub use read::{DerivedRoots, PatchActions, PatchFork, PatchResponse, StoredEntry};
use rebuild::HealGate;
pub use rebuild::{QuarantineReason, QuarantinedManifest, RebuildReport};
use records::*;
pub use records::{
    ActionManifest, CommitManifest, EmbeddedPin, PinRecord, PositionRecord, Record, RecordKind,
    ResyncRecord, RevokeRecord, Shape, decode_record,
};
// What only a test builds or reads by hand: the keyspace prefixes and the
// record writer. A production caller reads a record through the engine.
#[cfg(any(test, feature = "test-utils"))]
pub use records::{
    ACTION_MANIFEST_PREFIX, BRANCH_MANIFEST_PREFIX, COMMIT_MANIFEST_PREFIX, PIN_RECORD_PREFIX,
    POSITION_RECORD_PREFIX, RESYNC_RECORD_PREFIX, REVOKE_RECORD_PREFIX, SPENT_INVITE_PREFIX,
    encode_record,
};
use resync::Asserted;
pub use resync::ResyncReceipt;
use verifier::VerifierRows;
pub use verifier::{Advance, HeldPosition};

use crate::KeyEntry;
use crate::blob::{Blake3Hash, BlobStore};
use crate::index::{
    BranchRow, CommitRef, DeriveToken, IndexableCommit, IndexableCoz, Indexer, IndexerWrite,
    ResyncRow, TipState,
};

/// The key entries of a commit's index keys: what the engine keeps of a
/// bundle's `keys` (`alg`, `pub`, `tmb`; `tag` and `now` are unsigned
/// labels).
fn key_entries(keys: &[crate::PublicKeyInfo]) -> Vec<KeyEntry> {
    keys.iter()
        .map(|k| KeyEntry {
            alg: k.algorithm.clone(),
            pub_key: k.public_key.clone(),
            tmb: k.thumbprint.clone(),
            tag: None,
            now: None,
        })
        .collect()
}

/// The key that signed a commit: its closing `commit/create` coz's. A
/// commit with none is no commit the engine admitted, so it is an error
/// to be reported, never a signer taken to be nobody.
fn commit_signer(commit: &IndexableCommit) -> Result<coz::Thumbprint, EngineError> {
    let signers: Vec<(&str, String)> = commit
        .cozies
        .iter()
        .map(|c| (c.typ.as_str(), c.tmb.to_b64()))
        .collect();
    let tmb = cyphr::replay::commit_signer(signers.iter().map(|(typ, tmb)| (*typ, tmb.as_str())))
        .ok_or_else(|| {
        EngineError::MalformedBlob(format!(
            "commit {} has no closing commit/create coz",
            commit
                .commit_ids
                .first()
                .map_or_else(String::new, ToString::to_string)
        ))
    })?;
    thumbprint_of(tmb)
}

/// Why a [`LogFactory`] could not do what it was asked.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LogError {
    /// The record of a principal's current generation could not be read,
    /// written, or is not a generation.
    #[error("log generation record: {0}")]
    Record(String),
    /// A log could not be opened.
    #[error("opening a log: {0}")]
    Open(String),
    /// An older generation of a log could not be retired.
    #[error("retiring a log: {0}")]
    Retire(String),
}

impl From<LogError> for EngineError {
    fn from(e: LogError) -> Self {
        Self::Storage(e.to_string())
    }
}

/// Opens each principal's commit log (its EML, a cache of its canonical
/// chain, I1) by generation. A fork resolved by re-pointing the chain
/// leaves the old log holding the abandoned branch's leaves, so the engine
/// regenerates the log into the next generation and retires the old one;
/// the factory records which generation is current, beside the logs, so a
/// restart opens it. The record names a cache, never chain state: losing
/// it costs one more regeneration.
pub trait LogFactory<S>: Send + Sync {
    /// The current generation of `principal_id`'s log: the last one
    /// [`Self::retire_below`] made current, else 0.
    ///
    /// # Errors
    ///
    /// [`LogError::Record`]: why the record cannot be read.
    fn generation(&self, principal_id: &PrincipalGenesis) -> Result<u64, LogError>;

    /// Open generation `generation` of `principal_id`'s log, independent
    /// of every other principal's and generation's. A generation above the
    /// current one opens empty.
    ///
    /// # Errors
    ///
    /// [`LogError::Open`]: why the log cannot be opened.
    fn open(&self, principal_id: &PrincipalGenesis, generation: u64) -> Result<S, LogError>;

    /// Make `generation` the current generation of `principal_id`'s log,
    /// retiring the older ones.
    ///
    /// # Errors
    ///
    /// [`LogError::Record`]: why the record cannot be written, or [`LogError::Retire`] an older
    /// generation cannot be dropped.
    fn retire_below(
        &self,
        principal_id: &PrincipalGenesis,
        generation: u64,
    ) -> Result<(), LogError>;

    /// Whether a log outlives the principal that wrote it, so that opening
    /// it again finds the leaves it was given. Only then can a kept
    /// [`cyphr::PrincipalState`] resume over it; for a log that does not,
    /// the engine keeps no state.
    fn durable(&self) -> bool {
        true
    }
}

/// The [`LogFactory`] of in-memory logs: every open is a fresh, empty
/// [`cyphr::eml::MemoryStorage`], so a log never outlives its principal and
/// is never stale.
pub struct MemoryLogs;

impl LogFactory<cyphr::eml::MemoryStorage> for MemoryLogs {
    fn generation(&self, _principal_id: &PrincipalGenesis) -> Result<u64, LogError> {
        Ok(0)
    }

    fn open(
        &self,
        _principal_id: &PrincipalGenesis,
        _generation: u64,
    ) -> Result<cyphr::eml::MemoryStorage, LogError> {
        Ok(cyphr::eml::MemoryStorage::new())
    }

    fn retire_below(
        &self,
        _principal_id: &PrincipalGenesis,
        _generation: u64,
    ) -> Result<(), LogError> {
        Ok(())
    }

    fn durable(&self) -> bool {
        false
    }
}

// Compile-time proof that the engine's write path is `Send` for every
// backend, so the server's multi-threaded runtime can drive it over the
// durable store: a `!Send` value held across one of its awaits fails here.
const _: () = {
    fn assert_send<T: Send>(_: &T) {}
    #[allow(dead_code)]
    fn submit_commit_is_send<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage>(
        engine: &StorageEngine<B, I, S>,
        id: &PrincipalGenesis,
        commit: &CommitBundle,
    ) {
        assert_send(&engine.submit_commit(id, None, commit));
    }
};

/// Coordinated storage engine joining blob and index layers.
///
/// Generic over backend implementations. Use `MemoryBlobStore` +
/// `MemoryIndexer` for tests, production backends for deployment.
///
/// The third type parameter, `S`, is the storage backend for each
/// [`cyphr::Principal`]'s Commit Tree; it defaults to
/// [`cyphr::eml::MemoryStorage`] so every existing call site that spells the
/// bare `StorageEngine<B, I>` (via [`Self::new`]) continues to mean exactly
/// what it meant before this parameter existed. A durable backend is wired
/// up via [`Self::with_log_factory`] instead.
pub struct StorageEngine<B, I, S: cyphr::eml::Storage = cyphr::eml::MemoryStorage> {
    blob_store: B,
    indexer: I,
    /// Produces a fresh, independent `S` instance for each `Principal` this
    /// engine constructs or reconstructs. Never a single `S` instance
    /// shared/aliased across multiple live principals: `eml::Storage`'s
    /// methods take `&mut self` on an owned instance, so two principals can
    /// never validly share one. Fallible because opening a real
    /// disk-backed backend can fail.
    ///
    /// Keyed by the principal's `principal_id` and the log's generation, so
    /// a factory backed by a durable, physically-shared database can give
    /// each principal (and each regeneration of its log) an isolated
    /// keyspace instead of colliding on positional Commit Tree keys.
    logs: Box<dyn LogFactory<S>>,
    /// Per-principal serialization points for [`Self::submit_commit`].
    principal_locks: PrincipalLocks,
    /// Set once [`Self::ensure_healed`] has run [`Self::rebuild_index_from_manifests`]
    /// successfully for this engine instance. See `ensure_healed`'s docs for
    /// why this is scoped per-instance rather than per-backend.
    healed: HealGate,
    /// Retained non-canonical branches and the fork reads kept between
    /// uses.
    branches: BranchStore,
    /// Each principal's verified state between its uses ([`Kept`]), and
    /// whether every use is checked against a cold replay
    /// ([`Self::with_kept_shadow`]).
    kept: KeptStates,
    /// Whether the log factory's logs outlive a replay: states are kept
    /// only over logs that do.
    logs_durable: bool,
    /// The engine's cost counters, which tests pin.
    counters: Counters,
    /// Bytes the blob store holds, as this engine counts them: set by the
    /// rebuild scan, grown by each new blob it writes.
    stored_bytes: std::sync::atomic::AtomicU64,
    /// When a write is refused for want of room: a fixed figure or a
    /// free-space floor; neither until one is set.
    ceiling: Ceiling,
    /// Whether a bundle carrying data actions is accepted
    /// ([`Self::with_data_actions`]).
    data_actions: bool,
    /// The most bytes one data action's wire blob may take
    /// ([`Self::with_max_action_bytes`]).
    max_action_bytes: usize,
    /// The visits one resolution of an embedded principal may spend
    /// ([`Self::with_embed_budget`]).
    embed_budget: usize,
    /// How many keys the death table may hold before the revoke of a key no
    /// stored principal holds is refused ([`Self::with_max_dead_keys`]).
    max_dead_keys: Option<u64>,
    /// The engine's source of the time it receives a write ([`Self::with_clock`]).
    clock: cyphr::principal::Clock,
    /// The four roots at each commit this engine admitted or derived,
    /// by principal id and commit id: a commit's roots depend on its
    /// history alone, so an entry is exact for the commit that names it.
    roots_at: BoundedCache<(PrincipalGenesis, String), DerivedRoots>,
    /// Principal states a search for a rival's fork point read, by principal
    /// and the Principal Root of the last commit each folds: a bounded read
    /// cache of what a replay of the stored chain derives (I1). A miss
    /// replays from storage.
    states: BoundedCache<(PrincipalGenesis, String), Arc<cyphr::Principal>>,
    /// Whether a record sync has failed, and the gate that orders syncs
    /// ([`Self::persist_record`]).
    durability: Durability,
}

impl<B: BlobStore, I: Indexer + IndexerWrite> StorageEngine<B, I, cyphr::eml::MemoryStorage> {
    /// Create a new engine wrapping the given backends, with each
    /// [`cyphr::Principal`]'s Commit Tree backed by an in-memory
    /// [`cyphr::eml::MemoryStorage`] instance (discarded when the principal
    /// is dropped — full history is always replayed from the blob/index
    /// layers on the next [`Self::load_principal`]).
    ///
    /// For a durable commit-tree backend, use [`Self::with_log_factory`].
    pub fn new(blob_store: B, indexer: I) -> Self {
        Self::with_log_factory(blob_store, indexer, MemoryLogs)
    }
}

/// Whether shadow checking is asked for by the environment: only a build
/// with `test-utils` reads it, so a release engine's behaviour is never
/// set from outside its constructor's arguments.
#[cfg(any(test, feature = "test-utils"))]
fn kept_shadow_from_env() -> bool {
    std::env::var_os("CYPHR_KEPT_SHADOW").is_some_and(|v| v != "0")
}

#[cfg(not(any(test, feature = "test-utils")))]
fn kept_shadow_from_env() -> bool {
    false
}

impl<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage> StorageEngine<B, I, S> {
    /// Create a new engine wrapping the given backends, with `logs` opening
    /// each [`cyphr::Principal`]'s Commit Tree storage by principal and
    /// generation ([`LogFactory`]). See [`Self`]'s `logs` field docs for why
    /// this is a factory rather than a single shared `S` instance.
    pub fn with_log_factory(blob_store: B, indexer: I, logs: impl LogFactory<S> + 'static) -> Self {
        let logs_durable = logs.durable();
        Self {
            blob_store,
            indexer,
            logs: Box::new(logs),
            principal_locks: PrincipalLocks::new(),
            healed: HealGate::new(),
            branches: BranchStore::new(DEFAULT_KEPT_CAPACITY),
            kept: KeptStates::new(
                if logs_durable {
                    DEFAULT_KEPT_CAPACITY
                } else {
                    0
                },
                kept_shadow_from_env(),
            ),
            logs_durable,
            counters: Counters::default(),
            stored_bytes: std::sync::atomic::AtomicU64::new(0),
            ceiling: Ceiling::default(),
            data_actions: true,
            max_action_bytes: DEFAULT_MAX_ACTION_BYTES,
            embed_budget: cyphr::DEFAULT_BUDGET,
            max_dead_keys: None,
            clock: cyphr::principal::system_clock,
            roots_at: BoundedCache::new(ROOTS_MEMO_CAPACITY),
            states: BoundedCache::new(DEFAULT_KEPT_CAPACITY),
            durability: Durability::new(),
        }
    }

    /// Refuse a write that would take the stored bytes past `ceiling`
    /// ([`EngineError::StorageFull`]); `None`, the default, sets no ceiling.
    /// The count is the blob store's bytes, as the rebuild scan found them
    /// plus what this engine has written since, so concurrent writes can
    /// overshoot it by what they add together.
    #[must_use]
    pub fn with_storage_ceiling(mut self, ceiling: Option<u64>) -> Self {
        self.ceiling.set_fixed(ceiling);
        self
    }

    /// Whether a bundle carrying data actions is accepted; the default is
    /// that it is. Off, such a bundle is refused whole
    /// ([`EngineError::DataActionsOff`]) and the engine takes only the
    /// chain.
    #[must_use]
    pub fn with_data_actions(mut self, accept: bool) -> Self {
        self.data_actions = accept;
        self
    }

    /// The most bytes one data action's wire blob may take; a bundle
    /// carrying a larger one is refused whole
    /// ([`EngineError::ActionTooLarge`]). The default is
    /// [`DEFAULT_MAX_ACTION_BYTES`].
    #[must_use]
    pub fn with_max_action_bytes(mut self, max: usize) -> Self {
        self.max_action_bytes = max;
        self
    }

    /// The visits one admission may spend following the embedded principals
    /// a signer may belong to, each member visited costing one; the members
    /// past it are unresolved and the push is answered as a retry
    /// ([`cyphr::Error::EmbedUnresolved`]). The default is
    /// [`cyphr::DEFAULT_BUDGET`].
    #[must_use]
    pub fn with_embed_budget(mut self, budget: usize) -> Self {
        self.embed_budget = budget;
        self
    }

    /// Refuse the revoke of a key no stored principal holds once the death
    /// table holds `ceiling` keys ([`EngineError::DeathSetFull`]); `None`,
    /// the default, sets no ceiling. The revoke of a held key is recorded
    /// whatever it is (SPEC 6.4).
    #[must_use]
    pub fn with_max_dead_keys(mut self, ceiling: Option<u64>) -> Self {
        self.max_dead_keys = ceiling;
        self
    }

    /// Refuse a write that would leave less than `min_free_fraction` (0
    /// through 1) of the filesystem `source` reads free
    /// ([`EngineError::StorageFull`]). The source is read now and again every
    /// `every_writes` writes, so the store can overshoot the floor by what
    /// the blobs written between reads add (the index and logs beside them are
    /// not counted). A fixed ceiling
    /// ([`Self::with_storage_ceiling`]) overrides it, whichever is set first.
    #[must_use]
    pub fn with_free_space_floor(
        mut self,
        source: Arc<dyn FreeSpaceSource>,
        min_free_fraction: f64,
        every_writes: u32,
    ) -> Self {
        self.ceiling
            .set_floor(source, min_free_fraction, every_writes);
        self
    }

    /// [`Self::with_free_space_floor`] with [`DEFAULT_MIN_FREE_FRACTION`]
    /// read every [`DEFAULT_RECHECK_EVERY_WRITES`] writes.
    #[must_use]
    pub fn with_default_free_space_floor(self, source: Arc<dyn FreeSpaceSource>) -> Self {
        self.with_free_space_floor(
            source,
            DEFAULT_MIN_FREE_FRACTION,
            DEFAULT_RECHECK_EVERY_WRITES,
        )
    }

    /// The free-space floor's fraction and re-read interval, if one is set.
    pub fn free_space_floor(&self) -> Option<(f64, u32)> {
        self.ceiling.floor()
    }

    /// Read the time a write is received from `clock` instead of the system
    /// clock. A write when it reads below 1 is refused
    /// ([`Self::receipt_time`]).
    #[must_use]
    pub fn with_clock(mut self, clock: cyphr::principal::Clock) -> Self {
        self.clock = clock;
        self
    }

    /// When a write received now was first seen (Unix seconds): what the
    /// manifest records as `seen` and a self-revoke takes as its cutoff.
    ///
    /// # Errors
    ///
    /// [`cyphr::Error::TimestampPast`] when the clock reads below 1, as the
    /// core refuses such a `now`: a receipt at the epoch would make a
    /// key's cutoff the epoch.
    pub(super) fn receipt_time(&self) -> Result<i64, EngineError> {
        match (self.clock)() {
            now if now < 1 => Err(EngineError::Protocol(cyphr::Error::TimestampPast)),
            now => Ok(now),
        }
    }

    /// [`Self::with_storage_ceiling`] on an engine already built.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_storage_ceiling(&mut self, ceiling: Option<u64>) {
        self.ceiling.set_fixed(ceiling);
    }

    /// Bytes the blob store holds, as this engine counts them.
    pub fn stored_bytes(&self) -> u64 {
        self.stored_bytes.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Refuse before anything is written when `incoming` more bytes would
    /// pass the ceiling or the floor. An upper bound: a blob already held adds nothing,
    /// which this does not credit.
    pub(super) fn ensure_room(&self, incoming: u64) -> Result<(), EngineError> {
        self.ceiling.admit(self.stored_bytes(), incoming)
    }

    /// `put`, counting the bytes of a blob the store did not hold.
    pub(super) async fn put_counted(&self, bytes: &[u8]) -> Result<Blake3Hash, EngineError> {
        let expected = Blake3Hash::from_bytes(*blake3::hash(bytes).as_bytes());
        let known = self.blob_store.exists(&expected).await?;
        let hash = self.blob_store.put(bytes).await?;
        if !known {
            self.stored_bytes.fetch_add(
                u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                std::sync::atomic::Ordering::SeqCst,
            );
        }
        Ok(hash)
    }

    /// Keep at most `capacity` principals' verified states between their
    /// uses; 0 keeps none, so every write and every read replays the
    /// principal's history from the blob store. An engine over logs that do not outlive
    /// a replay ([`LogFactory::durable`]) keeps none whatever this says.
    #[must_use]
    pub fn with_kept_states(mut self, capacity: usize) -> Self {
        self.kept = self
            .kept
            .resized(if self.logs_durable { capacity } else { 0 });
        // The fork reads are a cache of the index, not of the logs, so they
        // are kept whatever the logs do.
        self.branches.resize_forks(capacity);
        self.states = BoundedCache::new(capacity);
        self
    }

    /// Replay cold, and compare with the kept state, every time a write
    /// or a reader would use one: a divergence is logged and fails the
    /// write with [`EngineError::Storage`], so a run that exercises it
    /// cannot pass over one. A build with the `test-utils` feature also
    /// turns it on at construction when the `CYPHR_KEPT_SHADOW` environment
    /// variable is set and not `0`; a release build never reads it.
    #[must_use]
    pub fn with_kept_shadow(mut self, on: bool) -> Self {
        self.kept.set_shadow(on);
        self
    }

    /// [`Self::with_kept_shadow`] on an engine already built, such as one a
    /// server state owns.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_kept_shadow(&mut self, on: bool) {
        self.kept.set_shadow(on);
    }

    /// Uses of a principal, by a write or a reader, served from a kept
    /// state, over this engine's lifetime.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn kept_hits(&self) -> u64 {
        self.counters.get(Counter::KeptHits)
    }

    /// How many principal states the rival search keeps now, at most the
    /// kept-state capacity ([`Self::with_kept_states`]).
    #[cfg(any(test, feature = "test-utils"))]
    pub fn state_cache_len(&self) -> usize {
        self.states.len()
    }

    /// States a rival's search read from the state cache instead of
    /// replaying them, over this engine's lifetime.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn state_cache_hits(&self) -> u64 {
        self.counters.get(Counter::StateCacheHits)
    }

    /// Uses of a stored principal that replayed its history because no
    /// kept state matched.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn kept_misses(&self) -> u64 {
        self.counters.get(Counter::KeptMisses)
    }

    /// Shadow checks where a kept state differed from the replay. Must be
    /// 0: a kept state is a cache of the replay, never another answer.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn kept_divergences(&self) -> u64 {
        self.counters.get(Counter::KeptDivergences)
    }

    /// Stored commits replayed by whole-chain or bounded replays, over this
    /// engine's lifetime: what a write or a root derivation cost in
    /// protocol checks.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn commits_replayed(&self) -> u64 {
        self.counters.get(Counter::CommitsReplayed)
    }

    /// Commit records this engine has read from its index, over its
    /// lifetime: what a request cost in index reads, which the replay count
    /// cannot see (a walk of the chain checks no signature).
    #[cfg(any(test, feature = "test-utils"))]
    pub fn chain_rows_read(&self) -> u64 {
        self.counters.get(Counter::ChainRowsRead)
    }

    /// The index's commit records of `principal_id` from `from` to `to`
    /// ([`Indexer::get_commit_chain`]), counted: every chain read the
    /// engine makes goes through here.
    async fn chain(
        &self,
        principal_id: &PrincipalGenesis,
        from: Option<u64>,
        to: Option<u64>,
    ) -> Result<Vec<CommitRef>, crate::index::IndexerError> {
        let rows = self
            .indexer
            .get_commit_chain(principal_id, from, to)
            .await?;
        self.counters.add(Counter::ChainRowsRead, rows.len() as u64);
        Ok(rows)
    }

    /// The state the next write of `principal_id` would start from if it
    /// is kept and current (the tip it stands at is the principal's tip
    /// now). A cache of the replay of the stored chain, exposed so a test
    /// can hold it to that.
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn kept_state(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> Option<cyphr::PrincipalState> {
        let key = self.resolve_key(principal_id).await.ok()?;
        let stored = key.as_ref().unwrap_or(principal_id);
        let lock = self.principal_lock(stored);
        let write = Self::lock_writes(&lock, stored).await;
        let tip = self.indexer.get_tip(stored).await.ok()??;
        let kept = self.kept.copy(&write)?;
        (kept.tip == tip.commit_id).then_some(kept.state)
    }

    /// The stored principal `principal_id`, verified, at its tip: the one
    /// way a reader gets a principal's verified state (a token check, a
    /// login, a proof, a gossip round, a root derivation). `None` for a
    /// principal that is not stored.
    ///
    /// Read from the state the engine keeps when that is at the tip the
    /// index names, at the cost of the state's unshared part and no check
    /// of the history. Otherwise (after a restart, an eviction, or a write
    /// that could not leave its state kept) the stored chain is replayed
    /// once and the state kept, so the next reader and the next write are
    /// served from it. Either way it is the state the replay of the blob
    /// store builds (I1). Serialized with the principal's writes.
    ///
    /// Over logs that do not outlive a replay nothing is kept
    /// ([`LogFactory::durable`]) and every call replays.
    ///
    /// # Errors
    ///
    /// As [`Self::load_principal`].
    pub async fn at_tip(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> Result<Option<AtTip<S>>, EngineError> {
        self.ensure_healed().await?;
        let key = self.resolve_key(principal_id).await?;
        let stored = key.as_ref().unwrap_or(principal_id);
        // Asked before the lock is made: an id that names nothing must not
        // grow the lock map.
        if self.indexer.get_tip(stored).await?.is_none() {
            return Ok(None);
        }
        let lock = self.principal_lock(stored);
        let write = Self::lock_writes(&lock, stored).await;
        let Some(tip) = self.indexer.get_tip(stored).await? else {
            return Ok(None);
        };
        let verified = self.verified(stored, None, &tip, &write).await?;
        self.keep(
            verified.principal.state().clone(),
            &tip.commit_id,
            tip.commit_count,
            verified.embeds,
            &write,
        );
        Ok(Some(AtTip::new(verified.principal)))
    }

    /// The tip this store holds of the principal `member` names (its PG or
    /// a PR it held, tagged), for a verifier replaying the principal
    /// `own_id` that embeds it (SPEC 10.7): read at its tip from the state
    /// the store keeps, the naked revokes held applied, `Error` marked.
    /// `None` when `member` names no principal held, several, or `own_id`
    /// itself. The store is the source of the tip, never a network.
    ///
    /// # Errors
    ///
    /// An [`EngineError`] when the held principal cannot be read.
    pub async fn embedded_tip(
        &self,
        member: &str,
        own_id: &PrincipalGenesis,
    ) -> Result<Option<cyphr::Tip>, EngineError> {
        self.ensure_healed().await?;
        Ok(self.held_tip(member, own_id).await?.map(|(tip, ..)| tip))
    }

    /// How many accepted commits have had their commit-log append fail
    /// after their manifest was stored, over this engine's lifetime. Each
    /// is repaired by the next load of its principal; a count that keeps
    /// rising means the log store is failing, which the push answers alone
    /// do not show.
    pub fn log_append_failures(&self) -> u64 {
        self.counters.get(Counter::LogAppendFailures)
    }

    /// The principals held, `limit` at a time in id order, after `after`
    /// (`None` for the first page), each with its commit count.
    ///
    /// # Errors
    ///
    /// The index's fault.
    pub async fn principals_after(
        &self,
        after: Option<&PrincipalGenesis>,
        limit: usize,
    ) -> Result<Vec<crate::index::PrincipalSummary>, EngineError> {
        Ok(self.indexer.principals_after(after, limit).await?)
    }

    /// How many action-only bundles `principal_id` holds, counted without
    /// loading them.
    ///
    /// # Errors
    ///
    /// The index's fault.
    pub async fn action_count(&self, principal_id: &PrincipalGenesis) -> Result<u64, EngineError> {
        Ok(self.indexer.action_count(principal_id).await?)
    }

    /// Call `each` with the hash and bytes of every naked-revoke record in
    /// the blob store: the key death set, which no commit carries.
    ///
    /// # Errors
    ///
    /// [`RecordScanError::Store`] when the blob store cannot be listed or
    /// read, [`RecordScanError::Each`] with `each`'s own refusal.
    pub async fn for_each_revoke_record<E>(
        &self,
        mut each: impl FnMut(&Blake3Hash, &[u8]) -> Result<(), E>,
    ) -> Result<(), RecordScanError<E>> {
        let hashes = self
            .blob_store
            .iter()
            .await
            .map_err(RecordScanError::Listing)?;
        for hash in hashes {
            let hash = hash.map_err(RecordScanError::Listing)?;
            let Some(blob) = self
                .blob_store
                .get(&hash)
                .await
                .map_err(RecordScanError::Reading)?
            else {
                continue;
            };
            if RecordKind::of(&blob) == Some(RecordKind::Revoke) {
                each(&hash, &blob).map_err(RecordScanError::Each)?;
            }
        }
        Ok(())
    }

    /// The underlying blob store, for tests that read what the engine wrote.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn blob_store(&self) -> &B {
        &self.blob_store
    }

    /// The underlying indexer, for tests that read what the engine wrote.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn indexer(&self) -> &I {
        &self.indexer
    }
}

/// Why [`StorageEngine::for_each_revoke_record`] stopped.
#[derive(Debug, thiserror::Error)]
pub enum RecordScanError<E> {
    /// The blob store could not be listed.
    #[error("listing the stored records: {0}")]
    Listing(crate::blob::BlobStoreError),
    /// A listed record could not be read.
    #[error("reading a stored record: {0}")]
    Reading(crate::blob::BlobStoreError),
    /// The caller's own refusal.
    #[error("{0}")]
    Each(E),
}

/// The id `genesis` derives (SPEC §3.1): the Principal Root of its genesis
/// key, by singleton promotion that key's `tmb`, in the algorithm-labelled
/// `ALG:digest` form, the one canonical spelling every storage and index
/// key uses. It keys a principal with no commit (Levels 1 and 2); a
/// genesis commit keys its principal by PG instead (see `record_key`).
///
/// # Errors
///
/// `NoActiveKeys` for an explicit genesis listing no key; otherwise the
/// protocol error genesis construction raises.
pub fn genesis_principal_id(genesis: &crate::Genesis) -> Result<PrincipalGenesis, EngineError> {
    let key = genesis.key().ok_or(cyphr::Error::NoActiveKeys)?;
    Ok(cyphr::PrincipalState::genesis(key.clone())?.pr_id()?)
}

/// Each variant of a [`MultihashDigest`] as its own single-variant id: the
/// spellings a principal's PG is addressed by.
fn variant_ids(
    mh: &cyphr::multihash::MultihashDigest,
) -> Result<Vec<PrincipalGenesis>, EngineError> {
    mh.algorithms()
        .map(|alg| {
            let digest = mh.get_or_err(alg)?;
            Ok(PrincipalGenesis::from_digest(alg, digest.to_vec())?)
        })
        .collect()
}

/// Every variant of a [`MultihashDigest`] as a tagged digest.
fn multihash_all(mh: &cyphr::multihash::MultihashDigest) -> Result<Vec<TaggedDigest>, EngineError> {
    mh.algorithms().map(|alg| Ok(mh.tagged(alg)?)).collect()
}

/// [`multihash_all`] for a root that may be absent: an absent root has no
/// variants, which readers treat as "no such root".
fn multihash_opt(
    mh: Option<&cyphr::multihash::MultihashDigest>,
) -> Result<Vec<TaggedDigest>, EngineError> {
    mh.map_or_else(|| Ok(Vec::new()), multihash_all)
}

/// [`multihash_all`] as the `"alg:base64url"` strings the index tips hold.
fn format_multihash_all(
    mh: &cyphr::multihash::MultihashDigest,
) -> Result<Vec<String>, EngineError> {
    Ok(multihash_all(mh)?.iter().map(ToString::to_string).collect())
}

/// [`multihash_opt`] as strings.
fn format_multihash_opt(
    mh: Option<&cyphr::multihash::MultihashDigest>,
) -> Result<Vec<String>, EngineError> {
    Ok(multihash_opt(mh)?.iter().map(ToString::to_string).collect())
}

#[cfg(test)]
mod tests;
