//! # Write serialization
//!
//! The keyed locks every write takes ([`LockKey`], [`PrincipalLocks`]) and
//! the latch that refuses writes once a record sync has failed
//! ([`Durability`]).

use std::sync::Arc;

/// What a serialization point is for: a principal's writes, or one of the
/// named points that are not any one principal's. A type, so no spelling
/// of one can collide with another's.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) enum LockKey {
    /// A principal's chain: its commits, resyncs and reads that must not
    /// race them.
    Principal(String),
    /// The regeneration of a principal's commit log.
    EmlGeneration(String),
    /// The death table: every revoke recorded and the ceiling it is held to.
    Deaths,
    /// A pinned peer, by URL.
    Pin(String),
    /// A pinned position of a principal, by PG.
    Position(String),
    /// The one record of a resync assertion: PG, resync id.
    Resync(String, String),
    /// The exclusive claim of a PG alias.
    PgAlias(String),
    /// The one record of a spent invite, by the hash of its token.
    Invite([u8; 32]),
    /// The one record of a spent login challenge, by the hash of its record.
    Challenge([u8; 32]),
}

type LockMap = std::sync::Mutex<std::collections::HashMap<LockKey, Arc<tokio::sync::Mutex<()>>>>;

/// Serialization points, one per [`LockKey`], for
/// [`StorageEngine::submit_commit`] and the other writes.
///
/// Keyed-mutex map: concurrent writers for the *same* key serialize (each
/// submit opens the principal's one durable log, so two at once would be
/// two writers of it) while writers for different keys never contend. The
/// map's own `std::sync::Mutex` only ever guards the fast, non-blocking
/// get-or-insert and remove, never a critical section.
///
/// An entry lives only while a [`Lock`] to it does: the last one dropped
/// removes it, so the map is bounded by what is in flight, not by what was
/// ever written.
#[derive(Debug, Default)]
pub(super) struct PrincipalLocks(Arc<LockMap>);

/// A handle to one serialization point; dereferences to its mutex. The
/// last handle dropped removes the entry from the map.
#[derive(Debug)]
pub(super) struct Lock {
    map: Arc<LockMap>,
    key: LockKey,
    mutex: Arc<tokio::sync::Mutex<()>>,
}

impl std::ops::Deref for Lock {
    type Target = tokio::sync::Mutex<()>;

    fn deref(&self) -> &Self::Target {
        &self.mutex
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        // Handles are only cloned under the map's lock, so with it held a
        // count of two (the map's and this one) means no other holder or
        // waiter exists and none can appear before the entry is gone.
        let mut locks = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if Arc::strong_count(&self.mutex) == 2 {
            locks.remove(&self.key);
        }
    }
}

impl PrincipalLocks {
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Fetch (or create) the lock of `key`.
    pub(super) fn get(&self, key: LockKey) -> Lock {
        // A poisoned map holds a usable map: the critical sections here
        // are a lookup, an insert and a remove, none of which leaves it
        // half-changed.
        let mut locks = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mutex = locks
            .entry(key.clone())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone();
        Lock {
            map: self.0.clone(),
            key,
            mutex,
        }
    }

    /// How many entries the map holds.
    #[cfg(any(test, feature = "test-utils"))]
    pub(super) fn len(&self) -> usize {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// Whether a record sync has failed, and the gate that orders syncs.
///
/// Set by the first failed [`StorageEngine::persist_record`], never
/// cleared: the engine refuses every write from then on
/// ([`EngineError::DurabilityLost`]). The gate is held for the whole of a
/// record sync and the flag changes around it, so a sync queued behind a
/// failed one finds the flag set instead of trusting a success over pages
/// the failure dropped.
#[derive(Debug, Default)]
pub(super) struct Durability {
    lost: std::sync::atomic::AtomicBool,
    sync_gate: tokio::sync::Mutex<()>,
}

impl Durability {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn lost(&self) -> bool {
        self.lost.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(super) fn mark_lost(&self) {
        self.lost.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Wait for the one sync in flight, if any, and hold the gate.
    pub(super) async fn one_sync(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.sync_gate.lock().await
    }
}
