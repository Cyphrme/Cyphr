//! # Fork-read cache
//!
//! The fork reads kept between uses: a bounded read cache of each
//! principal's canonical commits as the fork rule reads them, never a
//! store (I1).

use std::collections::HashMap;

use cyphr::PrincipalGenesis;
use cyphr::fork::Held;
use cyphr::state::TaggedDigest;

use super::quotas::BRANCH_DEPTH;
/// A principal's canonical commits as the fork rule reads them
/// ([`StorageEngine::held`]), kept between uses: the chain from position
/// `from` to the tip of `count` commits. Commits are immutable and a commit
/// names its predecessor by Principal Root, so a cached prefix is still the
/// chain's whenever the next commit read links to its last, and a cache is
/// never trusted past that check. A cache of the index and the stored manifests (I1):
/// a rebuild clears it.
struct ForkCache {
    from: u64,
    count: u64,
    tip_id: TaggedDigest,
    canonical: Vec<Held>,
}

/// The [`ForkCache`]s, at most `capacity` of them, the least recently used
/// evicted first: losing one costs its principal one fork read.
struct ForkCaches {
    capacity: usize,
    entries: HashMap<PrincipalGenesis, ForkCache>,
    order: std::collections::VecDeque<PrincipalGenesis>,
}

impl ForkCaches {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: HashMap::new(),
            order: std::collections::VecDeque::new(),
        }
    }

    fn touch(&mut self, pg: &PrincipalGenesis) {
        self.order.retain(|id| id != pg);
        self.order.push_back(pg.clone());
    }

    /// The entry of `principal_id`, marked as just used.
    fn get(&mut self, pg: &PrincipalGenesis) -> Option<&ForkCache> {
        if self.entries.contains_key(pg) {
            self.touch(pg);
        }
        self.entries.get(pg)
    }

    fn put(&mut self, pg: &PrincipalGenesis, cache: ForkCache) {
        if self.capacity == 0 {
            return;
        }
        self.entries.insert(pg.clone(), cache);
        self.touch(pg);
        while self.entries.len() > self.capacity {
            match self.order.pop_front() {
                Some(oldest) => self.entries.remove(&oldest),
                None => break,
            };
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}

/// A fork read kept for a principal ([`BranchStore::cached_fork`]).
pub(super) struct CachedFork {
    /// How many canonical commits the cache holds.
    pub(super) count: u64,
    /// Whether it stands at the tip the caller named.
    pub(super) same_tip: bool,
    pub(super) canonical: Vec<Held>,
}

/// The fork reads kept between uses: a bounded read cache, never a store.
///
/// The retained rivals themselves are rows of the index's branch table, a
/// cache of the branch manifests in the blob store (I1), filled by the
/// rebuild scan and by retention. The fork reads are each principal's
/// canonical commits as the fork rule reads them ([`ForkCache`]): what
/// keeps the fork read of a principal with a retained rival from costing
/// its length on every reader.
pub(super) struct BranchStore {
    forks: std::sync::Mutex<ForkCaches>,
}

impl BranchStore {
    pub(super) fn new(fork_capacity: usize) -> Self {
        Self {
            forks: std::sync::Mutex::new(ForkCaches::new(fork_capacity)),
        }
    }

    /// The deepest line retention keeps ([`BRANCH_DEPTH`]).
    pub(super) fn depth(&self) -> usize {
        BRANCH_DEPTH
    }

    /// Keep at most `capacity` fork reads, none held now.
    pub(super) fn resize_forks(&self, capacity: usize) {
        *self.forks.lock().unwrap_or_else(|p| p.into_inner()) = ForkCaches::new(capacity);
    }

    /// How many principals' fork reads are kept.
    pub(super) fn forks_cached(&self) -> usize {
        self.forks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .len()
    }

    /// Forget every fork read: a rebuild re-derives them.
    pub(super) fn clear_forks(&self) {
        self.forks.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }

    /// The fork read kept for `principal_id`, if it starts at or below
    /// `from` and holds at most `count` commits; marked as just used.
    pub(super) fn cached_fork(
        &self,
        pg: &PrincipalGenesis,
        from: u64,
        count: u64,
        tip_id: &TaggedDigest,
    ) -> Option<CachedFork> {
        self.forks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(pg)
            .filter(|c| c.from <= from && c.count <= count)
            .map(|c| CachedFork {
                count: c.count,
                same_tip: &c.tip_id == tip_id,
                canonical: c.canonical.clone(),
            })
    }

    /// Keep `canonical`, the fork read of `principal_id` from position
    /// `from` to its tip `tip_id` of `count` commits.
    pub(super) fn cache_fork(
        &self,
        pg: &PrincipalGenesis,
        from: u64,
        count: u64,
        tip_id: &TaggedDigest,
        canonical: &[Held],
    ) {
        if canonical.is_empty() {
            return;
        }
        self.forks.lock().unwrap_or_else(|p| p.into_inner()).put(
            pg,
            ForkCache {
                from,
                count,
                tip_id: tip_id.clone(),
                canonical: canonical.to_vec(),
            },
        );
    }
}
