use std::collections::BTreeMap;

use eml;

use crate::HashAlg;
use crate::multihash::MultihashDigest;
use crate::state::StateDigest;

/// The EML log type backing [`CommitTrees`], generic over its storage
/// backend `S`.
type Log<S> = eml::NaryMerkleLog<S>;

/// The storage-parameterised EML error, generic over the backing storage's
/// own error type.
type LogError<S> = eml::Error<<S as eml::Storage>::Error>;

/// The storage-parameterised EML result, generic over the backing storage's
/// own error type.
type LogResult<T, S> = eml::Result<T, <S as eml::Storage>::Error>;

/// A single-algorithm hasher for the Cyphr EML implementation.
#[derive(Clone, Debug)]
pub struct MaltHasher {
    alg: HashAlg,
}

impl MaltHasher {
    /// Create a new single-algorithm EML hasher.
    pub fn new(alg: HashAlg) -> Self {
        Self { alg }
    }
}

impl eml::Hasher for MaltHasher {
    /// Extract this hasher's own algorithm variant and return it **raw,
    /// unhashed** — no domain-separation prefix. A cell payload is already a
    /// serialized `BTreeMap<alg_id, digest>` of pre-computed per-algorithm
    /// digests (SR/CR variants, or a commit's TR variants); re-hashing would
    /// be redundant and would break genesis singleton promotion (PR would
    /// become `H(SR)` instead of `SR`).
    ///
    /// A missing own-algorithm variant means this algorithm was inactive at
    /// the leaf's position, and maps to EML's null constant (`H("null")`),
    /// never `empty()` (the empty-tree root) and never another algorithm's
    /// bytes (per-algorithm isolation). Leaves are produced only by
    /// [`commit_leaf`], which refuses a missing active-algorithm variant with
    /// a typed error; the infallible `eml::Hasher` seam cannot carry one.
    fn leaf(&self, data: &[u8]) -> Vec<u8> {
        let variants: BTreeMap<u64, Box<[u8]>> = match serde_json::from_slice(data) {
            Ok(v) => v,
            Err(_) => return self.null(),
        };
        let alg_id = hash_alg_to_u64(self.alg);
        match variants.get(&alg_id) {
            Some(bytes) => bytes.to_vec(),
            None => self.null(),
        }
    }

    fn node(&self, children: &[&[u8]]) -> Vec<u8> {
        let mut d = Vec::with_capacity(children.iter().map(|c| c.len()).sum::<usize>());
        for child in children {
            d.extend_from_slice(child);
        }
        crate::state::hash_bytes(self.alg, &d).to_vec()
    }

    fn empty(&self) -> Vec<u8> {
        crate::state::hash_bytes(self.alg, b"").to_vec()
    }

    fn hash(&self, data: &[u8]) -> Vec<u8> {
        crate::state::hash_bytes(self.alg, data).to_vec()
    }

    fn clone_box(&self) -> Box<dyn eml::Hasher> {
        Box::new(self.clone())
    }
}

/// The one serialization of a map of per-family digests: a commit-log leaf
/// and every state-tree payload are this.
pub(crate) fn variants_payload(
    variants: &BTreeMap<u64, Box<[u8]>>,
) -> crate::error::Result<Vec<u8>> {
    serde_json::to_vec(variants).map_err(|_| crate::error::Error::MalformedPayload)
}

/// Serialize a commit's TR as the commit-log leaf, requiring a variant for
/// every active algorithm. EML hashes each leaf under every active
/// algorithm, and a missing variant would hash to a constant (`H("null")`),
/// which collapses in the Merkle fold and freezes that algorithm's root.
///
/// # Errors
///
/// [`crate::error::Error::MissingVariant`] if `tr` lacks an active algorithm.
pub(crate) fn commit_leaf(
    tr: &MultihashDigest,
    active_algs: &[HashAlg],
) -> crate::error::Result<Vec<u8>> {
    for &alg in active_algs {
        tr.get_or_err(alg)?;
    }
    let mapped: BTreeMap<u64, Box<[u8]>> = tr
        .variants()
        .iter()
        .map(|(&alg, digest)| (hash_alg_to_u64(alg), digest.clone()))
        .collect();
    variants_payload(&mapped)
}

/// Verify an inclusion proof for the leaf at `index` in a tree of size
/// `tree_size`.
///
/// `index` and `tree_size` are trusted parameters (see [`eml::verify_inclusion`]'s
/// trust contract): they must come from an authenticated source, never the proof.
///
/// The path must be exactly as long as the skeleton. The spine verifier pins
/// only the trailing steps against the skeleton and folds any leading steps
/// by hash chaining alone, so without this a prover could prepend steps that
/// rebuild a different leaf into the real one and have it verify at `index`.
#[must_use]
pub fn verify_inclusion(
    hasher: &dyn eml::Hasher,
    leaf_hash: &[u8],
    index: u64,
    tree_size: u64,
    proof: &eml::InclusionProof,
    root: &[u8],
) -> bool {
    let Some(skeleton) = eml::mountain_skeleton(eml::LOG_ARITY, tree_size, index) else {
        return false;
    };
    if proof.path.len() != skeleton.len() {
        return false;
    }
    !climb_collapses(hasher, leaf_hash, &skeleton, &proof.path)
        && eml::verify_inclusion(hasher, leaf_hash, &skeleton, &proof.path, root)
}

/// Verify that the leaf at `index` of the tree of `tree_size` leaves is a
/// null (the family had no commit there), under the same trusted-parameter
/// contract and length pin as [`verify_inclusion`].
///
/// Unlike [`verify_inclusion`] it does not refuse a step that climbs from a
/// value its siblings equal: a family's first commits are a run of nulls, so
/// an honest path to one climbs from a null beside a null, so the refusal
/// cannot apply. The price is that such a path does not fix the height of
/// its mountain (a step of a null beside a null yields a null, so any
/// number can be put under it): a mountain whose boundary leaves are all
/// null is pinned by the opener of the verifier's `open_bounds`, never by
/// this path. What the path does show is that the leaf is the null
/// constant, which no node equals (its preimage is the four bytes `null`,
/// not a run of digests).
#[must_use]
pub fn verify_null_inclusion(
    hasher: &dyn eml::Hasher,
    index: u64,
    tree_size: u64,
    proof: &eml::InclusionProof,
    root: &[u8],
) -> bool {
    let Some(skeleton) = eml::mountain_skeleton(eml::LOG_ARITY, tree_size, index) else {
        return false;
    };
    proof.path.len() == skeleton.len()
        && eml::verify_inclusion(hasher, &hasher.leaf(&[]), &skeleton, &proof.path, root)
}

/// The mountains of a log of `size` leaves, left to right: the first leaf
/// of each and its leaf count (a power of two, decreasing), computed
/// without touching `size` leaves. At most 64.
#[must_use]
pub fn mountains(size: u64) -> Vec<(u64, u64)> {
    let Some(arity) = log_arity() else {
        return Vec::new();
    };
    eml::frontier_for_size(size, arity)
        .into_iter()
        .map(|(first, height)| (first, eml::LOG_ARITY.checked_pow(height).unwrap_or(1)))
        .collect()
}

/// The leaves a log of `size` is shown by: the first and last of each of its
/// mountains, ascending. Showing each as a commit, at its position under the
/// root, leaves only one log it can be (a left-filled run of perfect
/// mountains), so a size no other than the true one satisfies. At most two
/// per mountain, so about `2·log2(size)`.
#[must_use]
pub fn boundary_leaves(size: u64) -> Vec<u64> {
    let mut leaves: Vec<u64> = mountains(size)
        .into_iter()
        .flat_map(|(first, leaves)| [first, first.saturating_add(leaves - 1)])
        .collect();
    leaves.dedup();
    leaves
}

/// Whether some step of `path` climbs from a value that all its siblings
/// equal (SPEC 3.7 step 3: a node of equal children is its child). Such a
/// step proves nothing about depth, so a proof may not use one; refusing it
/// also makes the accepting path unique. The value a step climbs from is
/// the library's own reconstruction over the steps before it, so no second
/// fold exists. A path the library refuses reports `false` here and is
/// refused by the library.
fn climb_collapses(
    hasher: &dyn eml::Hasher,
    start: &[u8],
    skeleton: &[eml::SkeletonStep],
    path: &[eml::ProofStep],
) -> bool {
    path.iter().enumerate().any(|(k, step)| {
        skeleton
            .get(..k)
            .and_then(|above| eml::reconstruct_inclusion_root(hasher, start, above, &path[..k]))
            .is_some_and(|climbing| step.siblings.iter().all(|s| *s == climbing))
    })
}

/// Whether bagging `peaks` folds a node of equal children. The bag is
/// right-recursive (`eml::bag_peaks`), so peak `i` collapses exactly when it
/// equals the bag of the peaks after it; the check reuses `bag_peaks` itself.
fn bag_collapses(hasher: &dyn eml::Hasher, peaks: &[Vec<u8>]) -> bool {
    let Some(arity) = log_arity() else {
        return false;
    };
    (0..peaks.len().saturating_sub(1))
        .any(|i| peaks[i] == eml::bag_peaks(hasher, &peaks[i + 1..], arity))
}

/// The commit log's arity as the library's validated type.
fn log_arity() -> Option<eml::Arity> {
    eml::Arity::new(eml::LOG_ARITY)
}

/// Whether any of the three folds of a consistency proof (the climb from the
/// boundary hash, the bag over the new peaks, the bag over the old peaks)
/// folds a node of equal children. The old peaks are gathered as the
/// library gathers them (`eml::reconstruct_consistency_roots`), and the
/// copy checks itself: peaks that do not bag to `old_root` are refused, so a
/// drift from the library's gathering fails loudly on honest proofs. A proof
/// whose shape the library refuses reports `false` and is refused there.
fn consistency_collapses(
    hasher: &dyn eml::Hasher,
    old_size: u64,
    new_size: u64,
    proof: &eml::ConsistencyProof,
    old_root: &[u8],
) -> bool {
    let climb_is_collapsed = || -> Option<bool> {
        let arity = log_arity()?;
        let &(boundary_left, boundary_height) = eml::frontier_for_size(old_size, arity).last()?;
        let &(_, new_height) = eml::frontier_for_size(new_size, arity).get(proof.split_index)?;
        let skeleton = eml::mountain_skeleton(eml::LOG_ARITY, new_size, boundary_left)?;
        let climb = skeleton.get(boundary_height as usize..new_height as usize)?;
        Some(climb_collapses(
            hasher,
            &proof.boundary_hash,
            climb,
            &proof.peak_path,
        ))
    };
    if climb_is_collapsed() == Some(true) || bag_collapses(hasher, &proof.new_peaks) {
        return true;
    }
    let Some(shared) = proof.new_peaks.get(..proof.split_index) else {
        return false;
    };
    let mut old_peaks = shared.to_vec();
    for step in proof.peak_path.iter().rev() {
        let left = step.position.min(step.siblings.len());
        old_peaks.extend_from_slice(&step.siblings[..left]);
    }
    old_peaks.push(proof.boundary_hash.clone());
    let Some(arity) = log_arity() else {
        return false;
    };
    eml::bag_peaks(hasher, &old_peaks, arity) != old_root || bag_collapses(hasher, &old_peaks)
}

/// Verify a consistency proof between `old_size` and `new_size`.
///
/// `old_size`, `new_size`, `old_root`, and `new_root` are trusted parameters
/// (see [`eml::verify_consistency`]'s trust contract): they must come from an
/// authenticated source, never the proof.
#[must_use]
pub fn verify_consistency(
    hasher: &dyn eml::Hasher,
    old_size: u64,
    new_size: u64,
    proof: &eml::ConsistencyProof,
    old_root: &[u8],
    new_root: &[u8],
) -> bool {
    !consistency_collapses(hasher, old_size, new_size, proof, old_root)
        && eml::verify_consistency(
            hasher,
            old_size,
            new_size,
            eml::LOG_ARITY,
            &proof.boundary_hash,
            &proof.peak_path,
            &proof.new_peaks,
            proof.split_index,
            old_root,
            new_root,
        )
}

/// The Commit Root represents the finalized state of the verifiable log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitRoot(pub MultihashDigest);

impl CommitRoot {
    /// Retrieves a reference to the computed multihash digest.
    pub fn as_multihash(&self) -> &MultihashDigest {
        &self.0
    }
}

impl StateDigest for CommitRoot {
    fn as_multihash(&self) -> &MultihashDigest {
        &self.0
    }
}

/// A principal's commit log: the EML over storage backend `S`, owned by
/// exactly one [`crate::Principal`].
///
/// One writer and no alias: the principal holds the log by value and hands
/// out only `&CommitTrees`, so every mutation goes through its two-phase commit
/// ([`crate::commit::CommitScope::stage`], then
/// [`crate::commit::StagedCommit::commit`]); [`Self::add_algorithm`] and
/// [`Self::append`] serve logs built outside a principal. Storage calls are
/// `async` and `Send` whenever `S` is (`eml::Storage: Send + Sync`). `Debug`
/// is manual: deriving it would bound `S: Debug`, which
/// `storage_fjall::FjallStorage` does not implement.
pub struct CommitTrees<S: eml::Storage = eml::MemoryStorage> {
    log: Log<S>,
}

impl<S: eml::Storage> std::fmt::Debug for CommitTrees<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommitTrees")
            .field("size", &self.log.size())
            .finish_non_exhaustive()
    }
}

/// A storage backend that can be copied into an independent store: writes
/// to the copy never reach the original. Only such a backend lets a
/// principal be forked ([`crate::Principal::fork`]); a durable backend whose
/// handles share one physical store (e.g. `storage_fjall::FjallStorage`)
/// must not implement it, since a "copy" would be a second writer of the
/// same log.
pub trait ForkStorage: eml::Storage + Sized {
    /// An independent copy of this store's contents.
    ///
    /// # Errors
    ///
    /// The backend's own error when the copy cannot be made.
    fn fork(&self) -> impl std::future::Future<Output = Result<Self, Self::Error>> + Send;
}

impl ForkStorage for eml::MemoryStorage {
    async fn fork(&self) -> Result<Self, Self::Error> {
        Ok(self.clone())
    }
}

impl<S: eml::Storage> CommitTrees<S> {
    /// The log's store: where the state trees are kept beside the log.
    #[must_use]
    pub fn storage(&self) -> &S {
        self.log.storage()
    }

    /// The log's store, mutable, for the state trees kept beside the log.
    pub(crate) fn storage_mut(&mut self) -> &mut S {
        self.log.storage_mut()
    }

    /// Open a log over `storage`, reconstructing from whatever algorithm
    /// metadata (and leaves) are already durably present, or starting an
    /// empty log if `storage` has none.
    ///
    /// Reads which algorithm IDs are registered and reconstructs the
    /// matching [`MaltHasher`] for each, the only hasher this crate's commit
    /// log uses, so reconstruction succeeds whether `storage` is fresh or
    /// already populated.
    ///
    /// # Errors
    ///
    /// A storage error, or `UnknownAlgorithm` for a registered ID this
    /// crate does not map.
    pub async fn open(storage: S) -> LogResult<Self, S> {
        let metas = storage
            .load_algorithm_metas()
            .await
            .map_err(LogError::<S>::Storage)?;
        let mut hashers: Vec<(u64, Box<dyn eml::Hasher>)> = Vec::with_capacity(metas.len());
        for (alg_id, _) in metas {
            let alg =
                u64_to_hash_alg(alg_id).map_err(|_| LogError::<S>::UnknownAlgorithm(alg_id))?;
            hashers.push((alg_id, Box::new(MaltHasher::new(alg))));
        }
        let log = eml::from_storage(storage, hashers).await?;
        Ok(Self { log })
    }

    /// This log as an in-memory log at the same size and with the same
    /// roots, seeded from the frontier alone: O(log n) nodes are read and
    /// no leaf is copied, whatever the backend. The result can append, so
    /// a commit staged on it never reaches this log's store.
    ///
    /// # Errors
    ///
    /// The backend's own error if a frontier node cannot be read, or the
    /// seed cannot be reopened.
    pub(crate) async fn detach(self) -> crate::error::Result<CommitTrees<eml::MemoryStorage>> {
        let storage = |e: String| crate::error::Error::Storage(e);
        let sealed = self.log.seal().await.map_err(|e| storage(e.to_string()))?;
        let mut hashers: Vec<(u64, Box<dyn eml::Hasher>)> = Vec::new();
        // Every registered algorithm, one that left included: the seal
        // carries a closed algorithm's frontier at its close, and resume
        // restores it so its return is the same algorithm.
        let registered = sealed
            .frontiers()
            .iter()
            .map(|(id, _)| id)
            .chain(sealed.dormant_frontiers().iter().map(|(id, _)| id));
        for alg_id in registered {
            let alg = u64_to_hash_alg(*alg_id)?;
            hashers.push((*alg_id, Box::new(MaltHasher::new(alg))));
        }
        let log = Log::resume(&sealed, eml::MemoryStorage::new(), hashers)
            .await
            .map_err(|e| storage(e.to_string()))?;
        Ok(CommitTrees { log })
    }

    /// An independent copy of this log over a forked store.
    pub(crate) async fn fork(&self) -> LogResult<Self, S>
    where
        S: ForkStorage,
    {
        let storage = self
            .log
            .storage()
            .fork()
            .await
            .map_err(LogError::<S>::Storage)?;
        Self::open(storage).await
    }

    /// Check if the algorithm is registered.
    pub fn has_algorithm(&self, alg_id: u64) -> bool {
        self.log.frontier_for(alg_id).is_some()
    }

    /// Register a new hasher algorithm, active from the current size.
    ///
    /// # Errors
    ///
    /// A duplicate registration or a storage error.
    pub async fn add_algorithm(
        &mut self,
        alg_id: u64,
        hasher: Box<dyn eml::Hasher>,
    ) -> LogResult<(), S> {
        self.log.add_algorithm(alg_id, hasher).await
    }

    /// Append a leaf payload.
    ///
    /// # Errors
    ///
    /// No active algorithm, or a storage error.
    pub async fn append(&mut self, data: &[u8]) -> LogResult<(), S> {
        self.log.append_leaf(data).await
    }

    /// Make the log's active algorithms exactly those of `wanted` that it
    /// already registers: close the epoch of one absent from `wanted`, reopen
    /// a closed one in it. Unregistered ones are left to
    /// [`polydigest::Staged::add_algorithm`].
    ///
    /// `wanted` is the commit's post-mutation key families, so an algorithm
    /// the commit retires closes at that leaf's index. A leaf with no variant
    /// for an algorithm hashes to its null constant, and an algorithm left
    /// active across such leaves would need null Merkle nodes the log never
    /// stores. Each change is one durable write before the leaf; a crash
    /// between the two is repaired by making the same call again.
    ///
    /// # Errors
    ///
    /// A storage error.
    pub(crate) async fn set_active_algorithms(&mut self, wanted: &[u64]) -> LogResult<(), S> {
        for (alg_id, epochs) in self.log.committed_epochs_at(self.log.count()) {
            let active = epochs.last().is_some_and(|&(_, end)| end == u64::MAX);
            match (active, wanted.contains(&alg_id)) {
                (true, false) => self.log.remove_algorithm(alg_id).await?,
                (false, true) => self.log.resume_algorithm(alg_id).await?,
                _ => {},
            }
        }
        Ok(())
    }

    /// Every registered algorithm's epochs as `[start, end)` leaf ranges,
    /// `end` being `u64::MAX` while the epoch is open.
    pub(crate) fn epochs(&self) -> Vec<(u64, Vec<(u64, u64)>)> {
        self.log.committed_epochs_at(self.log.count())
    }

    /// Inclusion proof for `index` in `alg_id`'s tree as of `size` leaves;
    /// `None` when the tree has no such proof.
    ///
    /// # Errors
    ///
    /// `UnknownAlgorithm` or a storage error.
    pub(crate) async fn inclusion_proof_at(
        &self,
        alg_id: u64,
        index: u64,
        size: u64,
    ) -> LogResult<Option<eml::InclusionProof>, S> {
        self.log.inclusion_proof_for(alg_id, index, size).await
    }

    /// Consistency proof for `alg_id`'s tree between two historical sizes;
    /// `None` when the tree has no such proof.
    ///
    /// # Errors
    ///
    /// `UnknownAlgorithm` or a storage error.
    pub(crate) async fn consistency_proof_between(
        &self,
        alg_id: u64,
        old_size: u64,
        new_size: u64,
    ) -> LogResult<Option<eml::ConsistencyProof>, S> {
        self.log
            .consistency_proof_for(alg_id, old_size, new_size)
            .await
    }

    /// Snapshot the log into a [`polydigest::Staged`] that algorithm
    /// activations and an append are applied to in memory, written later by
    /// [`Self::commit`] in one atomic `Storage::apply`.
    pub(crate) fn stage(&self) -> polydigest::Staged<S> {
        self.log.stage()
    }

    /// Stage the append of the commit leaf `data`. A log reopened from a
    /// frontier ([`Self::detach`]) holds no leaves, only the digests the
    /// frontier names, so the leaf goes in as a one-leaf subtree, whose
    /// digest is the digest a flat append of it gives. (An empty log reads
    /// as subtree-kind but binds to whichever append comes first.)
    pub(crate) fn stage_leaf(
        &self,
        staged: &mut polydigest::Staged<S>,
        data: &[u8],
    ) -> LogResult<(), S> {
        if self.log.kind() == eml::LogKind::Subtree && self.log.count() > 0 {
            staged.append_subtree(&eml::Subtree::Leaf(data.to_vec()))
        } else {
            staged.append_leaf(data)
        }
    }

    /// Write `staged` in one atomic `Storage::apply` and adopt it. `staged`
    /// must come from [`Self::stage`] on this log with no mutation between;
    /// holding the principal by `&mut` across both makes that the only
    /// possible order.
    pub(crate) async fn commit(&mut self, staged: polydigest::Staged<S>) -> LogResult<(), S> {
        self.log.commit(staged).await
    }

    /// [`Self::commit`] with each keyed tree's staged batch, in one write.
    pub(crate) async fn commit_with(
        &mut self,
        staged: polydigest::Staged<S>,
        keyed: &[(&[u8], ckt::Batch)],
    ) -> LogResult<(), S> {
        self.log.commit_with(staged, keyed).await
    }

    /// Read the raw leaf payload durably stored at `index`.
    ///
    /// Used on replay to check that a leaf already occupying a commit's
    /// position is that commit's own TR.
    ///
    /// # Errors
    ///
    /// A storage error, including an index past the stored leaves.
    pub async fn get_leaf(&self, index: u64) -> LogResult<Vec<u8>, S> {
        self.log
            .storage()
            .get_leaf(index)
            .await
            .map_err(LogError::<S>::Storage)
    }

    /// The algorithm's Commit Root cell: its EML binding root under that
    /// algorithm's own hash (SPEC 12.2). The binding root folds every
    /// active algorithm's member root, so with one active algorithm it is
    /// that member root.
    ///
    /// # Errors
    ///
    /// `UnknownAlgorithm` if `alg_id` is not registered, or a storage
    /// error.
    pub async fn root(&self, alg_id: u64) -> LogResult<Vec<u8>, S> {
        self.log.combined_root_for(alg_id).await
    }

    /// The algorithm's Commit Root cell as of a historical tree size: the
    /// binding root the log had immediately after its `size`-th leaf was
    /// appended, not its current one.
    ///
    /// # Errors
    ///
    /// `UnknownAlgorithm`, an out-of-range size, or a storage error.
    pub async fn root_at(&self, alg_id: u64, size: u64) -> LogResult<Vec<u8>, S> {
        self.log.combined_root_at(alg_id, size).await
    }

    /// The algorithm's binding root as it was when the commit that made
    /// the log `size` leaves was committed, which is what that commit's
    /// Commit Root holds. It differs from [`Self::root_at`] where an
    /// algorithm registered after that commit starts at `size`: the log's
    /// timeline then lists it, but the commit's own did not.
    ///
    /// # Errors
    ///
    /// `UnknownAlgorithm`, `FrozenAlgorithm` if `alg_id` was not active at
    /// `size`, an out-of-range size, or a storage error.
    pub async fn committed_root_at(&self, alg_id: u64, size: u64) -> LogResult<Vec<u8>, S> {
        let binding = self.binding_at(size).await?;
        let Some(alg) = u64_to_hash_alg(alg_id)
            .ok()
            .filter(|_| self.has_algorithm(alg_id))
        else {
            return Err(LogError::<S>::UnknownAlgorithm(alg_id));
        };
        if !binding.member_roots.iter().any(|(id, _)| *id == alg_id) {
            return Err(LogError::<S>::FrozenAlgorithm(alg_id));
        }
        Ok(eml::combined_root(
            &MaltHasher::new(alg),
            &binding.member_roots,
            &binding.alg_epochs,
            size,
            eml::LOG_ARITY,
        ))
    }

    /// The algorithm's own current tree root (its member root, the one
    /// inclusion and consistency proofs reach).
    ///
    /// # Errors
    ///
    /// `UnknownAlgorithm` if `alg_id` is not registered.
    pub fn member_root(&self, alg_id: u64) -> LogResult<Vec<u8>, S> {
        self.log.root_for(alg_id)
    }

    /// The algorithm's own tree root (its member root, the one inclusion
    /// and consistency proofs reach) as of a historical tree size.
    ///
    /// # Errors
    ///
    /// `UnknownAlgorithm`, an out-of-range size, or a storage error.
    pub async fn member_root_at(&self, alg_id: u64, size: u64) -> LogResult<Vec<u8>, S> {
        self.log.root_for_at(alg_id, size).await
    }

    /// The member roots and epoch timeline every algorithm's binding root
    /// at `size` commits to, packaged for a verifier holding those
    /// binding roots.
    ///
    /// # Errors
    ///
    /// `UnknownAlgorithm`, an out-of-range size, or a storage error.
    pub(crate) async fn binding_at(&self, size: u64) -> LogResult<eml::BindingProof, S> {
        let alg_epochs: Vec<_> = self
            .log
            .committed_epochs_at(size)
            .into_iter()
            .filter_map(|(id, e)| {
                let e: Vec<_> = e.into_iter().filter(|&(s, _)| s < size).collect();
                (!e.is_empty()).then_some((id, e))
            })
            .collect();
        let mut member_roots = Vec::new();
        for (id, epochs) in &alg_epochs {
            // Active at `size`: an epoch that holds position `size - 1`.
            if epochs.iter().any(|&(s, e)| s < size && size <= e) {
                member_roots.push((*id, self.log.root_for_at(*id, size).await?));
            }
        }
        Ok(eml::BindingProof::produce(member_roots, alg_epochs))
    }

    /// Generate an inclusion proof for the leaf at `index`, against the
    /// log's current tree size.
    ///
    /// # Errors
    ///
    /// `UnknownAlgorithm`, `IndexOutOfBounds`, or a storage error.
    pub async fn inclusion_proof(
        &self,
        alg_id: u64,
        index: u64,
    ) -> LogResult<eml::InclusionProof, S> {
        let tree_size = self.log.size();
        self.log
            .inclusion_proof_for(alg_id, index, tree_size)
            .await?
            .ok_or(LogError::<S>::IndexOutOfBounds { index, tree_size })
    }

    /// Generate a consistency proof from `old_size` to the log's current
    /// tree size.
    ///
    /// # Errors
    ///
    /// `UnknownAlgorithm`, `IndexOutOfBounds`, or a storage error.
    pub async fn consistency_proof(
        &self,
        alg_id: u64,
        old_size: u64,
    ) -> LogResult<eml::ConsistencyProof, S> {
        let new_size = self.log.size();
        self.log
            .consistency_proof_for(alg_id, old_size, new_size)
            .await?
            .ok_or(LogError::<S>::IndexOutOfBounds {
                index: old_size,
                tree_size: new_size,
            })
    }

    /// Get the tree size for the algorithm.
    ///
    /// Node addressing is by global append position (not a per-algorithm
    /// local offset), so an active algorithm's tree size is always the log's
    /// current global size.
    ///
    /// # Errors
    ///
    /// `UnknownAlgorithm` if `alg_id` is not registered.
    pub fn tree_size(&self, alg_id: u64) -> LogResult<u64, S> {
        if !self.has_algorithm(alg_id) {
            return Err(LogError::<S>::UnknownAlgorithm(alg_id));
        }
        Ok(self.log.size())
    }

    /// Check if the log has no leaves appended yet, whatever algorithms are
    /// registered.
    pub fn is_empty(&self) -> bool {
        self.log.size() == 0
    }

    /// The log's total append count (leaves for a flat log), independent of
    /// any specific algorithm's registration: how many commits this log
    /// holds, including leaves written in a prior session to the same
    /// storage.
    pub fn global_size(&self) -> u64 {
        self.log.size()
    }
}

/// Maps HashAlg to algorithm ID for EML. A persisted value: never
/// renumber a row.
pub fn hash_alg_to_u64(alg: HashAlg) -> u64 {
    match alg {
        HashAlg::Sha256 => 1,
        HashAlg::Sha384 => 2,
        HashAlg::Sha512 => 3,
    }
}

/// Maps algorithm ID to HashAlg: the supported algorithm whose
/// [`hash_alg_to_u64`] is `id`.
pub fn u64_to_hash_alg(id: u64) -> crate::error::Result<HashAlg> {
    crate::state::HASH_ALGS
        .into_iter()
        .find(|&alg| hash_alg_to_u64(alg) == id)
        .ok_or_else(|| crate::error::Error::UnsupportedAlgorithm(id.to_string()))
}

/// Assemble a `CommitRoot` `MultihashDigest` from the EML Log: each
/// variant is that algorithm's binding root.
pub async fn commit_root_from_trees<S: eml::Storage>(
    log: &CommitTrees<S>,
    algs: &[HashAlg],
) -> crate::error::Result<CommitRoot> {
    let mut variants = BTreeMap::new();
    for &alg in algs {
        let alg_id = hash_alg_to_u64(alg);
        let root = log
            .root(alg_id)
            .await
            .map_err(|e| crate::error::Error::Storage(e.to_string()))?;
        variants.insert(alg, root.into_boxed_slice());
    }
    let md = MultihashDigest::new(variants)?;
    Ok(CommitRoot(md))
}

/// Assemble a `CommitRoot` `MultihashDigest` from the EML Log as of a
/// historical size: the replay counterpart to [`commit_root_from_trees`],
/// which reads the live root. Used when finalizing a commit whose leaf a
/// prior durable session already appended, so the CR reflects the tree as
/// it stood right after that leaf rather than any leaves appended since.
///
/// # Errors
///
/// A storage error, or an algorithm the log does not hold.
pub async fn commit_root_from_trees_at<S: eml::Storage>(
    log: &CommitTrees<S>,
    algs: &[HashAlg],
    size: u64,
) -> crate::error::Result<CommitRoot> {
    let mut variants = BTreeMap::new();
    for &alg in algs {
        let alg_id = hash_alg_to_u64(alg);
        let root = log
            .root_at(alg_id, size)
            .await
            .map_err(|e| crate::error::Error::Storage(e.to_string()))?;
        variants.insert(alg, root.into_boxed_slice());
    }
    let md = MultihashDigest::new(variants)?;
    Ok(CommitRoot(md))
}

/// The `CommitRoot` the commit that made the log `size` leaves held when it
/// was committed, read through [`CommitTrees::committed_root_at`] where
/// [`commit_root_from_trees_at`] reads the log's present timeline. Replay of a durable log uses
/// this, so a commit is re-derived with the Commit Root it was signed under even when
/// a later commit registered an algorithm at `size`.
///
/// # Errors
///
/// A storage error, or an algorithm the log does not hold or that was not
/// active at `size`.
pub async fn commit_root_as_committed_at<S: eml::Storage>(
    log: &CommitTrees<S>,
    algs: &[HashAlg],
    size: u64,
) -> crate::error::Result<CommitRoot> {
    let mut variants = BTreeMap::new();
    for &alg in algs {
        let root = log
            .committed_root_at(hash_alg_to_u64(alg), size)
            .await
            .map_err(|e| crate::error::Error::Storage(e.to_string()))?;
        variants.insert(alg, root.into_boxed_slice());
    }
    Ok(CommitRoot(MultihashDigest::new(variants)?))
}

/// Assemble a `CommitRoot` from a staged append: the CR the log will report
/// once `staged` is committed, read before anything is written.
pub(crate) fn commit_root_from_staged<S: eml::Storage>(
    staged: &polydigest::Staged<S>,
    algs: &[HashAlg],
) -> crate::error::Result<CommitRoot> {
    let mut variants = BTreeMap::new();
    for &alg in algs {
        let root = staged
            .combined_root_for(hash_alg_to_u64(alg))
            .map_err(|e| crate::error::Error::Storage(e.to_string()))?;
        variants.insert(alg, root.into_boxed_slice());
    }
    Ok(CommitRoot(MultihashDigest::new(variants)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Backs the typed-error path of the commit-log leaf: a TR lacking an
    /// active algorithm's variant is refused with `MissingVariant`, never
    /// hashed to a constant. Turns red if `commit_leaf` serializes a
    /// partial TR.
    // Why a unit test: `stage_commit` always computes TR over every active
    // algorithm, so no scenario can reach the refusal.
    #[test]
    fn commit_leaf_refuses_a_missing_active_variant() {
        let tr = MultihashDigest::from_single(HashAlg::Sha256, vec![7; 32]).unwrap();
        assert!(commit_leaf(&tr, &[HashAlg::Sha256]).is_ok(), "control");
        assert!(matches!(
            commit_leaf(&tr, &[HashAlg::Sha256, HashAlg::Sha384]),
            Err(crate::error::Error::MissingVariant(HashAlg::Sha384))
        ));
    }

    /// A leaf carrying a variant for each of `ids`.
    fn leaf_of(ids: &[u64], n: u8) -> Vec<u8> {
        let v: BTreeMap<u64, Vec<u8>> = ids
            .iter()
            .map(|&i| (i, vec![n; if i == 1 { 32 } else { 64 }]))
            .collect();
        serde_json::to_vec(&v).expect("leaf")
    }

    /// Append `leaf` the way a commit does: set the active algorithms, stage
    /// the leaf, commit it.
    async fn commit_leaf_to<S: eml::Storage>(log: &mut CommitTrees<S>, ids: &[u64], n: u8) {
        log.set_active_algorithms(ids).await.expect("set active");
        for &id in ids {
            if !log.has_algorithm(id) {
                let alg = u64_to_hash_alg(id).expect("alg");
                log.add_algorithm(id, Box::new(MaltHasher::new(alg)))
                    .await
                    .expect("add");
            }
        }
        let mut staged = log.stage();
        log.stage_leaf(&mut staged, &leaf_of(ids, n))
            .expect("stage");
        log.commit(staged).await.expect("commit");
    }

    /// SHA-512 (3) from the start, SHA-256 (1) from leaf 1 to leaf 2: a log
    /// holding an algorithm that left.
    async fn log_with_a_closed_algorithm() -> CommitTrees<eml::MemoryStorage> {
        let mut log = CommitTrees::open(eml::MemoryStorage::new())
            .await
            .expect("open");
        commit_leaf_to(&mut log, &[3], 0).await;
        commit_leaf_to(&mut log, &[1, 3], 1).await;
        commit_leaf_to(&mut log, &[3], 2).await;
        log
    }

    /// Claim: a log detached to its frontier, and the same log reopened from
    /// the detached copy's own storage, each still knows an algorithm that
    /// left, so its return is the same algorithm over the same history: the
    /// roots after the return equal those of the log that was never
    /// detached. Turns red if a detached log forgets the closed algorithm
    /// (its return registers it afresh over nulls) or a reopen cannot find
    /// a hasher it needs.
    // Why a unit test: `detach` and `stage_leaf` are crate-internal.
    // `tests/algorithm_return.rs` covers the detached copy over signed
    // commits, but not reopening a detached copy's own storage.
    #[tokio::test]
    async fn a_detached_log_keeps_and_reopens_an_algorithm_that_left() {
        let mut whole = log_with_a_closed_algorithm().await;
        commit_leaf_to(&mut whole, &[1, 3], 3).await;

        let mut detached = log_with_a_closed_algorithm()
            .await
            .detach()
            .await
            .expect("detach");
        assert!(detached.has_algorithm(1), "the detached log forgot SHA-256");
        let reopened_from = log_with_a_closed_algorithm()
            .await
            .detach()
            .await
            .expect("detach");
        let mut reopened = CommitTrees::open(reopened_from.log.into_storage())
            .await
            .expect("a detached log's storage reopens with every hasher it needs");
        assert!(reopened.has_algorithm(1), "the reopened log forgot SHA-256");

        commit_leaf_to(&mut detached, &[1, 3], 3).await;
        commit_leaf_to(&mut reopened, &[1, 3], 3).await;
        for id in [1, 3] {
            let want = whole.root(id).await.expect("root");
            assert_eq!(
                detached.root(id).await.expect("root"),
                want,
                "detached, alg {id}"
            );
            assert_eq!(
                reopened.root(id).await.expect("root"),
                want,
                "reopened, alg {id}"
            );
        }
    }
}
