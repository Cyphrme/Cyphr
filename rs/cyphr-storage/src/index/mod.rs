//! # Index
//!
//! Backend-agnostic trait for indexing Cyphr commits.
//!
//! The index is a secondary projection of the BlobStore — always
//! rebuildable by scanning blobs and re-parsing. It accelerates
//! queries that the content-addressed blob layer cannot serve
//! efficiently: tip lookups, commit chain traversal, digest resolution.
//!
//! ## Implementations
//!
//! - [`MemoryIndexer`] — `HashMap`-backed (testing)
//! - `FjallIndexer` (in `cyphr-index-fjall`) — fjall KV-backed (production)
//!
//! ## Write invariant
//!
//! The index is a strictly DERIVED projection: every write must
//! originate from the engine's own derivation path (blob-store record →
//! index entry), never from an out-of-crate caller reaching a write
//! method directly. That path is `StorageEngine::ingest_commit`,
//! `StorageEngine::rebuild_index_from_manifests`, and `StorageEngine::rebuild_index_from_scratch`
//! — all inside `cyphr-storage`'s `engine` module — and nowhere else.
//!
//! The write surface ([`IndexerWrite::index_commit`], [`IndexerWrite::clear`])
//! is split onto its own trait, and every method on it takes a
//! [`DeriveToken`]. `DeriveToken` is a public type (an out-of-crate
//! backend like `cyphr-index-fjall`'s `FjallIndexer` must still be able
//! to *implement* `IndexerWrite`) whose single field is private, so only
//! code inside this crate can *construct* one. Sealing the trait's
//! implementation (a `Sealed`-supertrait) would stop a foreign crate from
//! writing a new `IndexerWrite` impl, but not from *calling* a method on
//! an already-legitimate impl like `FjallIndexer`'s — only an
//! unconstructable argument closes calls, which is why the token exists
//! instead.
//!
//! This is proved, not merely asserted: the call below is exactly what
//! an out-of-crate feature reaching for a write would write, and it MUST
//! NOT compile. The proof is that `DeriveToken::new` cannot even be
//! named from outside `cyphr-storage`, so the token the write methods
//! require can never be constructed there.
//!
//! ```compile_fail
//! use cyphr_storage::index::{DeriveToken, IndexerWrite, MemoryIndexer};
//!
//! let indexer = MemoryIndexer::new();
//! // An out-of-crate caller must not be able to reach the index's write
//! // surface directly -- only the engine's derivation path may call
//! // `clear` (or `index_commit`), and both require a `DeriveToken` this
//! // crate cannot mint (`DeriveToken::new` is private to cyphr-storage).
//! // Constructing the call is enough to prove reachability; it need not
//! // be awaited or executed.
//! let _forged_token = DeriveToken::new();
//! let _write_reachable_from_outside = indexer.clear(&_forged_token);
//! ```

#[cfg(any(test, feature = "conformance-tests"))]
pub mod conformance;
mod memory;
pub mod types;

use cyphr::PrincipalGenesis;
use cyphr::revoke::Cutoff;
use cyphr::state::TaggedDigest;
pub use memory::MemoryIndexer;
pub use types::*;

use crate::blob::Blake3Hash;

/// Capability token proving a write to the index originates from this
/// crate's own derivation path — the mechanism the write invariant
/// depends on. See the module docs' "Write
/// invariant" section for why this closes *calls* where a
/// sealed-supertrait alone would only close *implementations*.
pub struct DeriveToken(());

impl DeriveToken {
    /// Mint a token. Private to this crate (the tuple field is private,
    /// and this constructor is `pub(crate)`) — the engine's
    /// derivation paths are the intended, and only production, callers: commit
    /// ingest, the index rebuilds, branch retention, death recording and
    /// action keeping.
    pub(crate) fn new() -> Self {
        DeriveToken(())
    }

    /// Test-facing grant: mints a token outside the deriver so the
    /// shared conformance suite — and a backend's own crate-external
    /// tests, e.g. `cyphr-index-fjall/src/tests.rs` — can exercise every
    /// `IndexerWrite` method uniformly across backends without each
    /// reimplementing the deriver. Gated identically to [`conformance`]
    /// itself: `#[cfg(test)]` inside this crate, or an out-of-crate
    /// backend's `conformance-tests` feature dev-dependency (which is
    /// what actually makes this function reachable cross-crate — a
    /// plain `pub(crate)` grant would not be, since a dev-dependency
    /// compiles this crate as a genuinely external crate to the
    /// dependent).
    #[cfg(any(test, feature = "conformance-tests"))]
    pub fn for_conformance_tests() -> Self {
        DeriveToken(())
    }
}

/// Errors from [`Indexer`] operations.
#[derive(Debug, thiserror::Error)]
pub enum IndexerError {
    /// Backend-specific error (fjall, etc.).
    #[error("indexer backend error: {0}")]
    Backend(String),

    /// Internal consistency violation (e.g., duplicate commit ID).
    #[error("index consistency error: {0}")]
    Consistency(String),

    /// A write would re-point a PG alias that already names a different
    /// principal. Nothing was written. (Digests are never exclusive.)
    #[error("index conflict: {0}")]
    Conflict(String),

    /// The stored index was written by a newer build than this one reads
    /// (a downgrade). Nothing was read or changed. An OLDER index is not an
    /// error: the index is a rebuildable cache (I1) and is discarded. The
    /// text names the variant so the refusal stays identifiable when a
    /// caller flattens it to a message.
    #[error(
        "UnsupportedVersion: index schema version {found} is newer than the supported \
         {supported}; refusing to read it"
    )]
    UnsupportedVersion {
        /// Version recorded in the store.
        found: u64,
        /// Newest version this build reads.
        supported: u64,
    },
}

/// Every `(digest, holder)` pair `commit` contributes to the digest table:
/// each coz's blob hash and czd, then the commit IDs and the PR, SR, AR and
/// CR variants. A digest is never an exclusive claim: SPEC 7.6 lets
/// principals that share keys reuse a coz, and two principals can honestly
/// reach the same state or auth root, so each digest names the set of its
/// holders (see [`merge_holder`]).
///
/// # Errors
///
/// [`IndexerError::Consistency`] when the commit names no blob.
pub fn digest_entries(commit: &IndexableCommit) -> Result<Vec<(String, EntityRef)>, IndexerError> {
    let first_blob = commit
        .blob_hashes
        .first()
        .copied()
        .ok_or_else(|| IndexerError::Consistency("commit has no blob hashes".into()))?;
    let holder = |digest: &TaggedDigest, blob_hash, entity_type, principal_root| EntityRef {
        digest: IndexedDigest::Digest(digest.clone()),
        blob_hash,
        entity_type,
        sequence: Some(commit.sequence),
        principal_id: Some(commit.principal_id.clone()),
        principal_root,
    };
    let mut entries = coz_entries(
        &commit.cozies,
        EntityType::Transaction,
        Some(commit.sequence),
        &commit.principal_id,
    );
    for variant in commit
        .commit_ids
        .iter()
        .chain(commit.prs.iter())
        .chain(&commit.srs)
        .chain(&commit.ars)
        .chain(&commit.crs)
    {
        entries.push((
            variant.to_string(),
            holder(
                variant,
                first_blob,
                EntityType::Commit,
                commit.prs.iter().any(|pr| pr == variant),
            ),
        ));
    }
    Ok(entries)
}

/// The digests a list of cozies resolves under, each held by `principal_id`
/// at `sequence`: a coz's blob hash and its czd. The one rule for a commit's
/// cozies and for the actions of an action bundle (which hold no chain
/// position, so `sequence` is `None`). The label is the position a coz is
/// held in, never read off its `typ`: an application names its actions as it
/// likes.
fn coz_entries(
    cozies: &[IndexableCoz],
    entity_type: EntityType,
    sequence: Option<u64>,
    principal_id: &PrincipalGenesis,
) -> Vec<(String, EntityRef)> {
    let mut entries = Vec::new();
    for coz in cozies {
        for digest in [
            IndexedDigest::Blob(coz.blob_hash),
            IndexedDigest::Digest(coz.czd.clone()),
        ] {
            entries.push((
                digest.to_string(),
                EntityRef {
                    digest,
                    blob_hash: coz.blob_hash,
                    entity_type,
                    sequence,
                    principal_id: Some(principal_id.clone()),
                    principal_root: false,
                },
            ));
        }
    }
    entries
}

/// The digests the actions of an action bundle resolve under, held by
/// `principal_id`; what [`IndexerWrite::keep_action`] indexes.
#[must_use]
pub fn action_entries(
    principal_id: &PrincipalGenesis,
    cozies: &[IndexableCoz],
) -> Vec<(String, EntityRef)> {
    coz_entries(cozies, EntityType::Action, None, principal_id)
}

/// Refuse a [`IndexerWrite::replace_chain_from`] call that would not leave
/// a gapless chain of `principal_id`, whose indexed chain holds `held`
/// commits. Shared so every backend refuses the same calls.
///
/// # Errors
///
/// [`IndexerError::Consistency`] naming the defect.
pub fn check_replacement(
    principal_id: &PrincipalGenesis,
    sequence: u64,
    held: u64,
    commits: &[IndexableCommit],
) -> Result<(), IndexerError> {
    let refuse = |why: String| {
        Err(IndexerError::Consistency(format!(
            "replacing the chain of {principal_id} from {sequence}: {why}"
        )))
    };
    if commits.is_empty() {
        return refuse("no commits".into());
    }
    if sequence > held {
        return refuse(format!("the indexed chain holds only {held} commits"));
    }
    for (offset, commit) in (0u64..).zip(commits) {
        if commit.principal_id != *principal_id {
            return refuse(format!("a commit of {}", commit.principal_id));
        }
        if commit.sequence != sequence + offset {
            return refuse(format!("a commit at {} out of order", commit.sequence));
        }
    }
    Ok(())
}

/// Add `new` to a digest's holders so the result does not depend on the
/// order commits arrive in. A holder is a `(principal, entity type)`: one
/// principal repeating a root (a commit that leaves SR unchanged) keeps the
/// holder at the latest sequence, and holders at the same sequence merge
/// their `principal_root` flags. The list stays sorted by principal id,
/// entity type, then sequence.
pub fn merge_holder(holders: &mut Vec<EntityRef>, new: EntityRef) {
    match holders
        .iter_mut()
        .find(|h| h.principal_id == new.principal_id && h.entity_type == new.entity_type)
    {
        Some(held) if new.sequence > held.sequence => *held = new,
        Some(held) if new.sequence == held.sequence => held.principal_root |= new.principal_root,
        Some(_) => {},
        None => holders.push(new),
    }
    holders.sort_by(|a, b| {
        (&a.principal_id, a.entity_type as u8, a.sequence).cmp(&(
            &b.principal_id,
            b.entity_type as u8,
            b.sequence,
        ))
    });
}

/// Of two deaths of one key, the one that stands: the earlier cutoff, and
/// between equal cutoffs the record with the smaller hash, so the answer
/// does not depend on the order they were noted in.
pub fn earlier(a: Death, b: Death) -> Death {
    if (a.0, a.1.as_bytes()) <= (b.0, b.1.as_bytes()) {
        a
    } else {
        b
    }
}

/// The index's read surface. Public and unrestricted — revoke.rs,
/// routes.rs, and the CLI all read the index legally (ADR-0002 Decision
/// 2: only mutation is guarded, since a reader cannot violate a
/// write-path invariant). See [`IndexerWrite`] for the guarded half.
pub trait Indexer: Send + Sync {
    /// Retrieve the current tip state for a principal.
    ///
    /// Returns `None` if the principal is unknown (never indexed).
    ///
    /// `principal_id` may also be any hash variant of the principal's PG
    /// (SPEC §3.7.1/§12.1): such an alias resolves to the one stored
    /// principal. A historical PR is not an alias. The alias table is
    /// derived from the `pg` of the PG-establishing commit and rebuilt with
    /// the index (I1); a
    /// stored principal id always outranks an alias, and an unknown or
    /// forged label resolves to nothing.
    fn get_tip(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<Option<TipState>, IndexerError>> + Send;

    /// Whether the principal stored under exactly `principal_id` has
    /// established its PG (an indexed commit carried `pg`). A cheap marker
    /// so a caller can refuse a PG-to-be claim without replaying history.
    /// Derived state, rebuilt with the index (I1).
    fn is_pg_established(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<bool, IndexerError>> + Send;

    /// Retrieve the commit chain between two sequence numbers.
    ///
    /// Returns commits in sequence order, inclusive of both endpoints.
    /// If `from` is `None`, starts from genesis. If `to` is `None`,
    /// extends to the current tip. Resolves aliases as [`Self::get_tip`].
    fn get_commit_chain(
        &self,
        principal_id: &PrincipalGenesis,
        from: Option<u64>,
        to: Option<u64>,
    ) -> impl std::future::Future<Output = Result<Vec<CommitRef>, IndexerError>> + Send;

    /// Resolve a protocol-level tagged digest to a storage-level entity.
    ///
    /// Used for content-addressed lookup: given a `TaggedDigest`
    /// (e.g., `SHA-256:U5XUZ...`), find which blob contains it and
    /// what kind of entity it represents.
    fn resolve_digest(
        &self,
        digest: &TaggedDigest,
    ) -> impl std::future::Future<Output = Result<Option<EntityRef>, IndexerError>> + Send;

    /// Every holder of a digest, in a canonical order (principal id, then
    /// entity type, then sequence). One signed coz may live in several
    /// principals (SPEC 7.6 lets principals that share keys reuse a coz),
    /// and two principals can honestly share a state or auth root, so a
    /// digest names a set, not a single entity. Empty when unknown.
    ///
    /// The default is the single-holder answer of [`Self::resolve_digest`];
    /// a backend that stores several holders overrides it.
    fn resolve_digest_holders(
        &self,
        digest: &TaggedDigest,
    ) -> impl std::future::Future<Output = Result<Vec<EntityRef>, IndexerError>> + Send {
        let single = self.resolve_digest(digest);
        async move { Ok(single.await?.into_iter().collect()) }
    }

    /// Verify if a specific raw blob hash has already been indexed.
    fn is_blob_indexed(
        &self,
        hash: &Blake3Hash,
    ) -> impl std::future::Future<Output = Result<bool, IndexerError>> + Send;

    /// Whether any principal introduced the key with `thumbprint`: the
    /// same index as [`key_holders`](Indexer::key_holders), asked as a
    /// yes or no. Rotated-out keys stay held.
    fn is_key_held(
        &self,
        thumbprint: &str,
    ) -> impl std::future::Future<Output = Result<bool, IndexerError>> + Send;

    /// Every principal that introduced the key with `thumbprint`, in id
    /// order: empty for a key no principal introduced. An index of what
    /// the commits introduced, not of what is active now (a rotated-out key
    /// keeps its holder).
    fn key_holders(
        &self,
        thumbprint: &str,
    ) -> impl std::future::Future<Output = Result<Vec<PrincipalGenesis>, IndexerError>> + Send;

    /// A page of principals: at most `limit`, in a fixed order (the
    /// printed principal id's bytes), those strictly after `cursor` (the
    /// last id of the previous page; `None` starts at the first). An empty
    /// page ends the listing. No caller need hold every principal at once.
    fn principals_after(
        &self,
        cursor: Option<&PrincipalGenesis>,
        limit: usize,
    ) -> impl std::future::Future<Output = Result<Vec<PrincipalSummary>, IndexerError>> + Send;

    /// The rival commits held beside `principal_id`'s chain, by position
    /// and then commit id. A cache of the branch manifests (I1).
    fn branches(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<Vec<BranchRow>, IndexerError>> + Send;

    /// How many rivals [`Self::branches`] lists.
    fn branch_count(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<usize, IndexerError>> + Send;

    /// The cutoff of a key a naked revoke or a commit's own revoke ended,
    /// with the hash of the record that is the proof of it; `None` for a
    /// key that is not dead. Key death is global by thumbprint (SPEC 6.4).
    fn cutoff(
        &self,
        thumbprint: &coz::Thumbprint,
    ) -> impl std::future::Future<Output = Result<Option<Death>, IndexerError>> + Send;

    /// How many keys have a cutoff.
    fn death_count(&self) -> impl std::future::Future<Output = Result<u64, IndexerError>> + Send;

    /// The resync proofs held for `principal_id`, by asserted Principal
    /// Root.
    fn resyncs(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<Vec<ResyncRow>, IndexerError>> + Send;

    /// The action manifests held for `principal_id`, by hash, in no
    /// promised order: each names the blobs of one accepted action-only
    /// bundle. A cache of the action manifests in the blob store (I1).
    fn actions(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<Vec<Blake3Hash>, IndexerError>> + Send;

    /// The fork records held for `principal_id`, by hash, in no promised
    /// order: each names a blob of what a verifier kept of the principal's
    /// fork. A cache of the fork records in the blob store (I1).
    fn fork_records(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<Vec<Blake3Hash>, IndexerError>> + Send;

    /// How many manifests [`Self::actions`] lists, counted without loading
    /// them: a quota reads this on every write.
    fn action_count(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<u64, IndexerError>> + Send {
        let held = self.actions(principal_id);
        async move { Ok(held.await?.len() as u64) }
    }

    /// What the verifier's `url` is pinned to, or `None` for a URL never
    /// pinned. A cache of the pin records in the blob store (I1).
    fn pin_of(
        &self,
        url: &str,
    ) -> impl std::future::Future<Output = Result<Option<PinRow>, IndexerError>> + Send;

    /// How far the verifier verified `principal_id`'s chain. A cache of the
    /// position records in the blob store (I1).
    fn position_of(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<Option<PositionRow>, IndexerError>> + Send;
}

/// The index's write surface. Every method requires a [`DeriveToken`],
/// constructible only inside this crate (or, under test/conformance
/// gating, via [`DeriveToken::for_conformance_tests`]) — see the module
/// docs' "Write invariant" section for why this is what actually closes
/// out-of-crate calls, not merely out-of-crate implementations.
pub trait IndexerWrite: Send + Sync {
    /// Dry run of [`Self::index_commit`]'s one refusal: `Err(Conflict)`
    /// exactly when indexing `commit` would re-point a PG alias that names
    /// another principal; `Ok` for a commit that is already indexed. Writes
    /// nothing. The engine calls it before its first durable write, so a
    /// refused commit leaves no blob or manifest behind.
    fn check_commit(
        &self,
        commit: &IndexableCommit,
        token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send;

    /// Record a validated commit in the index.
    ///
    /// The engine calls this after storing coz blobs.
    /// The `IndexableCommit` carries pre-serialized digest strings —
    /// the indexer stores them verbatim without re-deriving state.
    ///
    /// Idempotent: re-indexing the same commit (by `commit_id`) is a no-op.
    fn index_commit(
        &self,
        commit: &IndexableCommit,
        token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send;

    /// Replace `principal_id`'s indexed chain from `sequence` on with
    /// `commits`, which hold positions `sequence`, `sequence + 1`, ... in
    /// order: the one operation that re-points a canonical chain (a fork
    /// resolved, SPEC 15.8). Everything the replaced commits contributed
    /// (their chain entries, digest holders, PG aliases) is withdrawn; the
    /// tip becomes the last of `commits`.
    ///
    /// [`Self::index_commit`] never re-points a position: a different
    /// commit there is still refused as fork evidence.
    ///
    /// # Errors
    ///
    /// [`IndexerError::Consistency`] when `commits` is empty, names another
    /// principal, is not contiguous from `sequence`, or `sequence` is past
    /// the indexed chain; [`IndexerError::Conflict`] as for
    /// [`Self::index_commit`]. Nothing is written on error.
    fn replace_chain_from(
        &self,
        principal_id: &PrincipalGenesis,
        sequence: u64,
        commits: &[IndexableCommit],
        token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send;

    /// Clear the index, removing all indexed records, the fork tables
    /// (branches, deaths, resyncs, actions, pins, positions) among them. The quarantine set
    /// ([`Self::set_quarantined`]) is kept: it is the verdict of the last
    /// replaying rebuild, which only that rebuild rewrites.
    fn clear(
        &self,
        token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send;

    /// Replace the quarantine set: the manifests (blob hash and reason) the
    /// last rebuild from scratch left out after replaying them, which a
    /// rebuild that does not replay must keep out too. It is the last
    /// replaying verdict, not a ban: ingest does not consult it, so an
    /// honest manifest re-ingested later is indexed.
    fn set_quarantined(
        &self,
        manifests: &[(Blake3Hash, String)],
        token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send;

    /// The quarantine set [`Self::set_quarantined`] last wrote.
    fn quarantined(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<(Blake3Hash, String)>, IndexerError>> + Send;

    /// Hold `row` as a rival of `principal_id`. Idempotent by commit id: a
    /// commit already held is replaced by the same row.
    fn keep_branch(
        &self,
        principal_id: &PrincipalGenesis,
        row: &BranchRow,
        token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send;

    /// Stop holding the rival `commit_id` of `principal_id`: it became
    /// canonical, or was never a rival. Nothing is held under it
    /// afterwards, and a commit not held is not an error.
    fn drop_branch(
        &self,
        principal_id: &PrincipalGenesis,
        commit_id: &TaggedDigest,
        token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send;

    /// Record that `thumbprint` is dead from `cutoff`, on the evidence of
    /// the record `record`. The earliest cutoff stands: a later or equal
    /// one stores nothing (and between equal cutoffs the record with the
    /// smaller hash stands, so the answer does not depend on order).
    fn note_death(
        &self,
        thumbprint: &coz::Thumbprint,
        cutoff: Cutoff,
        record: Blake3Hash,
        token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send;

    /// Hold `row` as a resync proof of `principal_id`. Idempotent by
    /// asserted root and signer: another signer's proof on the same root is
    /// another row.
    fn keep_resync(
        &self,
        principal_id: &PrincipalGenesis,
        row: &ResyncRow,
        token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send;

    /// Hold the action manifest `manifest` as one of `principal_id`'s.
    /// Idempotent by manifest hash.
    ///
    /// `entries` are the digests the manifest's actions resolve under
    /// ([`action_entries`]): each is held by the principal beside the
    /// digests of its commits, so every held coz resolves.
    fn keep_action(
        &self,
        principal_id: &PrincipalGenesis,
        manifest: &Blake3Hash,
        entries: &[(String, EntityRef)],
        token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send;

    /// Stop holding the action manifest `manifest` of `principal_id`: the
    /// chain it was admitted under was displaced and its signer is no key
    /// of the chain that replaced it. `entries` are the digests
    /// [`Self::keep_action`] indexed for it, minus any another held action
    /// still resolves under. A manifest not held is not an error.
    fn drop_action(
        &self,
        principal_id: &PrincipalGenesis,
        manifest: &Blake3Hash,
        entries: &[(String, EntityRef)],
        token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send;

    /// Hold the fork record `record` as one of `principal_id`'s.
    /// Idempotent by record hash.
    fn keep_fork_record(
        &self,
        principal_id: &PrincipalGenesis,
        record: &Blake3Hash,
        token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send;

    /// Hold `row` as the pin of `url`, replacing any row held: the caller
    /// orders the rows, this stores the last it is given.
    fn keep_pin(
        &self,
        url: &str,
        row: &PinRow,
        token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send;

    /// Hold `row` as the position of `principal_id`, replacing any row
    /// held, as [`Self::keep_pin`] does.
    fn keep_position(
        &self,
        principal_id: &PrincipalGenesis,
        row: &PositionRow,
        token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send;
}

#[cfg(test)]
mod tests;
