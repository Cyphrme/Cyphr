//! fjall-backed [`Indexer`] implementation.
//!
//! Per the settled KV-not-SQL design (forge #18/#23; root `AGENTS.md` I3):
//! the production index is arbitrary KV tables plus a meta-table tracking
//! them, over the durable fjall store — never a relational database. The
//! earlier relational-backed indexer this replaced was always
//! transitional.
//!
//! ## Layout
//!
//! One dedicated fjall keyspace ("partition") per logical index, plus a
//! `meta` partition recording the deriver's own claim of which partitions
//! it has produced (see [`FjallIndexer::registry`]):
//!
//! - `tips` — `principal_id` bytes → [`TipState`] (point lookup only)
//! - `principals` — `principal_id` bytes → [`PrincipalSummary`] (point lookup, and
//!   `principals_after` ranges over it)
//! - `commits` — [`commit_key`] (length-prefixed `principal_id` + big-endian sequence) →
//!   [`CommitRow`]: the [`CommitRef`] plus what the commit wrote elsewhere, so a chain replacement
//!   can withdraw it (ordered range scan by sequence)
//! - `digests` — tagged-digest or blob-hash string → every holder of the digest, a list of
//!   [`EntityRef`] (point lookup; also backs `is_blob_indexed` — one shared partition covers both
//!   blob hashes and czds, mirroring [`MemoryIndexer`]'s single `digest_index` map, since no
//!   `Indexer` method exposes per-coz metadata directly and a separate per-coz table would serve
//!   nothing)
//! - `public_keys` — [`key_row`] (length-prefixed thumbprint + the `principal_id` that introduced
//!   it) → empty (range scan by thumbprint: whether the key is held, and every principal holding
//!   it)
//!
//! `tips` and `principals` key on the raw `principal_id` bytes directly:
//! safe because they're only ever read by exact-key lookup, and distinct
//! byte strings can never collide under equality. `commits` additionally
//! needs range scans (a whole principal's chain, or a sub-range of it),
//! which raw-byte-prefix scoping would NOT make safe — see [`commit_key`]'s
//! docs for why a naive prefix scan reintroduces an injectivity
//! gap, and how the length-prefixed encoding here closes it.
//!
//! - `aliases` — Principal Root variant (tagged digest) → the `principal_id` it names (point
//!   lookup). Derived from the `pg` variants of the PG-establishing commit, so a principal is
//!   addressable by its PG in every hash variant (SPEC §3.7.1/§12.1), never by a historical PR; an
//!   alias another principal holds is never re-pointed (the commit is refused), and a stored
//!   principal id always outranks an alias on read.
//!
//! - `index_branches` — [`commit_key`]-style prefix of the principal + sequence + commit id →
//!   [`BranchRow`]: the rival commits held beside a principal's chain (range scan by principal)
//! - `index_deaths` — thumbprint (base64url) → the key's earliest cutoff and the record that proves
//!   it (point lookup; key death is global by thumbprint)
//! - `index_resyncs` — principal prefix + asserted Principal Root + signer → [`ResyncRow`]
//! - `index_actions` — principal prefix + action manifest hash → empty (range scan by principal)
//! - `index_forks` — principal prefix + fork record hash → empty (range scan by principal)
//! - `index_pins` — a verifier's URL → [`PinRow`] (point lookup)
//! - `index_positions` — principal prefix → [`PositionRow`] (point lookup)
//!
//! The three fork tables, the action table and the two verifier tables are caches of the branch,
//! revoke, resync, action, pin and position records in the blob store (I1), cleared and refilled by
//! a rebuild like the rest.
//!
//! [`MemoryIndexer`]: cyphr_storage::index::MemoryIndexer

use std::collections::BTreeSet;

use cyphr::PrincipalGenesis;
use cyphr::revoke::Cutoff;
use cyphr::state::TaggedDigest;
use cyphr_storage::blob::Blake3Hash;
use cyphr_storage::index::{
    BranchRow, CommitRef, Death, DeriveToken, EntityRef, IndexableCommit, Indexer, IndexerError,
    IndexerWrite, PinRow, PositionRow, PrincipalSummary, ResyncRow, TipState, check_replacement,
    digest_entries, earlier, merge_holder,
};
use fjall::{Database, Keyspace, KeyspaceCreateOptions};

/// Current schema version recorded in the `meta` partition. Version 2
/// added the `index_aliases` partition; version 3 keys digest holders as a
/// set of one row per holder; version 4 records SR and AR as optional
/// (`null` for a Dead principal) where older rows held a string; version 5
/// keys a principal by its genesis PR (no nonce) or the PR after its first
/// commit (a nonce), never by the first PG-to-be a push named. The index is
/// a derived cache (I1): a store recorded at an older version, or at none,
/// is discarded on open and
/// rebuilt from blobs; a newer one is refused (downgrade guard). Version 6
/// records what each commit wrote beside its chain entry ([`CommitRow`])
/// and version 7 drops the `index_errored` partition (Error is computed
/// from the held commits). Version 8 records the manifest each commit's
/// entry names ([`CommitRef::manifest`]), so an older index is discarded
/// and rebuilt, which fills it. Version 9 adds the `index_branches`,
/// `index_deaths` and `index_resyncs` tables the engine's fork state lives
/// in: an older index holds none of it and is rebuilt, which fills them.
/// Version 10 adds the `index_pins` and `index_positions` tables of a
/// verifier's state, rebuilt from its records the same way. Version 11
/// adds the `index_actions` table of accepted action bundles. Version 12
/// keys `index_public_keys` by thumbprint and principal, so a key names the
/// principals that introduced it. Version 13 stores no value in those rows:
/// the key's material was never read back, so an older index is rebuilt
/// without it. Version 14 records an absent commit root as `null` where
/// older rows held an empty string, so an older index is rebuilt. Version 15
/// keys `index_digests` by blob hash as `BLAKE3:<b64ut>` where older keys
/// were bare hex, so an older index is rebuilt. Version 16 adds
/// `BranchRow.introduced`, `BranchRow.via_embedded` and `ResyncRow.signer`,
/// which the fork rule reads, so an older index is rebuilt. Version 17 adds
/// the `index_forks` table of a verifier's kept fork evidence, rebuilt from
/// its records. Version 18 keys `index_resyncs` by principal, root and
/// signer where it was keyed by principal and root, so an older index is
/// rebuilt from the resync records.
const SCHEMA_VERSION: u32 = 18;

/// Fixed key under which the `meta` partition stores its single tracking
/// record.
const META_KEY: &[u8] = b"index-meta";

/// Key under which the `meta` partition stores the quarantine set
/// ([`IndexerWrite::set_quarantined`]). Not derivation output, so
/// [`IndexerWrite::clear`] keeps it.
const QUARANTINE_KEY: &[u8] = b"quarantine";

/// The set of index partitions this schema version's derivation produces.
/// Not a claim about what physically exists on disk (a raw, out-of-band
/// writer could create an extra keyspace, or a corrupted store could be
/// missing one) — see [`FjallIndexer::registry`] for the durable claim
/// the deriver itself records.
const PARTITION_NAMES: &[&str] = &[
    "index_tips",
    "index_principals",
    "index_commits",
    "index_digests",
    "index_public_keys",
    "index_aliases",
    "index_branches",
    "index_deaths",
    "index_resyncs",
    "index_actions",
    "index_forks",
    "index_pins",
    "index_positions",
];

/// The `meta` partition's single tracking record — the "meta-table
/// tracking [the] arbitrary KV index tables" the settled design calls for.
/// Written atomically, as part of the SAME batch, by every
/// derivation write — never a one-time
/// bootstrap literal independent of whether any derivation has actually
/// run. See [`FjallIndexer::registry`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct IndexMeta {
    version: u32,
    partitions: Vec<String>,
}

/// An `index_deaths` row: a key's cutoff and the record that proves it
/// ([`Cutoff`] itself has no serialized form).
#[derive(serde::Serialize, serde::Deserialize)]
struct DeathRow {
    cutoff: i64,
    record: Blake3Hash,
}

/// A `commits` row: the chain entry, and the digest holders and PG aliases
/// the commit contributed, so [`IndexerWrite::replace_chain_from`] can
/// withdraw them without a scan.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CommitRow {
    commit: CommitRef,
    entries: Vec<(String, EntityRef)>,
    pg: Vec<PrincipalGenesis>,
}

/// Encode a `commits` partition key: `principal_id`'s length (big-endian
/// `u32`) + its raw bytes + `sequence` (big-endian `u64`).
///
/// # Why length-prefixed
///
/// A point lookup on an exact key never collides for distinct byte
/// strings — but `get_commit_chain` needs a *range* scan over every
/// sequence belonging to one `principal_id`, and a naive
/// `principal_id_bytes ++ sequence_bytes` encoding (with no length
/// prefix) is NOT range-safe: querying principal `"alice"`'s range
/// `["alice"+0x00..0x00, "alice"+0xFF..0xFF]` would also contain every key
/// belonging to principal `"alice2"` (or any principal for which
/// `"alice"` is a literal byte-prefix), because `"alice2"`'s extra byte
/// ('2' = 0x32) falls lexicographically between 0x00 and 0xFF at the very
/// position the range brackets. That is an injectivity gap: two
/// distinct principals silently sharing an accessible keyspace.
///
/// Prefixing with `principal_id`'s length first guarantees any two
/// distinct principal IDs of *different* lengths get non-overlapping
/// ranges (the length prefix itself differs and dominates the
/// comparison), and IDs of the *same* length differ at the first
/// differing content byte, which likewise can never be masked by any
/// suffix. See `injectivity` tests below for the adversarial cases this
/// rules out.
fn commit_key(principal_id: &PrincipalGenesis, sequence: u64) -> Vec<u8> {
    let id = principal_id.to_string();
    let pid = id.as_bytes();
    let mut key = Vec::with_capacity(4 + pid.len() + 8);
    key.extend_from_slice(&(pid.len() as u32).to_be_bytes());
    key.extend_from_slice(pid);
    key.extend_from_slice(&sequence.to_be_bytes());
    key
}

/// The prefix every row of `principal_id` shares in a table keyed by
/// principal first: its length (big-endian `u32`) and its printed bytes,
/// length-prefixed for the reason [`commit_key`] is.
fn principal_prefix(principal_id: &PrincipalGenesis) -> Vec<u8> {
    let id = principal_id.to_string();
    let mut key = Vec::with_capacity(4 + id.len());
    key.extend_from_slice(&(id.len() as u32).to_be_bytes());
    key.extend_from_slice(id.as_bytes());
    key
}

/// The `index_branches` key of a rival: its principal, position and id.
fn branch_key(principal_id: &PrincipalGenesis, sequence: u64, id: &TaggedDigest) -> Vec<u8> {
    let mut key = principal_prefix(principal_id);
    key.extend_from_slice(&sequence.to_be_bytes());
    key.extend_from_slice(id.to_string().as_bytes());
    key
}

/// The `index_resyncs` key of a proof: its principal, asserted root and
/// signer. A root's rows are told apart by signer because whether a proof
/// speaks depends on who signed it.
fn resync_key(
    principal_id: &PrincipalGenesis,
    pr: &TaggedDigest,
    signer: &coz::Thumbprint,
) -> Vec<u8> {
    let mut key = principal_prefix(principal_id);
    let pr = pr.to_string();
    key.extend_from_slice(&(pr.len() as u32).to_be_bytes());
    key.extend_from_slice(pr.as_bytes());
    key.extend_from_slice(signer.to_b64().as_bytes());
    key
}

/// The prefix of every `index_public_keys` row of the key `thumbprint`.
fn key_prefix(thumbprint: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(4 + thumbprint.len());
    key.extend_from_slice(&(thumbprint.len() as u32).to_be_bytes());
    key.extend_from_slice(thumbprint.as_bytes());
    key
}

/// The `index_public_keys` row of a key and the principal that introduced
/// it.
fn key_row(thumbprint: &str, principal_id: &PrincipalGenesis) -> Vec<u8> {
    let mut key = key_prefix(thumbprint);
    key.extend_from_slice(principal_id.to_string().as_bytes());
    key
}

/// The `index_actions` key of an action manifest: its principal and hash.
fn action_key(principal_id: &PrincipalGenesis, manifest: &Blake3Hash) -> Vec<u8> {
    let mut key = principal_prefix(principal_id);
    key.extend_from_slice(manifest.as_bytes());
    key
}

/// The 32-byte hash a key of `what` ends in, after its `prefix_len`-byte
/// principal prefix.
fn hash_of_key(key: &[u8], prefix_len: usize, what: &str) -> Result<Blake3Hash, IndexerError> {
    let tail = key.get(prefix_len..).unwrap_or(&[]);
    <[u8; 32]>::try_from(tail)
        .map(Blake3Hash::from_bytes)
        .map_err(|_| {
            IndexerError::Backend(format!(
                "{what} ends in {} bytes, not a 32-byte hash",
                tail.len()
            ))
        })
}

/// The `index_forks` key of a fork record: its principal and hash.
fn fork_key(principal_id: &PrincipalGenesis, record: &Blake3Hash) -> Vec<u8> {
    let mut key = principal_prefix(principal_id);
    key.extend_from_slice(record.as_bytes());
    key
}

/// Inclusive `[from, to]` range of [`commit_key`]s for one `principal_id`.
fn commit_key_range(principal_id: &PrincipalGenesis, from: u64, to: u64) -> (Vec<u8>, Vec<u8>) {
    (commit_key(principal_id, from), commit_key(principal_id, to))
}

/// The stored principal id `id` names: itself if a principal is stored
/// under it, else the principal its alias names, else `id` unchanged.
fn canonical_id(
    tips: &Keyspace,
    aliases: &Keyspace,
    id: &PrincipalGenesis,
) -> Result<PrincipalGenesis, IndexerError> {
    let key = id.to_string();
    if tips.contains_key(key.as_bytes()).map_err(to_backend_err)? {
        return Ok(id.clone());
    }
    match aliases.get(key.as_bytes()).map_err(to_backend_err)? {
        Some(bytes) => std::str::from_utf8(&bytes)
            .map_err(|e| IndexerError::Backend(format!("alias value is not utf-8: {e}")))?
            .parse()
            .map_err(|e| IndexerError::Backend(format!("alias value is not a principal id: {e}"))),
        None => Ok(id.clone()),
    }
}

/// Key of the "this principal's PG is established" marker, stored in the
/// alias table so the index still registers exactly one alias table.
fn pg_marker_key(principal_id: &PrincipalGenesis) -> Vec<u8> {
    let id = principal_id.to_string();
    let mut key = Vec::with_capacity(1 + id.len());
    key.push(0);
    key.extend_from_slice(id.as_bytes());
    key
}

fn to_backend_err(e: fjall::Error) -> IndexerError {
    IndexerError::Backend(format!("fjall error: {e}"))
}

fn join_err(e: tokio::task::JoinError) -> IndexerError {
    IndexerError::Backend(format!("spawn_blocking join failed: {e}"))
}

fn ser<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, IndexerError> {
    serde_json::to_vec(value).map_err(|e| IndexerError::Backend(format!("serialize: {e}")))
}

/// The key of one holder of a digest: the digest, then the holder's
/// principal id and entity type, NUL-separated (neither a digest nor a
/// principal id contains NUL). Keys of one digest share the prefix
/// `digest NUL`, sort in canonical holder order (principal id, then entity
/// type), and a write touches only its own key.
fn holder_key(digest: &str, holder: &EntityRef) -> Vec<u8> {
    let mut key = digest_prefix(digest);
    if let Some(id) = &holder.principal_id {
        key.extend_from_slice(id.to_string().as_bytes());
    }
    key.push(0);
    key.push(holder.entity_type as u8);
    key
}

fn digest_prefix(digest: &str) -> Vec<u8> {
    let mut prefix = digest.as_bytes().to_vec();
    prefix.push(0);
    prefix
}

/// The first holder of `digest` in canonical order, in O(1) reads: holder
/// keys sort in canonical order, so it is the first key under the prefix.
fn first_holder(digests: &Keyspace, digest: &str) -> Result<Option<EntityRef>, IndexerError> {
    match digests.prefix(digest_prefix(digest)).next() {
        Some(guard) => Ok(Some(de(&guard.value().map_err(to_backend_err)?)?)),
        None => Ok(None),
    }
}

/// Every holder of `digest` in canonical order.
fn all_holders(digests: &Keyspace, digest: &str) -> Result<Vec<EntityRef>, IndexerError> {
    digests
        .prefix(digest_prefix(digest))
        .map(|guard| de(&guard.value().map_err(to_backend_err)?))
        .collect()
}

fn de<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, IndexerError> {
    serde_json::from_slice(bytes).map_err(|e| IndexerError::Backend(format!("deserialize: {e}")))
}

/// Production `Indexer` backed by fjall (LSM-tree KV).
///
/// Reads go directly against fjall's concurrent-safe keyspaces (mirroring
/// `cyphr-blob-fjall::FjallBlobStore`'s established convention: no actor
/// thread, `spawn_blocking` per call). `index_commit`/`clear` additionally
/// hold `write_lock` across their whole read-modify-write critical
/// section: fjall itself doesn't need serialization for individual ops,
/// but computing a principal's next `commit_count`/`created` timestamp is
/// a read-then-write sequence that must not interleave with a concurrent
/// writer for the *same* principal — the same per-principal serialization
/// guarantee `MemoryIndexer` gets from one global `RwLock`, kept here
/// without an actor thread fjall doesn't need for anything else.
pub struct FjallIndexer {
    db: Database,
    /// The registry claim — see [`Self::registry`].
    meta: Keyspace,
    tips: Keyspace,
    principals: Keyspace,
    commits: Keyspace,
    digests: Keyspace,
    public_keys: Keyspace,
    aliases: Keyspace,
    branches: Keyspace,
    deaths: Keyspace,
    resyncs: Keyspace,
    actions: Keyspace,
    forks: Keyspace,
    pins: Keyspace,
    positions: Keyspace,
    write_lock: tokio::sync::Mutex<()>,
}

impl FjallIndexer {
    /// Open or create a fjall-backed indexer at `path`, owning a dedicated
    /// database.
    pub fn open(path: &std::path::Path) -> Result<Self, IndexerError> {
        let db = Database::builder(path)
            .open()
            .map_err(|e| IndexerError::Backend(format!("fjall database open: {e}")))?;
        Self::from_database(db)
    }

    /// Create a fresh disk-backed indexer in a temp dir, for tests.
    #[cfg(test)]
    pub fn temp() -> Result<(Self, tempfile::TempDir), IndexerError> {
        let dir =
            tempfile::tempdir().map_err(|e| IndexerError::Backend(format!("tempdir: {e}")))?;
        let indexer = Self::open(dir.path())?;
        Ok((indexer, dir))
    }

    /// Create an indexer from an existing database, so a caller can share
    /// one physical fjall `Database` with a [`cyphr_blob_fjall::FjallBlobStore`]
    /// (one WAL, atomic cross-keyspace batches) rather than opening a
    /// second, uncoordinated one.
    pub fn from_database(db: Database) -> Result<Self, IndexerError> {
        let open = |name: &str| -> Result<Keyspace, IndexerError> {
            db.keyspace(name, KeyspaceCreateOptions::default)
                .map_err(|e| IndexerError::Backend(format!("fjall keyspace '{name}' open: {e}")))
        };

        let meta = open("index_meta")?;
        let tips = open("index_tips")?;
        let principals = open("index_principals")?;
        let commits = open("index_commits")?;
        let digests = open("index_digests")?;
        let public_keys = open("index_public_keys")?;
        let aliases = open("index_aliases")?;
        let branches = open("index_branches")?;
        let deaths = open("index_deaths")?;
        let resyncs = open("index_resyncs")?;
        let actions = open("index_actions")?;
        let forks = open("index_forks")?;
        let pins = open("index_pins")?;
        let positions = open("index_positions")?;

        let stored = match meta.get(META_KEY).map_err(to_backend_err)? {
            Some(bytes) => Some(de::<IndexMeta>(&bytes)?.version),
            None => None,
        };
        match stored {
            Some(v) if v > SCHEMA_VERSION => {
                return Err(IndexerError::UnsupportedVersion {
                    found: u64::from(v),
                    supported: u64::from(SCHEMA_VERSION),
                });
            },
            Some(SCHEMA_VERSION) => {},
            // Older or unstamped: whatever rows exist were derived by a
            // schema this build does not read.
            _ => {
                for ks in [
                    &tips,
                    &principals,
                    &commits,
                    &digests,
                    &public_keys,
                    &aliases,
                    &branches,
                    &deaths,
                    &resyncs,
                    &actions,
                    &forks,
                    &pins,
                    &positions,
                ] {
                    // A fresh store has nothing to discard; skipping the
                    // clear keeps every first open off the slow path.
                    if !ks.is_empty().map_err(to_backend_err)? {
                        ks.clear().map_err(to_backend_err)?;
                    }
                }
                if stored.is_some() {
                    meta.remove(META_KEY).map_err(to_backend_err)?;
                }
            },
        }

        // No bootstrap write here: the registry claim (`index_meta`'s
        // record) is written only as derivation OUTPUT, atomically
        // alongside the rows each `index_commit` batch produces (see
        // `db_index_commit`) -- never as a literal issued unconditionally
        // at open time, regardless of whether any derivation has run.
        // `registry()` reports an empty set until the first commit is
        // indexed, which is the honest answer: nothing has been derived
        // yet.

        Ok(Self {
            db,
            meta,
            tips,
            principals,
            commits,
            digests,
            public_keys,
            aliases,
            branches,
            deaths,
            resyncs,
            actions,
            forks,
            pins,
            positions,
            write_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// Report the set of index partitions this store's OWN derivation has
    /// durably produced.
    ///
    /// Reads back the `index_meta` claim written atomically -- as part of
    /// the SAME fjall batch as the actual rows -- inside every
    /// [`IndexerWrite::index_commit`] call (see `db_index_commit`).
    /// Deliberately NOT a live rescan of which fjall keyspaces physically
    /// exist: a rescan-based implementation would make a registry entry
    /// present-but-never-produced-by-any-derivation physically
    /// indistinguishable from an extra keyspace planted directly on disk
    /// out-of-band, collapsing two of
    /// `rs/cyphr-storage/tests/rebuild_compare.rs`'s three named
    /// mutations into one undetectable case. An index with no commits
    /// derived into it yet reports an empty set, not an error.
    pub fn registry(&self) -> Result<BTreeSet<String>, IndexerError> {
        match self.meta.get(META_KEY).map_err(to_backend_err)? {
            Some(bytes) => {
                let record: IndexMeta = de(&bytes)?;
                Ok(record.partitions.into_iter().collect())
            },
            None => Ok(BTreeSet::new()),
        }
    }
}

impl Indexer for FjallIndexer {
    fn get_tip(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<Option<TipState>, IndexerError>> + Send {
        let principal_id = principal_id.clone();
        let tips = self.tips.clone();
        let aliases = self.aliases.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let id = canonical_id(&tips, &aliases, &principal_id)?;
                match tips
                    .get(id.to_string().as_bytes())
                    .map_err(to_backend_err)?
                {
                    Some(bytes) => Ok(Some(de(&bytes)?)),
                    None => Ok(None),
                }
            })
            .await
            .map_err(join_err)?
        }
    }

    fn is_pg_established(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<bool, IndexerError>> + Send {
        let key = pg_marker_key(principal_id);
        let aliases = self.aliases.clone();
        async move {
            tokio::task::spawn_blocking(move || aliases.contains_key(&key).map_err(to_backend_err))
                .await
                .map_err(join_err)?
        }
    }

    fn get_commit_chain(
        &self,
        principal_id: &PrincipalGenesis,
        from: Option<u64>,
        to: Option<u64>,
    ) -> impl std::future::Future<Output = Result<Vec<CommitRef>, IndexerError>> + Send {
        let principal_id = principal_id.clone();
        let commits = self.commits.clone();
        let tips = self.tips.clone();
        let aliases = self.aliases.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let principal_id = canonical_id(&tips, &aliases, &principal_id)?;
                let (lower, upper) =
                    commit_key_range(&principal_id, from.unwrap_or(0), to.unwrap_or(u64::MAX));
                let mut chain = Vec::new();
                for guard in commits.range(lower..=upper) {
                    let value = guard.value().map_err(to_backend_err)?;
                    chain.push(de::<CommitRow>(&value)?.commit);
                }
                Ok(chain)
            })
            .await
            .map_err(join_err)?
        }
    }

    fn resolve_digest(
        &self,
        digest: &TaggedDigest,
    ) -> impl std::future::Future<Output = Result<Option<EntityRef>, IndexerError>> + Send {
        let key = digest.to_string();
        let digests = self.digests.clone();
        async move {
            tokio::task::spawn_blocking(move || first_holder(&digests, &key))
                .await
                .map_err(join_err)?
        }
    }

    fn resolve_digest_holders(
        &self,
        digest: &TaggedDigest,
    ) -> impl std::future::Future<Output = Result<Vec<EntityRef>, IndexerError>> + Send {
        let key = digest.to_string();
        let digests = self.digests.clone();
        async move {
            tokio::task::spawn_blocking(move || all_holders(&digests, &key))
                .await
                .map_err(join_err)?
        }
    }

    fn is_blob_indexed(
        &self,
        hash: &Blake3Hash,
    ) -> impl std::future::Future<Output = Result<bool, IndexerError>> + Send {
        let key = hash.to_string();
        let digests = self.digests.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                Ok(digests.prefix(digest_prefix(&key)).next().is_some())
            })
            .await
            .map_err(join_err)?
        }
    }

    fn is_key_held(
        &self,
        thumbprint: &str,
    ) -> impl std::future::Future<Output = Result<bool, IndexerError>> + Send {
        let prefix = key_prefix(thumbprint);
        let public_keys = self.public_keys.clone();
        async move {
            tokio::task::spawn_blocking(move || Ok(public_keys.prefix(&prefix).next().is_some()))
                .await
                .map_err(join_err)?
        }
    }

    fn key_holders(
        &self,
        thumbprint: &str,
    ) -> impl std::future::Future<Output = Result<Vec<PrincipalGenesis>, IndexerError>> + Send {
        let prefix = key_prefix(thumbprint);
        let public_keys = self.public_keys.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                public_keys
                    .prefix(&prefix)
                    .map(|guard| {
                        let key = guard.key().map_err(to_backend_err)?;
                        let tail = key.get(prefix.len()..).unwrap_or(&[]);
                        std::str::from_utf8(tail)
                            .map_err(|e| {
                                IndexerError::Backend(format!("a key row's principal: {e}"))
                            })?
                            .parse()
                            .map_err(|e| {
                                IndexerError::Backend(format!("a key row's principal: {e}"))
                            })
                    })
                    .collect()
            })
            .await
            .map_err(join_err)?
        }
    }

    fn principals_after(
        &self,
        cursor: Option<&PrincipalGenesis>,
        limit: usize,
    ) -> impl std::future::Future<Output = Result<Vec<PrincipalSummary>, IndexerError>> + Send {
        use std::ops::Bound;
        let principals = self.principals.clone();
        let after = cursor.map(|c| c.to_string().into_bytes());
        async move {
            tokio::task::spawn_blocking(move || {
                let start = after.map_or(Bound::Unbounded, Bound::Excluded);
                principals
                    .range::<Vec<u8>, _>((start, Bound::Unbounded))
                    .take(limit)
                    .map(|guard| de(&guard.value().map_err(to_backend_err)?))
                    .collect()
            })
            .await
            .map_err(join_err)?
        }
    }

    fn branches(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<Vec<BranchRow>, IndexerError>> + Send {
        let prefix = principal_prefix(principal_id);
        let branches = self.branches.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                branches
                    .prefix(prefix)
                    .map(|guard| de(&guard.value().map_err(to_backend_err)?))
                    .collect()
            })
            .await
            .map_err(join_err)?
        }
    }

    fn branch_count(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<usize, IndexerError>> + Send {
        let prefix = principal_prefix(principal_id);
        let branches = self.branches.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let mut count = 0;
                for guard in branches.prefix(prefix) {
                    guard.key().map_err(to_backend_err)?;
                    count += 1;
                }
                Ok(count)
            })
            .await
            .map_err(join_err)?
        }
    }

    fn cutoff(
        &self,
        thumbprint: &coz::Thumbprint,
    ) -> impl std::future::Future<Output = Result<Option<Death>, IndexerError>> + Send {
        let key = thumbprint.to_b64().into_bytes();
        let deaths = self.deaths.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                deaths
                    .get(key)
                    .map_err(to_backend_err)?
                    .map(|bytes| de::<DeathRow>(&bytes).map(|d| (Cutoff(d.cutoff), d.record)))
                    .transpose()
            })
            .await
            .map_err(join_err)?
        }
    }

    fn death_count(&self) -> impl std::future::Future<Output = Result<u64, IndexerError>> + Send {
        let deaths = self.deaths.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let mut count = 0u64;
                for guard in deaths.iter() {
                    guard.key().map_err(to_backend_err)?;
                    count += 1;
                }
                Ok(count)
            })
            .await
            .map_err(join_err)?
        }
    }

    fn resyncs(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<Vec<ResyncRow>, IndexerError>> + Send {
        let prefix = principal_prefix(principal_id);
        let resyncs = self.resyncs.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                resyncs
                    .prefix(prefix)
                    .map(|guard| de(&guard.value().map_err(to_backend_err)?))
                    .collect()
            })
            .await
            .map_err(join_err)?
        }
    }

    fn actions(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<Vec<Blake3Hash>, IndexerError>> + Send {
        let prefix = principal_prefix(principal_id);
        let actions = self.actions.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                actions
                    .prefix(&prefix)
                    .map(|guard| {
                        let key = guard.key().map_err(to_backend_err)?;
                        hash_of_key(&key, prefix.len(), "an action key")
                    })
                    .collect()
            })
            .await
            .map_err(join_err)?
        }
    }

    fn fork_records(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<Vec<Blake3Hash>, IndexerError>> + Send {
        let prefix = principal_prefix(principal_id);
        let forks = self.forks.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                forks
                    .prefix(&prefix)
                    .map(|guard| {
                        let key = guard.key().map_err(to_backend_err)?;
                        hash_of_key(&key, prefix.len(), "a fork key")
                    })
                    .collect()
            })
            .await
            .map_err(join_err)?
        }
    }

    fn action_count(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<u64, IndexerError>> + Send {
        let prefix = principal_prefix(principal_id);
        let actions = self.actions.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                actions.prefix(&prefix).try_fold(0u64, |n, guard| {
                    guard.key().map_err(to_backend_err)?;
                    Ok(n + 1)
                })
            })
            .await
            .map_err(join_err)?
        }
    }

    fn pin_of(
        &self,
        url: &str,
    ) -> impl std::future::Future<Output = Result<Option<PinRow>, IndexerError>> + Send {
        let key = url.as_bytes().to_vec();
        let pins = self.pins.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                pins.get(key)
                    .map_err(to_backend_err)?
                    .map(|bytes| de(&bytes))
                    .transpose()
            })
            .await
            .map_err(join_err)?
        }
    }

    fn position_of(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> impl std::future::Future<Output = Result<Option<PositionRow>, IndexerError>> + Send {
        let key = principal_prefix(principal_id);
        let positions = self.positions.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                positions
                    .get(key)
                    .map_err(to_backend_err)?
                    .map(|bytes| de(&bytes))
                    .transpose()
            })
            .await
            .map_err(join_err)?
        }
    }
}

/// The fjall keyspace handles a write needs, bundled so a write function
/// takes one argument per logical concern (db, keyspaces, commit) instead
/// of one per partition.
#[derive(Clone)]
struct Keyspaces {
    meta: Keyspace,
    tips: Keyspace,
    principals: Keyspace,
    commits: Keyspace,
    digests: Keyspace,
    public_keys: Keyspace,
    aliases: Keyspace,
    branches: Keyspace,
    deaths: Keyspace,
    resyncs: Keyspace,
    actions: Keyspace,
    forks: Keyspace,
    pins: Keyspace,
    positions: Keyspace,
}

impl FjallIndexer {
    fn keyspaces(&self) -> Keyspaces {
        Keyspaces {
            meta: self.meta.clone(),
            tips: self.tips.clone(),
            principals: self.principals.clone(),
            commits: self.commits.clone(),
            digests: self.digests.clone(),
            public_keys: self.public_keys.clone(),
            aliases: self.aliases.clone(),
            branches: self.branches.clone(),
            deaths: self.deaths.clone(),
            resyncs: self.resyncs.clone(),
            actions: self.actions.clone(),
            forks: self.forks.clone(),
            pins: self.pins.clone(),
            positions: self.positions.clone(),
        }
    }
}

impl IndexerWrite for FjallIndexer {
    fn check_commit(
        &self,
        commit: &IndexableCommit,
        _token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send {
        let commit = commit.clone();
        let ks = self.keyspaces();
        async move {
            tokio::task::spawn_blocking(move || db_check_commit(&ks, &commit))
                .await
                .map_err(join_err)?
        }
    }

    fn index_commit(
        &self,
        commit: &IndexableCommit,
        _token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send {
        let commit = commit.clone();
        let db = self.db.clone();
        let ks = self.keyspaces();
        async move {
            let _guard = self.write_lock.lock().await;
            tokio::task::spawn_blocking(move || db_index_commit(&db, &ks, &commit))
                .await
                .map_err(join_err)?
        }
    }

    fn replace_chain_from(
        &self,
        principal_id: &PrincipalGenesis,
        sequence: u64,
        commits: &[IndexableCommit],
        _token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send {
        let principal_id = principal_id.clone();
        let commits = commits.to_vec();
        let db = self.db.clone();
        let ks = self.keyspaces();
        async move {
            let _guard = self.write_lock.lock().await;
            tokio::task::spawn_blocking(move || {
                db_replace_chain_from(&db, &ks, &principal_id, sequence, &commits)
            })
            .await
            .map_err(join_err)?
        }
    }

    fn clear(
        &self,
        _token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send {
        let ks = self.keyspaces();
        async move {
            let _guard = self.write_lock.lock().await;
            tokio::task::spawn_blocking(move || {
                ks.tips.clear().map_err(to_backend_err)?;
                ks.principals.clear().map_err(to_backend_err)?;
                ks.commits.clear().map_err(to_backend_err)?;
                ks.digests.clear().map_err(to_backend_err)?;
                ks.public_keys.clear().map_err(to_backend_err)?;
                ks.aliases.clear().map_err(to_backend_err)?;
                ks.branches.clear().map_err(to_backend_err)?;
                ks.deaths.clear().map_err(to_backend_err)?;
                ks.resyncs.clear().map_err(to_backend_err)?;
                ks.actions.clear().map_err(to_backend_err)?;
                ks.forks.clear().map_err(to_backend_err)?;
                ks.pins.clear().map_err(to_backend_err)?;
                ks.positions.clear().map_err(to_backend_err)?;
                // The registry claim is derivation output too: clearing
                // the derived rows without also retracting what the
                // deriver claims to have produced would leave a stale
                // registry asserting partitions no commit has populated
                // since the clear.
                ks.meta.remove(META_KEY).map_err(to_backend_err)?;
                Ok(())
            })
            .await
            .map_err(join_err)?
        }
    }

    fn set_quarantined(
        &self,
        manifests: &[(Blake3Hash, String)],
        _token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send {
        let meta = self.meta.clone();
        let encoded = serde_json::to_vec(manifests);
        async move {
            let encoded =
                encoded.map_err(|e| IndexerError::Backend(format!("quarantine set: {e}")))?;
            let _guard = self.write_lock.lock().await;
            tokio::task::spawn_blocking(move || {
                meta.insert(QUARANTINE_KEY, encoded).map_err(to_backend_err)
            })
            .await
            .map_err(join_err)?
        }
    }

    fn quarantined(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<(Blake3Hash, String)>, IndexerError>> + Send
    {
        let meta = self.meta.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                match meta.get(QUARANTINE_KEY).map_err(to_backend_err)? {
                    None => Ok(Vec::new()),
                    Some(raw) => serde_json::from_slice(&raw).map_err(|e| {
                        IndexerError::Backend(format!("quarantine set is unreadable: {e}"))
                    }),
                }
            })
            .await
            .map_err(join_err)?
        }
    }

    fn keep_branch(
        &self,
        principal_id: &PrincipalGenesis,
        row: &BranchRow,
        _token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send {
        let key = branch_key(principal_id, row.sequence, &row.id);
        let value = ser(row);
        let branches = self.branches.clone();
        async move {
            let value = value?;
            let _guard = self.write_lock.lock().await;
            tokio::task::spawn_blocking(move || branches.insert(key, value).map_err(to_backend_err))
                .await
                .map_err(join_err)?
        }
    }

    fn drop_branch(
        &self,
        principal_id: &PrincipalGenesis,
        commit_id: &TaggedDigest,
        _token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send {
        let prefix = principal_prefix(principal_id);
        let commit_id = commit_id.clone();
        let branches = self.branches.clone();
        async move {
            let _guard = self.write_lock.lock().await;
            tokio::task::spawn_blocking(move || {
                // A commit id names one position, but the key leads with it,
                // so the rows of the principal are read for the one whose id
                // this is.
                for guard in branches.prefix(prefix) {
                    let (key, value) = guard.into_inner().map_err(to_backend_err)?;
                    if de::<BranchRow>(&value)?.id == commit_id {
                        branches.remove(key).map_err(to_backend_err)?;
                    }
                }
                Ok(())
            })
            .await
            .map_err(join_err)?
        }
    }

    fn note_death(
        &self,
        thumbprint: &coz::Thumbprint,
        cutoff: Cutoff,
        record: Blake3Hash,
        _token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send {
        let key = thumbprint.to_b64().into_bytes();
        let deaths = self.deaths.clone();
        async move {
            let _guard = self.write_lock.lock().await;
            tokio::task::spawn_blocking(move || {
                let noted = (cutoff, record);
                let standing = match deaths.get(&key).map_err(to_backend_err)? {
                    Some(bytes) => {
                        let held = de::<DeathRow>(&bytes)?;
                        earlier((Cutoff(held.cutoff), held.record), noted)
                    },
                    None => noted,
                };
                let row = DeathRow {
                    cutoff: standing.0.0,
                    record: standing.1,
                };
                deaths.insert(key, ser(&row)?).map_err(to_backend_err)
            })
            .await
            .map_err(join_err)?
        }
    }

    fn keep_resync(
        &self,
        principal_id: &PrincipalGenesis,
        row: &ResyncRow,
        _token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send {
        let key = resync_key(principal_id, &row.pr, &row.signer);
        let value = ser(row);
        let resyncs = self.resyncs.clone();
        async move {
            let value = value?;
            let _guard = self.write_lock.lock().await;
            tokio::task::spawn_blocking(move || resyncs.insert(key, value).map_err(to_backend_err))
                .await
                .map_err(join_err)?
        }
    }

    fn keep_fork_record(
        &self,
        principal_id: &PrincipalGenesis,
        record: &Blake3Hash,
        _token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send {
        let key = fork_key(principal_id, record);
        let forks = self.forks.clone();
        async move {
            let _guard = self.write_lock.lock().await;
            tokio::task::spawn_blocking(move || {
                forks.insert(key, Vec::<u8>::new()).map_err(to_backend_err)
            })
            .await
            .map_err(join_err)?
        }
    }

    fn keep_action(
        &self,
        principal_id: &PrincipalGenesis,
        manifest: &Blake3Hash,
        entries: &[(String, EntityRef)],
        _token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send {
        let key = action_key(principal_id, manifest);
        let (db, actions, digests) = (self.db.clone(), self.actions.clone(), self.digests.clone());
        let entries = entries.to_vec();
        async move {
            let _guard = self.write_lock.lock().await;
            tokio::task::spawn_blocking(move || {
                // The action's digests are held beside the manifest in one
                // batch, each merged into its holder row as a commit's are.
                let mut batch = db.batch();
                for (digest, holder) in &entries {
                    let row = holder_key(digest, holder);
                    let mut merged: Vec<EntityRef> = digests
                        .get(&row)
                        .map_err(to_backend_err)?
                        .map(|bytes| de::<EntityRef>(&bytes))
                        .transpose()?
                        .into_iter()
                        .collect();
                    merge_holder(&mut merged, holder.clone());
                    if let Some(held) = merged.pop() {
                        batch.insert(&digests, row, ser(&held)?);
                    }
                }
                batch.insert(&actions, key, Vec::<u8>::new());
                batch.commit().map_err(to_backend_err)
            })
            .await
            .map_err(join_err)?
        }
    }

    fn drop_action(
        &self,
        principal_id: &PrincipalGenesis,
        manifest: &Blake3Hash,
        entries: &[(String, EntityRef)],
        _token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send {
        let key = action_key(principal_id, manifest);
        let (db, actions, digests) = (self.db.clone(), self.actions.clone(), self.digests.clone());
        let entries = entries.to_vec();
        async move {
            let _guard = self.write_lock.lock().await;
            tokio::task::spawn_blocking(move || {
                // The manifest and the digests it alone resolved go in one
                // batch, as `keep_action` writes them.
                let mut batch = db.batch();
                for (digest, holder) in &entries {
                    batch.remove(&digests, holder_key(digest, holder));
                }
                batch.remove(&actions, key);
                batch.commit().map_err(to_backend_err)
            })
            .await
            .map_err(join_err)?
        }
    }

    fn keep_pin(
        &self,
        url: &str,
        row: &PinRow,
        _token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send {
        let key = url.as_bytes().to_vec();
        let value = ser(row);
        let (db, pins, meta) = (self.db.clone(), self.pins.clone(), self.meta.clone());
        async move {
            let value = value?;
            let _guard = self.write_lock.lock().await;
            tokio::task::spawn_blocking(move || keep_stamped(&db, &pins, &meta, key, value))
                .await
                .map_err(join_err)?
        }
    }

    fn keep_position(
        &self,
        principal_id: &PrincipalGenesis,
        row: &PositionRow,
        _token: &DeriveToken,
    ) -> impl std::future::Future<Output = Result<(), IndexerError>> + Send {
        let key = principal_prefix(principal_id);
        let value = ser(row);
        let (db, positions, meta) = (self.db.clone(), self.positions.clone(), self.meta.clone());
        async move {
            let value = value?;
            let _guard = self.write_lock.lock().await;
            tokio::task::spawn_blocking(move || keep_stamped(&db, &positions, &meta, key, value))
                .await
                .map_err(join_err)?
        }
    }
}

/// Write one row of a verifier's table with the registry claim, in one
/// atomic batch, as an indexed commit does. Without the claim a store that
/// only ever verified peers (no commit indexed) reads as unstamped when it
/// reopens, and its rows are discarded for a rebuild: correct, but a date
/// held only in a row would be lost.
fn keep_stamped(
    db: &Database,
    table: &Keyspace,
    meta: &Keyspace,
    key: Vec<u8>,
    value: Vec<u8>,
) -> Result<(), IndexerError> {
    let mut batch = db.batch();
    batch.insert(table, key, value);
    batch.insert(
        meta,
        META_KEY,
        ser(&IndexMeta {
            version: SCHEMA_VERSION,
            partitions: PARTITION_NAMES.iter().map(|s| s.to_string()).collect(),
        })?,
    );
    batch.commit().map_err(to_backend_err)
}

/// Refuse a commit whose PG alias claim would re-point an existing alias:
/// such a write names no new truth, it rewrites an old one. The only
/// exclusive claim; digests name sets of holders.
fn claims_conflict(ks: &Keyspaces, commit: &IndexableCommit) -> Result<(), IndexerError> {
    let id = commit.principal_id.to_string();
    let pid_key = id.as_bytes();
    for pr in commit.pg.iter().filter(|pr| **pr != commit.principal_id) {
        let alias = pr.to_string();
        let alias_owner = ks.aliases.get(alias.as_bytes()).map_err(to_backend_err)?;
        let names_principal = ks
            .principals
            .contains_key(alias.as_bytes())
            .map_err(to_backend_err)?;
        let other = match alias_owner {
            Some(owner) => owner.as_ref() != pid_key,
            None => names_principal,
        };
        if other {
            return Err(IndexerError::Conflict(format!(
                "PG alias {pr} already names another principal; refusing to re-point it to {}",
                commit.principal_id
            )));
        }
    }
    Ok(())
}

/// Whether `commit` is already indexed at its chain position. A different
/// commit at an indexed position is fork evidence (I2: one writer, one
/// linear chain), never a no-op.
fn position_holds_commit(
    ks: &Keyspaces,
    key: &[u8],
    commit: &IndexableCommit,
) -> Result<bool, IndexerError> {
    // A commit the index cannot hold is refused before it is compared.
    let primary = commit.primary()?;
    let Some(bytes) = ks.commits.get(key).map_err(to_backend_err)? else {
        return Ok(false);
    };
    let held = de::<CommitRow>(&bytes)?.commit;
    if primary.commit_id.to_string() == held.commit_id {
        return Ok(true);
    }
    Err(IndexerError::Consistency(format!(
        "principal {} already has commit {} at sequence {}; refusing a rival commit there",
        commit.principal_id, held.commit_id, commit.sequence
    )))
}

/// Dry run of [`db_index_commit`]'s refusal; writes nothing.
fn db_check_commit(ks: &Keyspaces, commit: &IndexableCommit) -> Result<(), IndexerError> {
    let key = commit_key(&commit.principal_id, commit.sequence);
    if position_holds_commit(ks, &key, commit)? {
        return Ok(());
    }
    claims_conflict(ks, commit)
}

/// Synchronous body of `index_commit`, run inside `spawn_blocking`.
///
/// Mirrors `MemoryIndexer`'s reference semantics (the behavioral baseline
/// the KV-index migration established): idempotent on an already-indexed
/// `(principal_id, sequence)` (an idempotent re-index by primary key,
/// which the shared conformance suite's `index_commit_idempotent` test
/// holds every backend to); tracks each principal's genesis timestamp as
/// `created`, and folds every digest variant (commit IDs, PR/SR/AR/CR,
/// per-coz blob hashes and czds) into one `digests` partition exactly as
/// `MemoryIndexer`'s single `digest_index` map does, rather than a
/// separate per-coz table, since no `Indexer` method reads per-coz
/// metadata directly. Written by [`Staged::write`].
fn db_index_commit(
    db: &Database,
    ks: &Keyspaces,
    commit: &IndexableCommit,
) -> Result<(), IndexerError> {
    let key = commit_key(&commit.principal_id, commit.sequence);
    if position_holds_commit(ks, &key, commit)? {
        return Ok(());
    }
    claims_conflict(ks, commit)?;
    let summary = summary_of(ks, &commit.principal_id)?;
    let held = summary.as_ref().map_or(0, |p| p.commit_count);
    let created = summary.map_or(commit.timestamp, |p| p.created);

    // All writes land in one atomic batch: a crash mid-`index_commit` must
    // never leave `commits` updated without `tips`/`principals` following
    // (or vice versa) -- the same guarantee `MemoryIndexer`'s single
    // lock-guarded mutation gives. The registry claim rides in the same
    // batch for the identical reason.
    let mut staged = Staged::default();
    staged.commit(ks, commit)?;
    staged.write(db, ks, commit, held + 1, created)
}

/// Synchronous body of `replace_chain_from`: withdraw what the commits at
/// `sequence` and above wrote, then stage `commits` in their place, in one
/// atomic batch.
fn db_replace_chain_from(
    db: &Database,
    ks: &Keyspaces,
    principal_id: &PrincipalGenesis,
    sequence: u64,
    commits: &[IndexableCommit],
) -> Result<(), IndexerError> {
    let summary = summary_of(ks, principal_id)?;
    let held = summary.as_ref().map_or(0, |p| p.commit_count);
    check_replacement(principal_id, sequence, held, commits)?;
    for commit in commits {
        claims_conflict(ks, commit)?;
    }
    let (Some(first), Some(last)) = (commits.first(), commits.last()) else {
        return Err(IndexerError::Consistency("no commits to index".into()));
    };
    let created = match summary {
        Some(p) if sequence > 0 => p.created,
        _ => first.timestamp,
    };

    let mut staged = Staged::default();
    let (lower, upper) = commit_key_range(principal_id, sequence, u64::MAX);
    for guard in ks.commits.range(lower..=upper) {
        let (key, value) = guard.into_inner().map_err(to_backend_err)?;
        let row: CommitRow = de(&value)?;
        for (digest, holder) in &row.entries {
            let key = holder_key(digest, holder);
            let kept = staged
                .holder(ks, &key)?
                .filter(|h| h.sequence < Some(sequence));
            staged.holders.insert(key, kept);
        }
        for pr in &row.pg {
            staged.aliases.insert(pr.to_string().into_bytes(), None);
        }
        if !row.pg.is_empty() {
            staged.aliases.insert(pg_marker_key(principal_id), None);
        }
        staged.commits.insert(key.to_vec(), None);
    }
    // A kept commit may hold a withdrawn digest too (a repeated root): the
    // holder falls back to it.
    if sequence > 0 {
        let (lower, upper) = commit_key_range(principal_id, 0, sequence - 1);
        for guard in ks.commits.range(lower..=upper) {
            let row: CommitRow = de(&guard.value().map_err(to_backend_err)?)?;
            for (digest, holder) in row.entries {
                let key = holder_key(&digest, &holder);
                if let Some(slot) = staged.holders.get_mut(&key) {
                    let mut merged: Vec<EntityRef> = slot.take().into_iter().collect();
                    merge_holder(&mut merged, holder);
                    *slot = merged.pop();
                }
            }
        }
    }
    for commit in commits {
        staged.commit(ks, commit)?;
    }
    staged.write(db, ks, last, sequence + commits.len() as u64, created)
}

/// The principal summary stored under exactly `principal_id`.
fn summary_of(
    ks: &Keyspaces,
    principal_id: &PrincipalGenesis,
) -> Result<Option<PrincipalSummary>, IndexerError> {
    ks.principals
        .get(principal_id.to_string().as_bytes())
        .map_err(to_backend_err)?
        .map(|b| de(&b))
        .transpose()
}

/// Rows a write will put (`Some`) or remove (`None`), keyed so that no
/// batch carries one key twice: a replacement withdraws and re-writes the
/// same positions, aliases and holders.
#[derive(Default)]
struct Staged {
    commits: std::collections::BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    aliases: std::collections::BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    holders: std::collections::BTreeMap<Vec<u8>, Option<EntityRef>>,
    keys: std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
}

impl Staged {
    /// The holder row `key` will hold: as staged, else as stored.
    fn holder(&self, ks: &Keyspaces, key: &[u8]) -> Result<Option<EntityRef>, IndexerError> {
        match self.holders.get(key) {
            Some(staged) => Ok(staged.clone()),
            None => ks
                .digests
                .get(key)
                .map_err(to_backend_err)?
                .map(|bytes| de::<EntityRef>(&bytes))
                .transpose(),
        }
    }

    /// Stage `commit`'s chain entry, PG aliases, digest holders and keys.
    ///
    /// Every digest names its set of holders, one key per holder, so this
    /// is O(1) in the holder count: read the holder's own entry, merge this
    /// commit's claim in (order-independently, see `merge_holder`), and
    /// stage that one entry. A digest repeated within the commit merges
    /// first.
    fn commit(&mut self, ks: &Keyspaces, commit: &IndexableCommit) -> Result<(), IndexerError> {
        let primary = commit.primary()?;
        let entries = digest_entries(commit)?;
        for (digest, holder) in &entries {
            let key = holder_key(digest, holder);
            let mut merged: Vec<EntityRef> = self.holder(ks, &key)?.into_iter().collect();
            merge_holder(&mut merged, holder.clone());
            self.holders.insert(key, merged.pop());
        }

        let id = commit.principal_id.to_string();
        let pid_key = id.as_bytes();
        // The principal's own id needs no alias.
        let pg: Vec<PrincipalGenesis> = commit
            .pg
            .iter()
            .filter(|pr| **pr != commit.principal_id)
            .cloned()
            .collect();
        for pr in &pg {
            self.aliases
                .insert(pr.to_string().into_bytes(), Some(pid_key.to_vec()));
        }
        if !commit.pg.is_empty() {
            self.aliases
                .insert(pg_marker_key(&commit.principal_id), Some(Vec::new()));
        }

        for key_info in &commit.keys {
            self.keys.insert(
                key_row(&key_info.thumbprint, &commit.principal_id),
                Vec::new(),
            );
        }

        let row = CommitRow {
            commit: CommitRef {
                commit_id: primary.commit_id.to_string(),
                sequence: commit.sequence,
                pre: commit.pre.as_ref().map(ToString::to_string),
                pr: primary.pr.to_string(),
                sr: commit.srs.first().map(ToString::to_string),
                ar: commit.ars.first().map(ToString::to_string),
                cr: primary.cr.map(ToString::to_string),
                blob_hashes: commit.blob_hashes.clone(),
                manifest: commit.manifest,
            },
            entries,
            pg,
        };
        self.commits.insert(
            commit_key(&commit.principal_id, commit.sequence),
            Some(ser(&row)?),
        );
        Ok(())
    }

    /// Write everything staged in one atomic batch, with `tip` (the
    /// principal's `commit_count`th commit) as its tip and summary.
    ///
    /// Also writes the `meta` partition's registry claim in
    /// the SAME batch, so that claim is produced
    /// by, and only by, this write-sealed derivation path -- never a value
    /// written independently of it. A write that bypasses this entirely
    /// (raw fjall access, exactly the class `IndexerWrite`'s
    /// [`DeriveToken`] seals off) can still edit `index_meta` directly, but
    /// doing so no longer matches what [`FjallIndexer::registry`] reports
    /// for a store this path produced, which is the divergence
    /// `rs/cyphr-storage/tests/rebuild_compare.rs`'s m3 mutation asserts.
    fn write(
        self,
        db: &Database,
        ks: &Keyspaces,
        tip: &IndexableCommit,
        commit_count: u64,
        created: i64,
    ) -> Result<(), IndexerError> {
        let mut batch = db.batch();
        let rows = [(&ks.commits, self.commits), (&ks.aliases, self.aliases)];
        for (keyspace, staged) in rows {
            for (key, value) in staged {
                match value {
                    Some(value) => batch.insert(keyspace, key, value),
                    None => batch.remove(keyspace, key),
                }
            }
        }
        for (key, holder) in self.holders {
            match holder {
                Some(holder) => batch.insert(&ks.digests, key, ser(&holder)?),
                None => batch.remove(&ks.digests, key),
            }
        }
        for (key, value) in self.keys {
            batch.insert(&ks.public_keys, key, value);
        }

        batch.insert(
            &ks.meta,
            META_KEY,
            ser(&IndexMeta {
                version: SCHEMA_VERSION,
                partitions: PARTITION_NAMES.iter().map(|s| s.to_string()).collect(),
            })?,
        );
        let id = tip.principal_id.to_string();
        let pid_key = id.as_bytes();
        let primary = tip.primary()?;
        let pr = primary.pr.to_string();
        batch.insert(
            &ks.tips,
            pid_key,
            ser(&TipState {
                principal_id: tip.principal_id.clone(),
                pr: pr.clone(),
                sr: tip.srs.first().map(ToString::to_string),
                ar: tip.ars.first().map(ToString::to_string),
                cr: primary.cr.map(ToString::to_string),
                commit_id: primary.commit_id.to_string(),
                commit_count,
                last_updated: tip.timestamp,
            })?,
        );
        batch.insert(
            &ks.principals,
            pid_key,
            ser(&PrincipalSummary {
                principal_id: tip.principal_id.clone(),
                pr,
                commit_count,
                created,
                last_updated: tip.timestamp,
            })?,
        );
        batch.commit().map_err(to_backend_err)
    }
}

#[cfg(test)]
mod tests;
