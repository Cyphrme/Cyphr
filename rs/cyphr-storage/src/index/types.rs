//! Domain types for the index.
//!
//! These types live at the storage boundary — they carry serialized
//! representations of protocol state (strings, blob hashes), not live
//! protocol objects. The engine (Phase 3) bridges protocol types to
//! these index-level representations.

use cyphr::PrincipalGenesis;
use cyphr::revoke::Cutoff;
use cyphr::state::TaggedDigest;

use super::IndexerError;
use crate::blob::Blake3Hash;

/// Per-Coz metadata for the canonical event log.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct IndexableCoz {
    /// BLAKE3 hash of the coz blob.
    pub blob_hash: Blake3Hash,
    /// The coz's czd in its own hash family (see `native_czd`).
    pub czd: TaggedDigest,
    /// Action type (e.g., "cyphr.me/cyphr/key/create").
    pub typ: String,
    /// Signer thumbprint.
    pub tmb: coz::Thumbprint,
    /// The signing algorithm, by name on the wire.
    #[serde(with = "alg_name")]
    pub alg: coz::Alg,
    /// Timestamp (Unix seconds).
    pub now: i64,
    /// Raw JSON pay object (for unstructured data queries).
    pub payload: Option<String>,
}

/// An algorithm as its name, the form every stored commit has it in.
mod alg_name {
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(alg: &coz::Alg, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(alg.name())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<coz::Alg, D::Error> {
        let name = String::deserialize(d)?;
        coz::Alg::from_str(&name)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown algorithm {name}")))
    }
}

/// Input to [`super::Indexer::index_commit`].
///
/// Constructed by the engine from a validated `cyphr::Commit`.
/// All digest fields are pre-serialized (base64url or tagged digest
/// strings) — the indexer stores them verbatim.
///
/// Serializable so the engine can embed a full copy of it inside a
/// durable, content-addressed commit-manifest blob (see
/// `engine::CommitManifest`) — the index-rebuild signal that keeps the
/// blob store the sole source of truth for a commit's ingest order.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct IndexableCommit {
    /// Principal genesis identifier (tagged digest string).
    pub principal_id: PrincipalGenesis,
    /// Commit ID variants, the first the primary. At least one: a commit
    /// with none is refused by every indexer.
    pub commit_ids: Vec<TaggedDigest>,
    /// Commit sequence number within this principal (0-indexed).
    pub sequence: u64,
    /// The Principal Root the commit extends; `None` for genesis.
    pub pre: Option<TaggedDigest>,
    /// Principal Root variants after this commit, the first the primary.
    /// At least one.
    pub prs: Vec<TaggedDigest>,
    /// State Root variants after this commit.
    pub srs: Vec<TaggedDigest>,
    /// Auth Root variants after this commit.
    pub ars: Vec<TaggedDigest>,
    /// Commit Root variants after this commit.
    ///
    /// Empty at genesis only (there is no CR until the first commit
    /// populates the EML log, and PR = SR until then); required from
    /// sequence 1 on.
    pub crs: Vec<TaggedDigest>,
    /// BLAKE3 hashes of individual coz blobs stored for this commit.
    pub blob_hashes: Vec<Blake3Hash>,
    /// Per-coz metadata for the event log.
    pub cozies: Vec<IndexableCoz>,
    /// Timestamp of the commit (from the commit transaction's `now` field).
    pub timestamp: i64,
    /// Public keys extracted from key-introducing transactions.
    pub keys: Vec<PublicKeyInfo>,
    /// Principal Genesis variants (each a single-variant id), set only on the
    /// commit that establishes the PG (`principal/create`): the PR held
    /// immediately BEFORE that commit, not the commit's own post-commit PR
    /// (SPEC §3.7.1). Empty on every other commit. `serde(default)` so a
    /// manifest written before this field existed still deserializes.
    #[serde(default)]
    pub pg: Vec<PrincipalGenesis>,
    /// The hash of the manifest blob that records this commit: where its
    /// grouping, signers and first-seen time are read from when needed.
    /// Set once the manifest is stored; `None` inside the manifest itself,
    /// which cannot name its own hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<Blake3Hash>,
}

/// A valid SHA-256-width tagged digest derived from `label`: the same label
/// is the same digest, a different label a different one. For fixtures that
/// need a well-formed digest and no meaning in it.
#[cfg(any(test, feature = "conformance-tests", feature = "test-utils"))]
#[must_use]
pub fn labelled_digest(label: &str) -> TaggedDigest {
    let mut bytes = vec![0u8; 32];
    blake3::Hasher::new()
        .update(label.as_bytes())
        .finalize_xof()
        .fill(&mut bytes);
    TaggedDigest::new(cyphr::state::HashAlg::Sha256, bytes)
        .expect("a 32-byte digest is a SHA-256 width")
}

#[cfg(any(test, feature = "conformance-tests", feature = "test-utils"))]
impl IndexableCommit {
    /// A well-formed commit of one principal at `sequence`, its commit id
    /// and Principal Root derived from the two labels and every other root
    /// from the PR label. Everything else is empty or zero: a test names
    /// the fields it cares about with struct update.
    #[must_use]
    pub fn for_tests(sequence: u64, id_label: &str, pr_label: &str) -> Self {
        Self {
            principal_id: PrincipalGenesis::from_digest(
                cyphr::state::HashAlg::Sha256,
                labelled_digest("principal").as_bytes().to_vec(),
            )
            .expect("a 32-byte digest is a SHA-256 width"),
            commit_ids: vec![labelled_digest(id_label)],
            sequence,
            pre: None,
            prs: vec![labelled_digest(pr_label)],
            srs: vec![labelled_digest(&format!("sr-{pr_label}"))],
            ars: vec![labelled_digest(&format!("ar-{pr_label}"))],
            crs: vec![labelled_digest(&format!("cr-{pr_label}"))],
            blob_hashes: Vec::new(),
            cozies: Vec::new(),
            timestamp: 0,
            keys: Vec::new(),
            pg: Vec::new(),
            manifest: None,
        }
    }
}

/// The digests every indexed commit must carry, borrowed from it
/// ([`IndexableCommit::primary`]).
#[derive(Debug, Clone, Copy)]
pub struct Primary<'a> {
    /// The commit id.
    pub commit_id: &'a TaggedDigest,
    /// The Principal Root after the commit.
    pub pr: &'a TaggedDigest,
    /// The Commit Root after the commit: `None` at genesis alone.
    pub cr: Option<&'a TaggedDigest>,
}

impl IndexableCommit {
    /// The first commit id, Principal Root and Commit Root.
    ///
    /// # Errors
    ///
    /// [`IndexerError::Consistency`] naming the digest the commit lacks: a
    /// commit with no commit id or PR, or a commit past genesis with no CR,
    /// is not one an index can hold, and is never stored under an empty
    /// digest.
    pub fn primary(&self) -> Result<Primary<'_>, IndexerError> {
        let lacks = |what: &str| {
            IndexerError::Consistency(format!(
                "commit {} of {} has no {what}",
                self.sequence, self.principal_id
            ))
        };
        let cr = self.crs.first();
        if cr.is_none() && self.sequence > 0 {
            return Err(lacks("commit root"));
        }
        Ok(Primary {
            commit_id: self.commit_ids.first().ok_or_else(|| lacks("commit id"))?,
            pr: self.prs.first().ok_or_else(|| lacks("principal root"))?,
            cr,
        })
    }
}

/// Public key metadata.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct PublicKeyInfo {
    /// Public key thumbprint.
    pub thumbprint: String,
    /// Cryptographic algorithm (e.g., "ED25519").
    pub algorithm: String,
    /// Base64url-encoded public key.
    pub public_key: String,
}

/// Current tip state for a principal.
///
/// Returned by [`super::Indexer::get_tip`]. Represents the latest
/// known state without replaying the full commit history.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct TipState {
    /// Principal genesis identifier.
    pub principal_id: PrincipalGenesis,
    /// Current Principal Root.
    pub pr: String,
    /// Current State Root; `None` for a Dead principal with no data.
    pub sr: Option<String>,
    /// Current Auth Root; `None` for a Dead principal (no keys).
    pub ar: Option<String>,
    /// Current Commit Root; `None` if no commit has populated the EML log
    /// yet.
    pub cr: Option<String>,
    /// Most recent Commit ID.
    pub commit_id: String,
    /// Total number of commits for this principal.
    pub commit_count: u64,
    /// Timestamp of the most recent commit.
    pub last_updated: i64,
}

/// Reference to a commit in the chain.
///
/// Returned by [`super::Indexer::get_commit_chain`]. Contains
/// enough metadata to locate and order commits without fetching
/// full blob content.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct CommitRef {
    /// Commit ID (tagged digest string).
    pub commit_id: String,
    /// Commit sequence number (0-indexed).
    pub sequence: u64,
    /// Prior PR (chain link, None for genesis).
    pub pre: Option<String>,
    /// Principal Root after this commit.
    pub pr: String,
    /// State Root after this commit (`None` if absent).
    pub sr: Option<String>,
    /// Auth Root after this commit (`None` if absent).
    pub ar: Option<String>,
    /// Commit Root after this commit (`None` if none yet).
    pub cr: Option<String>,
    /// BLAKE3 hashes of blobs belonging to this commit.
    pub blob_hashes: Vec<Blake3Hash>,
    /// The manifest blob that records the commit ([`IndexableCommit::manifest`]).
    /// `None` in an index built before it was kept; a rebuild fills it.
    #[serde(default)]
    pub manifest: Option<Blake3Hash>,
}

/// Reference to an entity resolved by digest.
///
/// Returned by [`super::Indexer::resolve_digest`]. Maps a
/// protocol-level tagged digest to a storage-level blob hash.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct EntityRef {
    /// The tagged digest string that was resolved.
    pub digest: String,
    /// BLAKE3 hash of the blob containing this entity.
    pub blob_hash: Blake3Hash,
    /// What kind of entity this digest refers to.
    pub entity_type: EntityType,
    /// The commit sequence position this digest was produced at, when known.
    ///
    /// Lets a content digest (e.g. a PR, per the spec author's #140 content-addressed
    /// resync anchor) resolve to a chain position without a second lookup
    /// table -- `None` only for an `EntityRef` written by a backend before
    /// this field existed (`#[serde(default)]` so an already-durable
    /// `digests` record deserializes instead of failing to open).
    #[serde(default)]
    pub sequence: Option<u64>,
    /// The principal whose commit produced this digest. A locator hint
    /// only (`None` in a record written before this field existed): any
    /// authorisation decision must re-verify against replayed state.
    #[serde(default)]
    pub principal_id: Option<PrincipalGenesis>,
    /// Whether this digest is a Principal Root variant (as opposed to a
    /// commit id, state, auth or commit root, or a coz digest). Lets a
    /// caller tell a PR claim from any other digest without loading
    /// history. `false` in a record written before this field existed.
    #[serde(default)]
    pub principal_root: bool,
}

/// Classification of indexed entities.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub enum EntityType {
    /// A finalized commit bundle.
    Commit = 0,
    /// An individual transaction (coz) within a commit.
    Transaction = 1,
    /// A data action entry.
    Action = 2,
}

/// Summary of a principal for listing.
///
/// Returned by [`super::Indexer::principals_after`]. Lightweight
/// overview without full state details.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct PrincipalSummary {
    /// Principal genesis identifier.
    pub principal_id: PrincipalGenesis,
    /// Current Principal Root.
    pub pr: String,
    /// Total number of commits.
    pub commit_count: u64,
    /// Timestamp of the genesis commit.
    pub created: i64,
    /// Timestamp of the most recent commit.
    pub last_updated: i64,
}

/// A rival commit this principal holds beside its chain: the fields the
/// fork rule reads of it ([`cyphr::fork::Held`]) and the blobs that are the
/// truth of it. The row is a cache of the branch manifest named by
/// `manifest` (I1): a rebuild clears and refills it.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct BranchRow {
    /// The commit's position.
    pub sequence: u64,
    /// The commit id.
    pub id: TaggedDigest,
    /// The Principal Root the commit was verified against; `None` at
    /// sequence 0.
    pub pre: Option<TaggedDigest>,
    /// The commit's own Principal Root.
    pub pr: TaggedDigest,
    /// The thumbprints that signed the commit's cozies, in coz order.
    pub signed: Vec<coz::Thumbprint>,
    /// The thumbprints of the keys the commit's own transactions
    /// introduce: what the fork rule reads to tell a key of a fork point
    /// from one added after it.
    pub introduced: Vec<coz::Thumbprint>,
    /// Whether a signer of the commit was authorized through an embedded
    /// principal (the commit's manifest holds pins).
    pub via_embedded: bool,
    /// The key that signed the closing `commit/create`: what a per-key
    /// retention quota counts.
    pub signer: coz::Thumbprint,
    /// When this engine first stored the commit (Unix seconds), if
    /// recorded.
    pub seen: i64,
    /// The commit's coz blobs, in bundle order.
    pub blobs: Vec<Blake3Hash>,
    /// The branch manifest blob that records the commit: where its
    /// grouping, keys and embedded pins are read from.
    pub manifest: Blake3Hash,
}

/// A resync proof of possession this principal holds: the Principal Root it
/// asserts and the resync record blob that is the proof (I1).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ResyncRow {
    /// The asserted tip's Principal Root.
    pub pr: TaggedDigest,
    /// The thumbprint that signed the proof.
    pub signer: coz::Thumbprint,
    /// The resync record blob.
    pub record: Blake3Hash,
}

/// What a verifier's URL is pinned to: the record of the pin, newest first
/// by `seq`. A URL that was forgotten holds a row with no `pg`: the blob
/// store has no delete, so a forgetting is a record too (I1).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct PinRow {
    /// The principal the URL answers as, `None` once the pin was forgotten.
    pub pg: Option<PrincipalGenesis>,
    /// How many pin records the URL has had, this one included, from 1.
    pub seq: u64,
    /// The pin record blob.
    pub record: Blake3Hash,
}

/// How far a verifier verified a principal's chain: the position record
/// that is its truth (I1), with the date of the newest statement accepted,
/// which only the row holds beyond the record.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct PositionRow {
    /// How many position records the principal has had, this one included,
    /// from 1: the order a rebuild takes the newest record by.
    pub seq: u64,
    /// The commits verified.
    pub height: u64,
    /// The Principal Root after commit `height - 1`, one digest per
    /// variant it holds.
    pub tip: Vec<TaggedDigest>,
    /// The newest statement `now` accepted: at least the record's own.
    pub latest_now: i64,
    /// The position record blob.
    pub record: Blake3Hash,
}

/// A key's death: the cutoff from which it is dead and the hash of the
/// record that proves it.
pub type Death = (Cutoff, Blake3Hash);
