//! # Record formats
//!
//! The byte formats the engine writes into the blob store beside the wire
//! blobs: manifests of commits, branches and action bundles, and the revoke
//! and resync records. Formats only: no state lives here.
//!
//! Each format is its own keyspace behind a prefix; the prefixes extend
//! [`ENGINE_BLOB_NAMESPACE`], so a blob that begins with it and matches no
//! known prefix is a record this build cannot read.

use cyphr::replay::{CommitBundle, CommitWire, WireBundle};
use cyphr::state::TaggedDigest;

use super::{EngineError, QuarantineReason, StorageEngine};
use crate::KeyEntry;
use crate::blob::{Blake3Hash, BlobStore};
use crate::index::{IndexableCommit, Indexer, IndexerWrite};
/// The `kind` member every manifest carries, stored as the string each
/// variant renames to. Since manifests moved behind their record prefixes
/// it no longer separates them from wire blobs; it survives as the shape
/// of a manifest-shaped wire blob, which a rebuild quarantines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ManifestKind {
    /// A chain commit's [`CommitManifest`].
    #[serde(rename = "cyphr-storage/commit-manifest/v2")]
    Commit,
    /// A [`CommitManifest`] that records a retained branch instead of a
    /// chain commit.
    #[serde(rename = "cyphr-storage/branch-manifest/v2")]
    Branch,
    /// An [`ActionManifest`].
    #[serde(rename = "cyphr-storage/action-manifest/v2")]
    Action,
}

impl ManifestKind {
    /// The string the kind is stored as.
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Commit => "cyphr-storage/commit-manifest/v2",
            Self::Branch => "cyphr-storage/branch-manifest/v2",
            Self::Action => "cyphr-storage/action-manifest/v2",
        }
    }
}

/// Marks a blob as a [`CommitManifest`]: every stored manifest is these
/// bytes followed by its JSON.
///
/// This is the manifest keyspace inside the shared blob store. A wire blob
/// can never carry it: [`cyphr::replay::StoredCoz::to_wire`] re-serializes every submitted coz
/// itself, so a stored wire blob is always a JSON object and begins with
/// `{`, while the leading NUL here is not valid at the start of any JSON
/// document. Separation therefore rests on the engine's own serializer,
/// never on inspecting caller bytes for a marker (an escaped member name
/// such as `"\u006bind"` would defeat any such inspection). Chosen over a
/// second backend keyspace because `BlobStore` has out-of-tree
/// implementors; a backend keyspace is the stronger form if that trait is
/// ever widened.
pub const COMMIT_MANIFEST_PREFIX: &[u8] = b"\0cyphr-storage/commit-manifest/v2\0";

/// A durable, content-addressed record of one [`ingest_commit`](StorageEngine::ingest_commit)
/// call's fully-resolved [`IndexableCommit`] — written to the blob store
/// (never only to the index) so a commit's intra-commit transaction order
/// and derived state digests survive independently of the index.
///
/// This is the signal that lets an index rebuild ([`StorageEngine::rebuild_index_from_manifests`])
/// re-derive a commit directly, without the permutation search
/// that reconstructing same-timestamp mutation order would need. Per root `AGENTS.md` invariant I1,
/// the manifest is itself blob-store content, not a new index-only source of truth.
///
/// Stored as [`COMMIT_MANIFEST_PREFIX`] followed by this struct's JSON.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct CommitManifest {
    pub kind: ManifestKind,
    pub commit: IndexableCommit,
    /// How the commit's blobs group into its bundle; required, so a
    /// manifest written before grouping was recorded is malformed rather
    /// than read as one transaction per coz.
    pub shape: Shape,
    /// When this engine first stored the commit (Unix seconds, at least 1;
    /// SPEC 15.9, "I saw this at x time"), so a rebuild serves the time
    /// the commit was seen, not the time of the rebuild. Required: a
    /// manifest without it is malformed, never read as seen at the epoch.
    pub seen: i64,
    /// The embedded principals the commit's signers were authorized
    /// through, each with the state of it this engine held at admission:
    /// this node's own statement of what it authenticated against (SPEC
    /// 10.7, 6.2). A replay judges the commit against that state, never a
    /// later one, so a rebuild reaches what the admission reached (I1).
    /// Absent in a manifest of a commit no embedded principal signed. A
    /// manifest of an earlier version is not read: the pin of one hop is
    /// not the pin of the principals below it, so it is quarantined as
    /// unsupported rather than judged without them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub embedded: Vec<EmbeddedPin>,
}

/// An embedded principal B at the state an admitted commit of A was
/// judged against: `member` is the digest in A's Key Tree (B's PG or a PR
/// it held), `b` the PR B had at admission, tagged `ALG:digest`. `via` are
/// the members of B the signer was authorized through in turn, each at the
/// state it had at admission, so a key of C is judged by C as it stood and
/// not by whatever B pinned of C once.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EmbeddedPin {
    pub member: TaggedDigest,
    pub b: TaggedDigest,
    pub via: Vec<EmbeddedPin>,
}

/// How a commit's blobs (`IndexableCommit::blob_hashes`, in bundle order)
/// group into its bundle: the first `actions` are its data actions, then
/// each entry of `txs` is the coz count of one transaction (SPEC 4.6.2).
/// The bundle's order is retained at ingest, never recovered (root U1).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Shape {
    pub actions: usize,
    pub txs: Vec<usize>,
}

impl Shape {
    pub(super) fn of(bundle: &CommitBundle) -> Self {
        Self {
            actions: 0,
            txs: bundle.txs().iter().map(Vec::len).collect(),
        }
    }

    /// How many blobs the shape groups.
    pub(super) fn len(&self) -> usize {
        self.actions + self.txs.iter().sum::<usize>()
    }

    /// `blobs` grouped by this shape and read back as the commit they
    /// were stored as, with `keys`. A shape that groups data actions is a
    /// rider from before the engine refused them: it is no commit.
    pub(super) fn commit(
        &self,
        mut blobs: Vec<Vec<u8>>,
        keys: Vec<KeyEntry>,
    ) -> Result<CommitWire, ShapeFault> {
        if blobs.len() != self.len() {
            return Err(ShapeFault::Count);
        }
        let rest = blobs.split_off(self.actions);
        let mut rest = rest.into_iter();
        let txs = self
            .txs
            .iter()
            .map(|&n| rest.by_ref().take(n).collect())
            .collect();
        CommitWire::try_from(WireBundle {
            actions: blobs,
            txs,
            keys,
        })
        .map_err(|e| ShapeFault::Decode(e.to_string()))
    }
}

/// Why stored blobs do not read back as the commit their shape groups.
#[derive(Debug, thiserror::Error)]
pub(super) enum ShapeFault {
    /// The shape groups a different number of blobs.
    #[error("its shape groups a different number of blobs")]
    Count,
    /// The grouped blobs are no commit.
    #[error("{0}")]
    Decode(String),
}

/// Marks a blob as a retained-branch manifest: these bytes followed by a
/// [`CommitManifest`]'s JSON whose `kind` is [`ManifestKind::Branch`].
///
/// A keyspace distinct from [`COMMIT_MANIFEST_PREFIX`] is the whole
/// mechanism: [`StorageEngine::rebuild_index_with_report`] indexes exactly
/// the blobs behind the commit prefix, so a branch can never be chosen as
/// (or flip) a principal's canonical chain whatever order manifest hashes
/// sort in. Branches are read back into the engine's branch table by the
/// same scan, never into the [`Indexer`].
pub const BRANCH_MANIFEST_PREFIX: &[u8] = b"\0cyphr-storage/branch-manifest/v2\0";

/// The leading bytes of every blob the engine itself writes (each prefix
/// above extends it). A wire coz is JSON and never starts with NUL, so a
/// blob that starts with this but matches no known prefix is the engine's
/// own record in a version this build cannot read.
pub(super) const ENGINE_BLOB_NAMESPACE: &[u8] = b"\0cyphr-storage/";

/// Marks a blob as a revoke record: these bytes followed by the JSON of a
/// [`RevokeRecord`]. A keyspace of its own, as [`COMMIT_MANIFEST_PREFIX`]
/// is. A rebuild re-verifies the revoke it carries rather than trusting it.
pub const REVOKE_RECORD_PREFIX: &[u8] = b"\0cyphr-storage/revoke-record/v2\0";

/// The first revoke record version, the bare envelope with no receipt
/// time; a rebuild quarantines one rather than guess its cutoff.
pub(super) const REVOKE_RECORD_V1_PREFIX: &[u8] = b"\0cyphr-storage/revoke-record/v1\0";

/// A naked revoke this node accepted, and when: the record of a key's
/// death (SPEC 6.4).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RevokeRecord {
    /// This node's Witness Receipt Timestamp of the revoke, Unix seconds:
    /// the key's cutoff (SPEC 14.12). The node's own statement in its own
    /// store, not something the revoke's signature proves.
    pub wrt: i64,
    /// The verified revoke's canonical `{pay, sig, keys}` envelope
    /// ([`cyphr::revoke::VerifiedRevoke::evidence`]).
    pub evidence: Box<serde_json::value::RawValue>,
}

/// Marks a blob as a resync record: these bytes followed by the JSON of a
/// [`ResyncRecord`]. A keyspace of its own, as [`REVOKE_RECORD_PREFIX`] is,
/// so a PoP is never read as a commit and a rebuild finds exactly these.
pub const RESYNC_RECORD_PREFIX: &[u8] = b"\0cyphr-storage/resync-record/v1\0";

/// A resync PoP this engine accepted (SPEC 13, 15.8 item 2): the one
/// record per asserted tip. The blob is the record (I1): the in-memory set
/// of asserted PRs is rebuilt from these.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ResyncRecord {
    /// The canonical id of the principal whose tip the PoP asserts.
    #[serde(rename = "principal_id")]
    pub pg: cyphr::PrincipalGenesis,
    /// The asserted tip's PR: the coz's `id`.
    pub tip: TaggedDigest,
    /// The verified proof's canonical `{pay, sig}` coz
    /// ([`cyphr::resync::VerifiedResync::evidence`]).
    pub evidence: Box<serde_json::value::RawValue>,
    /// The signer's key as the asserted state holds it, so a rebuild can
    /// re-check the signature without replaying to the tip.
    pub key: KeyEntry,
}

/// Why a stored resync record no longer checks out on rebuild.
#[derive(Debug, thiserror::Error)]
pub(super) enum ResyncCheckError {
    /// The signer's key as the record holds it is unreadable.
    #[error("the record's key is unreadable: {0}")]
    Key(#[from] cyphr::replay::WireError),
    /// The proof does not verify against that key.
    #[error("the proof does not verify: {0}")]
    Proof(#[from] cyphr::resync::ResyncFailure),
    /// The record's tip is not the proof's id.
    #[error("the record's tip is not the proof's id")]
    TipMismatch,
}

impl ResyncRecord {
    /// The signature check a rebuild repeats. That the signer was active
    /// at the tip was checked on acceptance; like a retained branch's
    /// manifest, the record is not replayed on rebuild.
    pub(super) fn check(&self) -> Result<(), ResyncCheckError> {
        let key = self.key.to_key()?;
        let resync = cyphr::resync::parse_resync(self.evidence.get().as_bytes())?.verify(&key)?;
        if *resync.id() != self.tip {
            return Err(ResyncCheckError::TipMismatch);
        }
        Ok(())
    }
}

/// Marks a blob as a pin record: these bytes followed by the JSON of a
/// [`PinRecord`]. A keyspace of its own, as [`REVOKE_RECORD_PREFIX`] is.
pub const PIN_RECORD_PREFIX: &[u8] = b"\0cyphr-storage/pin-record/v1\0";

/// What a verifier URL was pinned to, at one point: the record of the
/// pin (I1). The URL is the node's own observation, as a revoke's receipt
/// time is: the signed statement names no URL, so the binding cannot
/// follow from it. A forgetting is a record with no `pg`, since the blob
/// store has no delete.
///
/// Stored as `{url, seq, pg, evidence}`, a forgetting with a `null` `pg`
/// and an empty `evidence`: the shape [`PinWire`] keeps, so a record keeps
/// reading as written.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "PinWire", into = "PinWire")]
pub struct PinRecord {
    /// The URL, as the verifier was configured with it.
    pub url: String,
    /// How many pin records the URL has had, this one included, from 1: a
    /// rebuild takes the greatest.
    pub seq: u64,
    /// What the URL was pinned to, or that it was forgotten.
    pub pin: Pin,
}

/// What a pin record states of its URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pin {
    /// The URL answered as `pg`.
    Pinned {
        /// The principal the URL answered as.
        pg: cyphr::PrincipalGenesis,
        /// The verified statement the pin rests on, as received,
        /// base64url.
        evidence: String,
    },
    /// The URL was forgotten.
    Unpinned,
}

/// The stored bytes of a [`PinRecord`]: a forgetting is no `pg` and no
/// evidence, which the record type cannot say any other way.
#[derive(serde::Serialize, serde::Deserialize)]
struct PinWire {
    url: String,
    seq: u64,
    pg: Option<cyphr::PrincipalGenesis>,
    evidence: String,
}

impl From<PinRecord> for PinWire {
    fn from(record: PinRecord) -> Self {
        let (pg, evidence) = match record.pin {
            Pin::Pinned { pg, evidence } => (Some(pg), evidence),
            Pin::Unpinned => (None, String::new()),
        };
        Self {
            url: record.url,
            seq: record.seq,
            pg,
            evidence,
        }
    }
}

impl TryFrom<PinWire> for PinRecord {
    type Error = &'static str;

    fn try_from(wire: PinWire) -> Result<Self, Self::Error> {
        let pin = match (wire.pg, wire.evidence) {
            (Some(pg), evidence) => Pin::Pinned { pg, evidence },
            (None, evidence) if evidence.is_empty() => Pin::Unpinned,
            (None, _) => return Err("a forgotten pin carries evidence"),
        };
        Ok(Self {
            url: wire.url,
            seq: wire.seq,
            pin,
        })
    }
}

/// Marks a blob as a position record: these bytes followed by the JSON of
/// a [`PositionRecord`].
pub const POSITION_RECORD_PREFIX: &[u8] = b"\0cyphr-storage/position-record/v1\0";

/// How far a verifier verified a principal's chain, at one point: the
/// record of the position (I1). Height and tip are what the verifier
/// computed by replaying the peer's chain, so they are the node's own
/// observation, not something a rebuild re-verifies. Written only when
/// the height or the tip changes; the date of a statement that moves
/// neither is a row value alone, since blobs are never deleted and a
/// record per statement would grow the store for ever.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct PositionRecord {
    /// The principal whose chain was verified.
    pub pg: cyphr::PrincipalGenesis,
    /// How many position records the principal has had, this one included,
    /// from 1: a rebuild takes the greatest, since a verifier's heights
    /// are not promised to only rise.
    pub seq: u64,
    /// The commits verified.
    pub height: u64,
    /// The Principal Root after commit `height - 1`, one digest per variant.
    pub tip: Vec<TaggedDigest>,
    /// The newest statement `now` accepted when this record was written: a
    /// lower bound of the row's after a rebuild, which is safe.
    pub latest_now: i64,
    /// The verified statement the move rests on, as received, base64url;
    /// empty when the replayed chain alone did.
    pub evidence: String,
}

/// Marks a blob as the record of a spent invite: these bytes followed by
/// the SHA-256 of the invite's token, raw. The record is a function of the
/// token hash alone, so its blob address is too: whether an invite is
/// spent is whether that blob is held, and no index names it.
pub const SPENT_INVITE_PREFIX: &[u8] = b"\0cyphr-storage/spent-invite/v1\0";

/// The bytes of the record that `token_hash` is spent.
pub(super) fn spent_invite_record(token_hash: &[u8; 32]) -> Vec<u8> {
    [SPENT_INVITE_PREFIX, token_hash].concat()
}

/// Marks a blob as the record of a spent login challenge: these bytes
/// followed by the challenge's nonce, as the server signed it. As with a
/// spent invite, the address is a function of the nonce alone, so whether a
/// challenge is spent is whether that blob is held.
pub const SPENT_CHALLENGE_PREFIX: &[u8] = b"\0cyphr-storage/spent-challenge/v1\0";

/// The bytes of the record that the challenge with `nonce` is spent.
pub(super) fn spent_challenge_record(nonce: &str) -> Vec<u8> {
    [SPENT_CHALLENGE_PREFIX, nonce.as_bytes()].concat()
}

/// Marks a blob as a fork-evidence record: these bytes followed by the
/// JSON of a [`ForkRecord`]. A keyspace of its own, as [`PIN_RECORD_PREFIX`]
/// is.
pub const FORK_RECORD_PREFIX: &[u8] = b"\0cyphr-storage/fork-record/v1\0";

/// One thing a verifier kept about a principal's fork: the record of it
/// (I1). A record is a function of its content, so noting the same thing
/// again writes nothing new.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ForkRecord {
    /// The principal the fork is of.
    pub pg: cyphr::PrincipalGenesis,
    /// What was kept.
    pub entry: ForkEntry,
}

/// What a [`ForkRecord`] keeps.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForkEntry {
    /// One evidence item exactly as the verifier received it, base64url.
    /// The engine does not read it: the verifier that kept it verifies it
    /// again each time it reads it back, and a rebuild brings it back as
    /// it was.
    Item(String),
    /// The verifier could not keep every commit it was shown for the
    /// principal, so a fork may stand that it cannot see.
    Overflow,
}

/// Marks a blob as an [`ActionManifest`]: these bytes followed by its
/// JSON. A keyspace of its own, separated from wire blobs as
/// [`COMMIT_MANIFEST_PREFIX`] is, so a rebuild never reads one as a commit.
pub const ACTION_MANIFEST_PREFIX: &[u8] = b"\0cyphr-storage/action-manifest/v2\0";

/// The durable record of one accepted action-only bundle: its data
/// actions are recorded in DT, not chained (SPEC 4.8.1), so they form no
/// commit and hold no chain position. Every replay records them once the
/// commits are in, each judged at its own `now` (SPEC 6.5).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ActionManifest {
    pub kind: ManifestKind,
    #[serde(rename = "principal_id")]
    pub pg: cyphr::PrincipalGenesis,
    pub blob_hashes: Vec<Blake3Hash>,
    /// As on [`CommitManifest`]: the embedded principals the actions were
    /// judged through, absent (and the manifest byte-identical to one
    /// written before this field) when none was.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub embedded: Vec<EmbeddedPin>,
}

/// One kind of record the engine writes into the blob store beside the wire
/// blobs, each behind its own prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecordKind {
    /// A chain commit's manifest ([`CommitManifest`]).
    CommitManifest,
    /// A retained rival's manifest ([`CommitManifest`] of the branch kind).
    BranchManifest,
    /// An accepted action-only bundle's manifest ([`ActionManifest`]).
    ActionManifest,
    /// A naked revoke ([`RevokeRecord`]).
    Revoke,
    /// A resync proof of possession ([`ResyncRecord`]).
    Resync,
    /// What a verifier URL was pinned to ([`PinRecord`]).
    Pin,
    /// How far a verifier verified a principal's chain ([`PositionRecord`]).
    Position,
    /// What a verifier kept of a principal's fork ([`ForkRecord`]).
    Fork,
}

impl RecordKind {
    /// Every kind, in a fixed order.
    pub const ALL: [Self; 8] = [
        Self::CommitManifest,
        Self::BranchManifest,
        Self::ActionManifest,
        Self::Revoke,
        Self::Resync,
        Self::Pin,
        Self::Position,
        Self::Fork,
    ];

    /// The bytes every blob of this kind begins with.
    pub fn prefix(self) -> &'static [u8] {
        match self {
            Self::CommitManifest => COMMIT_MANIFEST_PREFIX,
            Self::BranchManifest => BRANCH_MANIFEST_PREFIX,
            Self::ActionManifest => ACTION_MANIFEST_PREFIX,
            Self::Revoke => REVOKE_RECORD_PREFIX,
            Self::Resync => RESYNC_RECORD_PREFIX,
            Self::Pin => PIN_RECORD_PREFIX,
            Self::Position => POSITION_RECORD_PREFIX,
            Self::Fork => FORK_RECORD_PREFIX,
        }
    }

    /// The kind `blob` is, by its prefix; `None` for a blob that is none
    /// of them (a wire blob, or a record of a version this build does not
    /// know).
    pub fn of(blob: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|k| blob.starts_with(k.prefix()))
    }
}

/// A record of any kind, decoded.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Record {
    /// See [`RecordKind::CommitManifest`].
    CommitManifest(CommitManifest),
    /// See [`RecordKind::BranchManifest`].
    BranchManifest(CommitManifest),
    /// See [`RecordKind::ActionManifest`].
    ActionManifest(ActionManifest),
    /// See [`RecordKind::Revoke`].
    Revoke(RevokeRecord),
    /// See [`RecordKind::Resync`].
    Resync(ResyncRecord),
    /// See [`RecordKind::Pin`].
    Pin(PinRecord),
    /// See [`RecordKind::Position`].
    Position(PositionRecord),
    /// See [`RecordKind::Fork`].
    Fork(ForkRecord),
}

impl Record {
    /// The kind this record is.
    pub fn kind(&self) -> RecordKind {
        match self {
            Self::CommitManifest(_) => RecordKind::CommitManifest,
            Self::BranchManifest(_) => RecordKind::BranchManifest,
            Self::ActionManifest(_) => RecordKind::ActionManifest,
            Self::Revoke(_) => RecordKind::Revoke,
            Self::Resync(_) => RecordKind::Resync,
            Self::Pin(_) => RecordKind::Pin,
            Self::Position(_) => RecordKind::Position,
            Self::Fork(_) => RecordKind::Fork,
        }
    }
}

/// The one decode of every kind: `blob`'s prefix must be `kind`'s, and
/// what follows its JSON of `T`.
///
/// # Errors
///
/// [`EngineError::MalformedBlob`] for a blob of another kind, or whose JSON
/// is not a `T`.
pub(super) fn decode_as<T: serde::de::DeserializeOwned>(
    kind: RecordKind,
    blob: &[u8],
) -> Result<T, EngineError> {
    let json = blob
        .strip_prefix(kind.prefix())
        .ok_or_else(|| EngineError::MalformedBlob(format!("the blob is not a {kind:?} record")))?;
    serde_json::from_slice(json)
        .map_err(|e| EngineError::MalformedBlob(format!("{kind:?} record: {e}")))
}

/// The one encode of every kind: `kind`'s prefix, then `value`'s JSON.
///
/// # Errors
///
/// [`EngineError::MalformedBlob`] when `value` does not serialize.
pub(super) fn encode_as<T: serde::Serialize>(
    kind: RecordKind,
    value: &T,
) -> Result<Vec<u8>, EngineError> {
    let mut bytes = kind.prefix().to_vec();
    serde_json::to_writer(&mut bytes, value)
        .map_err(|e| EngineError::MalformedBlob(format!("{kind:?} record serialize: {e}")))?;
    Ok(bytes)
}

/// Decode `blob` as a record of `kind`.
///
/// # Errors
///
/// [`EngineError::MalformedBlob`] for a blob of another kind (every other
/// kind's decoder refuses it) or one that does not parse.
pub fn decode_record(kind: RecordKind, blob: &[u8]) -> Result<Record, EngineError> {
    Ok(match kind {
        RecordKind::CommitManifest => Record::CommitManifest(decode_as(kind, blob)?),
        RecordKind::BranchManifest => Record::BranchManifest(decode_as(kind, blob)?),
        RecordKind::ActionManifest => Record::ActionManifest(decode_as(kind, blob)?),
        RecordKind::Revoke => Record::Revoke(decode_as(kind, blob)?),
        RecordKind::Resync => Record::Resync(decode_as(kind, blob)?),
        RecordKind::Pin => Record::Pin(decode_as(kind, blob)?),
        RecordKind::Position => Record::Position(decode_as(kind, blob)?),
        RecordKind::Fork => Record::Fork(decode_as(kind, blob)?),
    })
}

/// The stored form of `record`: decoding it as its kind gives the record
/// back.
///
/// # Errors
///
/// [`EngineError::MalformedBlob`] when the record does not serialize.
pub fn encode_record(record: &Record) -> Result<Vec<u8>, EngineError> {
    let kind = record.kind();
    match record {
        Record::CommitManifest(r) | Record::BranchManifest(r) => encode_as(kind, r),
        Record::ActionManifest(r) => encode_as(kind, r),
        Record::Revoke(r) => encode_as(kind, r),
        Record::Resync(r) => encode_as(kind, r),
        Record::Pin(r) => encode_as(kind, r),
        Record::Position(r) => encode_as(kind, r),
        Record::Fork(r) => encode_as(kind, r),
    }
}

/// Whether `data` parses as a manifest's shape outside the manifest
/// keyspace. Parsed, not searched: JSON lets any member name be spelled
/// with escapes.
pub(super) fn is_manifest_shaped(data: &[u8]) -> bool {
    /// A kind and a commit, whatever else the blob carries.
    #[derive(serde::Deserialize)]
    struct Shaped {
        kind: ManifestKind,
        #[serde(rename = "commit")]
        _commit: IndexableCommit,
    }
    serde_json::from_slice::<Shaped>(data).is_ok_and(|m| m.kind == ManifestKind::Commit)
}

impl<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage> StorageEngine<B, I, S> {
    /// Whether a manifest's commit names blobs the store holds: the index
    /// is a cache of the blobs (I1), so a manifest field the blobs do not
    /// support must not reach it. `Ok(Err(reason))` is a manifest to
    /// quarantine; `Err` is a backend failure.
    pub(super) async fn check_manifest_supported(
        &self,
        manifest_hash: &Blake3Hash,
        manifest: &CommitManifest,
    ) -> Result<Result<(), QuarantineReason>, EngineError> {
        let commit = &manifest.commit;
        if let Err(why) = commit.primary() {
            return Ok(Err(QuarantineReason::Malformed(format!(
                "commit manifest {manifest_hash}: {why}"
            ))));
        }
        if manifest.shape.len() != commit.blob_hashes.len() {
            return Ok(Err(QuarantineReason::Malformed(format!(
                "commit manifest {manifest_hash}: its shape groups a different number of blobs"
            ))));
        }
        if commit.blob_hashes.is_empty()
            || commit.cozies.len() != commit.blob_hashes.len()
            || commit
                .cozies
                .iter()
                .zip(&commit.blob_hashes)
                .any(|(coz, hash)| coz.blob_hash != *hash)
        {
            return Ok(Err(QuarantineReason::Malformed(format!(
                "commit manifest {manifest_hash}: cozies and blob hashes disagree"
            ))));
        }
        for hash in &commit.blob_hashes {
            if !self.blob_store.exists(hash).await? {
                return Ok(Err(QuarantineReason::Unsupported(format!(
                    "commit manifest {manifest_hash} names blob {hash}, which is not stored"
                ))));
            }
        }
        Ok(Ok(()))
    }
}
