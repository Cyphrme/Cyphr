//! # Read path
//!
//! Serving what the engine holds: tips, patches, entities and derived
//! roots, and the replay of a stored principal that every read and write
//! stands on.

use std::collections::HashMap;
use std::sync::Arc;

use cyphr::PrincipalGenesis;
use cyphr::fork::ForkPoint;
use cyphr::replay::{CommitBundle, CommitWire, WireBundle};
use cyphr::state::{StateDigest, TaggedDigest};

use super::branches::{PatchBranch, Retained};
use super::canonical::{action_index_entries, disclosed_genesis, no_disclosed_genesis};
use super::error::EngineError;
use super::kept::{AtTip, Counter};
use super::locks::LockKey;
use super::records::{ActionManifest, CommitManifest, EmbeddedPin, RecordKind, Shape, decode_as};
use super::{StorageEngine, key_entries, multihash_all, multihash_opt};
use crate::KeyEntry;
use crate::blob::{Blake3Hash, BlobStore};
use crate::index::{CommitRef, DeriveToken, IndexableCommit, Indexer, IndexerWrite, TipState};

/// What a digest names among the principals this engine holds
/// ([`StorageEngine::locate_principal`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Located {
    /// Exactly one principal.
    One(PrincipalGenesis),
    /// No principal held.
    None,
    /// Several principals held a principal root of this digest: no one tip.
    Several,
}

/// A commit's metadata paired with its bundle.
///
/// The bundle's cozies, in bundle order ([`WireBundle::cozies`]), are the
/// blobs `commit.blob_hashes` names, in order.
#[derive(Debug, Clone)]
pub struct StoredEntry {
    /// Commit metadata from the index.
    pub commit: CommitRef,
    /// The commit's bundle, grouped by transaction as it was accepted.
    pub bundle: CommitWire,
}

/// Response from [`StorageEngine::get_patch`].
#[derive(Debug, Clone)]
pub struct PatchResponse {
    /// Principal genesis identifier.
    pub pg: cyphr::PrincipalGenesis,
    /// Ordered commit entries with their blob contents.
    pub entries: Vec<StoredEntry>,
    /// The chain position the range starts at: the position just after the
    /// resync anchor, whichever algorithm spelled it; `None` for a full
    /// chain. An empty range with `from == tip.commit_count` is caught up.
    pub from: Option<u64>,
    /// Every action-only bundle the principal holds, by its earliest
    /// `now` (SPEC 4.8.1): actions hold no chain position, so a range
    /// bounds the commits only.
    pub actions: Vec<PatchActions>,
    /// In Error, for [`StorageEngine::get_served_patch`]: the fork point and
    /// each branch from it; `entries` then end below the fork point.
    /// `None` while Active, and always for `get_patch`.
    pub fork: Option<PatchFork>,
}

/// An Error principal's patch beyond the common chain: the branches from
/// the fork point, exactly one of them the canonical one.
#[derive(Debug, Clone)]
pub struct PatchFork {
    /// Where the branches part.
    pub fork_point: ForkPoint,
    /// The branch the engine's index serves.
    pub canonical: PatchBranch,
    /// The other branches, ordered by head commit id.
    pub others: Vec<PatchBranch>,
}

impl PatchFork {
    /// The fork of `branches` parting at `fork_point`.
    ///
    /// # Errors
    ///
    /// [`EngineError::Storage`] unless exactly one branch is canonical.
    pub(super) fn new(
        fork_point: ForkPoint,
        mut branches: Vec<PatchBranch>,
    ) -> Result<Self, EngineError> {
        let mut marked = branches
            .iter()
            .enumerate()
            .filter(|(_, b)| b.canonical)
            .map(|(at, _)| at);
        let at = marked.next();
        let only_one = marked.next().is_none();
        match at {
            Some(at) if only_one => Ok(Self {
                fork_point,
                canonical: branches.remove(at),
                others: branches,
            }),
            _ => Err(EngineError::Storage(
                "an Error principal's branches do not hold exactly one canonical".into(),
            )),
        }
    }

    /// Every branch, ordered by head commit id.
    #[must_use]
    pub fn into_branches(self) -> Vec<PatchBranch> {
        let mut all = self.others;
        all.push(self.canonical);
        all.sort_by(|a, b| a.head.cmp(&b.head));
        all
    }
}

/// One accepted action-only bundle (SPEC 4.8.1): its actions are recorded
/// in DT, not chained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchActions {
    /// The action cozies' raw blobs.
    pub blobs: Vec<Vec<u8>>,
}

/// Post-commit roots re-derived directly from the authoritative blob store.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DerivedRoots {
    pub pr: TaggedDigest,
    /// `None` for a Dead principal with no data.
    pub sr: Option<TaggedDigest>,
    /// `None` for a Dead principal.
    pub ar: Option<TaggedDigest>,
    /// `None` while no commit has populated the EML log.
    pub cr: Option<TaggedDigest>,
}

/// Stored commits of one principal, replayable: each commit's entry and
/// the embedded principals it was admitted through, by position.
#[derive(Default)]
pub(super) struct StoredChain {
    pub(super) entries: Vec<crate::CommitEntry>,
    pub(super) pins: Vec<Vec<EmbeddedPin>>,
    /// Each commit's PR, the first (primary) spelling.
    pub(super) prs: Vec<TaggedDigest>,
}

/// A commit B holds, canonical or retained: what walking a PR's ancestry by
/// `pre` needs to know before loading it.
pub(super) struct HeldCommit<'m> {
    pub(super) sequence: u64,
    pub(super) pr: TaggedDigest,
    pub(super) pre: Option<TaggedDigest>,
    pub(super) origin: HeldOrigin<'m>,
}

pub(super) enum HeldOrigin<'m> {
    Canonical(Box<crate::index::CommitRef>),
    Retained(Box<Retained>),
    Manifest(&'m CommitManifest),
}

/// Where the principals a commit was admitted through are read from: the
/// engine's index, or, when rebuilding the index, the manifests being
/// replayed (the index is not built yet). It also holds the memo of one
/// call: each embedded principal's chain replayed once, forward, however
/// many states of it the call pins. A fold of held blobs dropped with the
/// call, never a cache that outlives it.
pub(super) struct PinSource<'m> {
    /// The canonical manifests and the rest (displaced and retained).
    pub(super) manifests: Option<ManifestLists<'m>>,
    pub(super) memo: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<Option<ChainMemo>>>>>,
}

pub(super) type ManifestLists<'m> = (
    &'m [(Blake3Hash, CommitManifest)],
    &'m [(Blake3Hash, CommitManifest)],
);

/// An embedded principal's chain replayed as far as the call needed, with
/// the state at each PR passed.
pub(super) struct ChainMemo {
    pub(super) chain: StoredChain,
    pub(super) principal: cyphr::Principal<cyphr::eml::MemoryStorage>,
    pub(super) next: usize,
    pub(super) at: HashMap<String, cyphr::PrincipalState>,
}

impl<'m> PinSource<'m> {
    pub(super) fn stored() -> Self {
        Self {
            manifests: None,
            memo: std::sync::Mutex::default(),
        }
    }

    pub(super) fn manifests(
        canonical: &'m [(Blake3Hash, CommitManifest)],
        rest: &'m [(Blake3Hash, CommitManifest)],
    ) -> Self {
        Self {
            manifests: Some((canonical, rest)),
            memo: std::sync::Mutex::default(),
        }
    }

    pub(super) fn slot(&self, member: &str) -> Arc<tokio::sync::Mutex<Option<ChainMemo>>> {
        self.memo
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(member.to_string())
            .or_default()
            .clone()
    }
}

/// The held tips of embedded principals read during one call, by the digest
/// that names them (`None`: it names no held principal): each principal is
/// replayed once however many candidate states of the principal embedding it
/// the call tries. Dropped with the call, never a cache across calls.
pub(super) type HeldCache<S> = HashMap<String, Option<HeldTip<S>>>;

/// A held embedded principal: the tip it gives, the PR it stands at, and the
/// principal itself.
pub(super) type HeldTip<S> = (cyphr::Tip, String, cyphr::Principal<S>);

/// What reading a held tip yields, boxed ([`StorageEngine::held_tip`]).
pub(super) type HeldRead<'a, S> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Option<HeldTip<S>>, EngineError>> + Send + 'a>,
>;

/// The tips of embedded principals this engine holds, for the core to
/// follow ([`StorageEngine::follow_held`]): the engine's own store, never a
/// network. A failure to read a held principal is kept, not swallowed, and
/// the digest meanwhile has no tip (fails closed).
pub(super) struct HeldTips<'e, B, I, S: cyphr::eml::Storage> {
    pub(super) engine: &'e StorageEngine<B, I, S>,
    pub(super) own_id: &'e PrincipalGenesis,
    pub(super) cache: &'e mut HeldCache<S>,
    pub(super) failed: Option<EngineError>,
}

impl<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage> cyphr::TipSource
    for HeldTips<'_, B, I, S>
{
    async fn tip(&mut self, member: &str) -> Option<cyphr::Tip> {
        if !self.cache.contains_key(member) {
            match self.engine.held_tip(member, self.own_id).await {
                Ok(held) => {
                    self.cache.insert(member.to_string(), held);
                },
                Err(e) => {
                    self.failed.get_or_insert(e);
                    return None;
                },
            }
        }
        let (tip, ..) = self.cache.get(member)?.as_ref()?;
        Some(tip.clone())
    }
}

/// What the index's commit record lacks for a stored chain commit: how its
/// blobs group into its bundle and the keys it introduced (to serve the
/// bundle), who signed it when (to judge it against a revocation), and
/// when it was first seen.
#[derive(Debug, Clone)]
pub(super) struct Frame {
    pub(super) shape: Shape,
    pub(super) keys: Vec<KeyEntry>,
    pub(super) signed: Signed,
    pub(super) seen: i64,
    pub(super) embedded: Vec<EmbeddedPin>,
}

/// The thumbprints that signed a commit's cozies, in coz order: who
/// settled a fork ([`Contest::by`]).
pub(super) type Signed = Vec<coz::Thumbprint>;

pub(super) fn signed_of(commit: &IndexableCommit) -> Signed {
    commit.cozies.iter().map(|c| c.tmb.clone()).collect()
}

/// An action-only bundle read back for replay.
pub(super) struct HeldActions {
    pub(super) manifest: Blake3Hash,
    pub(super) blobs: Vec<Blake3Hash>,
    pub(super) embedded: Vec<EmbeddedPin>,
    pub(super) bundle: cyphr::replay::ActionBundle,
}

/// A principal's action-only bundles, in replay order ([`replay_order`]).
pub(super) type ActionHistory = Vec<HeldActions>;

/// Whether a replay over a principal's log shows the log is not a cache of
/// its canonical chain: a leaf differs, or the log holds leaves past the
/// chain's last commit.
pub(super) fn log_is_stale<S: cyphr::eml::Storage>(
    replayed: &Result<cyphr::Principal<S>, EngineError>,
) -> bool {
    match replayed {
        Ok(principal) => {
            principal.commit_trees().global_size() > principal.commits().count() as u64
        },
        Err(EngineError::Load(crate::import::LoadError::Protocol(
            cyphr::Error::DurableLeafMismatch(_),
        ))) => true,
        Err(_) => false,
    }
}

/// The principal the manifests name `member` as (its key, its PG or a PR
/// it held, in any manifest), if exactly one.
pub(super) fn manifest_principal(source: &PinSource<'_>, member: &str) -> Option<PrincipalGenesis> {
    let (canonical, rest) = source.manifests?;
    let as_id = member.parse::<PrincipalGenesis>().ok();
    let mut named: Vec<&PrincipalGenesis> = canonical
        .iter()
        .chain(rest)
        .filter(|(_, m)| {
            Some(&m.commit.pg) == as_id.as_ref()
                || m.commit.prs.iter().any(|d| d.to_string() == member)
                || as_id
                    .as_ref()
                    .is_some_and(|id| m.commit.pg_variants.contains(id))
        })
        .map(|(_, m)| &m.commit.pg)
        .collect();
    named.sort_unstable();
    named.dedup();
    match named.as_slice() {
        [one] => Some((*one).clone()),
        _ => None,
    }
}

impl<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage> StorageEngine<B, I, S> {
    /// Retrieve the current tip state for a principal.
    ///
    /// Delegates directly to the indexer.
    #[tracing::instrument(skip(self))]
    pub async fn get_tip(&self, pg: &PrincipalGenesis) -> Result<Option<TipState>, EngineError> {
        self.ensure_healed().await?;
        let key = self.resolve_key(pg).await?;
        Ok(self.indexer.get_tip(key.as_ref().unwrap_or(pg)).await?)
    }

    /// Every principal that introduced the key with thumbprint `tmb` (the
    /// base64url text), in id order. A key's introduction is what the index
    /// holds, not whether the key is active now: read the principal for that.
    #[tracing::instrument(skip(self))]
    pub async fn key_holders(&self, tmb: &str) -> Result<Vec<PrincipalGenesis>, EngineError> {
        self.ensure_healed().await?;
        Ok(self.indexer.key_holders(tmb).await?)
    }

    /// Retrieve a patch: commit chain metadata joined with blob content.
    ///
    /// For each commit in the range, fetches the raw blob bytes from
    /// the blob store. This is the engine's primary coordination value —
    /// neither trait can serve this alone.
    ///
    /// `from` is a content-digest resync anchor (SPEC 13: a PR), resolved to
    /// the chain position it was produced at; the response starts immediately
    /// AFTER that position. Sequence is never accepted as an anchor (see
    /// [`Self::resolve_anchor_position`]). `to` remains a bare sequence bound:
    /// only the anchor is content-addressed.
    #[tracing::instrument(skip(self))]
    pub async fn get_patch(
        &self,
        pg: &PrincipalGenesis,
        from: Option<&TaggedDigest>,
        to: Option<u64>,
    ) -> Result<PatchResponse, EngineError> {
        self.patch(pg, from, to, false).await
    }

    /// [`Self::get_patch`] as a peer is served it (SPEC 15.7.1): while the
    /// principal is in Error, `entries` are the chain up to the fork point
    /// and [`PatchResponse::fork`] carries each branch, so no one
    /// branch is passed off as the chain. Active, it is `get_patch`.
    /// Callers that want the engine's canonical chain regardless use
    /// `get_patch`.
    #[tracing::instrument(skip(self))]
    pub async fn get_served_patch(
        &self,
        pg: &PrincipalGenesis,
        from: Option<&TaggedDigest>,
        to: Option<u64>,
    ) -> Result<PatchResponse, EngineError> {
        self.patch(pg, from, to, true).await
    }

    pub(super) async fn patch(
        &self,
        pg: &PrincipalGenesis,
        from: Option<&TaggedDigest>,
        to: Option<u64>,
        fork_aware: bool,
    ) -> Result<PatchResponse, EngineError> {
        self.ensure_healed().await?;
        let key = self.resolve_key(pg).await?;
        let pg = key.as_ref().unwrap_or(pg);
        let from_seq = match from {
            Some(anchor) => Some(self.resolve_anchor_position(pg, anchor).await?),
            None => None,
        };
        let error = if fork_aware {
            self.error_state_of(pg).await?
        } else {
            None
        };
        // In Error the common chain ends below the fork point: the chain
        // the index serves past it is one branch among several.
        let to = match &error {
            Some((point, _)) => Some(point.height)
                .filter(|height| *height > 0)
                .map(|height| {
                    let last = height - 1;
                    to.map_or(last, |t| t.min(last))
                }),
            None => to,
        };
        let chain = if error.as_ref().is_some_and(|(p, _)| p.height == 0) {
            Vec::new()
        } else {
            self.chain(pg, from_seq, to).await?
        };

        let mut entries = Vec::with_capacity(chain.len());
        for commit_ref in chain {
            let bundle = self.commit_bundle(pg, &commit_ref).await?;
            entries.push(StoredEntry {
                commit: commit_ref,
                bundle,
            });
        }

        let fork = match error {
            Some((fork_point, heads)) => Some(PatchFork::new(
                fork_point.clone(),
                self.branches_of(pg, &fork_point, &heads).await?,
            )?),
            None => None,
        };

        let mut actions = Vec::new();
        for held in self.action_history(pg).await? {
            actions.push(PatchActions {
                blobs: self.read_blobs(&held.blobs).await?,
            });
        }

        Ok(PatchResponse {
            pg: pg.clone(),
            entries,
            from: from_seq,
            actions,
            fork,
        })
    }

    /// Resolve a `/patch` resync anchor (a content digest) to the chain
    /// position immediately AFTER it — the inclusive `from` bound
    /// [`Indexer::get_commit_chain`] needs to serve exactly the entries a
    /// caller does not yet hold, never re-serving the anchored commit
    /// itself.
    ///
    /// An anchor that does not resolve to ANY indexed position at all is
    /// refused as [`EngineError::NotFound`] rather than silently degrading
    /// to "no anchor" (a full resync) or to sequence zero (which would
    /// silently wrap an unrecognized anchor onto genesis).
    ///
    /// Principal-scoped: [`Indexer::resolve_digest_holders`]
    /// names every holder of the digest, and only a holder that is this
    /// principal's own commit bounds this chain. An anchor held solely by
    /// other principals is [`EngineError::NotFound`] here, never a position
    /// borrowed from a foreign chain; an anchor this principal holds at
    /// several positions is [`EngineError::Ambiguous`].
    pub(super) async fn resolve_anchor_position(
        &self,
        pg: &PrincipalGenesis,
        anchor: &TaggedDigest,
    ) -> Result<u64, EngineError> {
        // A digest names a set of holders; only a holder that is this
        // principal's own commit bounds this chain. A digest held solely by
        // other principals names no position here, and
        // holders at differing positions of this chain are ambiguous.
        let holders = self.indexer.resolve_digest_holders(anchor).await?;
        let mut own = holders.iter().filter(|h| h.pg.as_ref() == Some(pg));
        let entity = own.next().ok_or_else(|| {
            EngineError::NotFound(format!(
                "resync anchor {anchor} not indexed (requested for principal {pg})"
            ))
        })?;
        if own.any(|other| other.sequence != entity.sequence) {
            return Err(EngineError::Ambiguous(format!(
                "resync anchor {anchor} is held at several positions of principal {pg}"
            )));
        }
        entity.sequence.map(|seq| seq + 1).ok_or_else(|| {
            EngineError::NotFound(format!(
                "resync anchor {anchor} carries no chain position (requested for principal {pg})"
            ))
        })
    }

    /// The bundle of a stored chain commit of `pg`: its blobs,
    /// grouped as the commit was accepted, with the keys it introduced.
    pub(super) async fn commit_bundle(
        &self,
        pg: &PrincipalGenesis,
        commit: &CommitRef,
    ) -> Result<CommitWire, EngineError> {
        Ok(self.commit_bundle_framed(pg, commit).await?.0)
    }

    /// [`Self::commit_bundle`] with the frame it read, for a caller that
    /// needs both and should not read the manifest twice.
    pub(super) async fn commit_bundle_framed(
        &self,
        pg: &PrincipalGenesis,
        commit: &CommitRef,
    ) -> Result<(CommitWire, Frame), EngineError> {
        let mut blobs = Vec::with_capacity(commit.blob_hashes.len());
        for hash in &commit.blob_hashes {
            blobs.push(self.blob_store.get(hash).await?.ok_or_else(|| {
                EngineError::NotFound(format!(
                    "blob {hash} referenced by index commit {} missing",
                    commit.commit_id
                ))
            })?);
        }
        // An index entry no manifest backs is a corrupt index: the index is
        // a cache of the blob store (I1), and nothing recorded how its blobs
        // group. It is refused, never served.
        let Some(frame) = self.frame(commit).await? else {
            tracing::warn!(
                principal = %pg,
                commit = %commit.commit_id,
                "index entry with no commit manifest; refusing it as an inconsistent index"
            );
            return Err(EngineError::Indexer(
                crate::index::IndexerError::Consistency(format!(
                    "index commit {} of {pg} has no commit manifest",
                    commit.commit_id
                )),
            ));
        };
        // A stored commit that carries actions is a rider from before the
        // engine refused them: it is no commit to serve.
        let bundle = frame
            .shape
            .commit(blobs, frame.keys.clone())
            .map_err(|e| EngineError::MalformedBlob(format!("commit {}: {e}", commit.commit_id)))?;
        Ok((bundle, frame))
    }

    /// What the stored chain commit `commit`'s manifest records: how its
    /// blobs group, who signed it, when it was first seen. Read from the
    /// manifest in the blob store (I1) each time it is needed; nothing is
    /// kept in memory per commit. `None` when the index entry names no
    /// manifest or the blob store does not hold it: an inconsistent index.
    pub(super) async fn frame(&self, commit: &CommitRef) -> Result<Option<Frame>, EngineError> {
        let Some(hash) = commit.manifest else {
            return Ok(None);
        };
        Ok(self.manifest_of(hash).await?.map(|manifest| Frame {
            shape: manifest.shape,
            keys: key_entries(&manifest.commit.keys),
            signed: signed_of(&manifest.commit),
            seen: manifest.seen,
            embedded: manifest.embedded,
        }))
    }

    /// When this engine first stored `commit`, from its manifest.
    ///
    /// # Errors
    ///
    /// [`EngineError::NotFound`] when the index entry names no manifest the
    /// blob store holds: an inconsistent index, never a commit seen at no
    /// time.
    pub(super) async fn seen_of(&self, commit: &CommitRef) -> Result<i64, EngineError> {
        self.frame(commit).await?.map(|f| f.seen).ok_or_else(|| {
            EngineError::NotFound(format!(
                "the manifest of commit {} is not held",
                commit.commit_id
            ))
        })
    }

    /// The commit manifest (a chain commit's or a retained branch's) the
    /// blob `hash` holds, or `None` when the store holds no such blob or it
    /// is no commit manifest.
    pub(super) async fn manifest_of(
        &self,
        hash: Blake3Hash,
    ) -> Result<Option<CommitManifest>, EngineError> {
        let Some(data) = self.blob_store.get(&hash).await? else {
            return Ok(None);
        };
        let Some(kind) = RecordKind::of(&data)
            .filter(|k| matches!(k, RecordKind::CommitManifest | RecordKind::BranchManifest))
        else {
            return Ok(None);
        };
        decode_as(kind, &data)
            .map(Some)
            .map_err(|e| EngineError::MalformedBlob(format!("manifest {hash}: {e}")))
    }

    /// Resolve a tagged digest to its raw blob content.
    ///
    /// Two-step: resolve digest → entity ref (index), then
    /// fetch blob content (blob store).
    #[tracing::instrument(skip(self))]
    pub async fn get_entity(&self, digest: &TaggedDigest) -> Result<Option<Vec<u8>>, EngineError> {
        self.ensure_healed().await?;
        let entity = match self.indexer.resolve_digest(digest).await? {
            Some(e) => e,
            None => return Ok(None),
        };

        let data = self.blob_store.get(&entity.blob_hash).await?;
        Ok(data)
    }

    /// Re-derive the current roots (`pr`, `sr`, `ar`, `cr`) for a principal
    /// directly from the authoritative blob store by replaying stored commits.
    ///
    /// Fails if the principal cannot be loaded from the blob store or if any
    /// referenced blob is missing or corrupt.
    #[tracing::instrument(skip(self))]
    pub async fn rederive_roots(&self, pg: &PrincipalGenesis) -> Result<DerivedRoots, EngineError> {
        self.ensure_healed().await?;
        let pg = self.canonical_pg(pg).await?;
        let genesis = self.resolve_genesis(&pg, &[]).await?;
        self.rederive_roots_with_genesis(&pg, genesis).await
    }

    /// [`Self::rederive_roots`] for a caller that already holds the
    /// principal's genesis.
    #[tracing::instrument(skip(self, genesis))]
    pub async fn rederive_roots_with_genesis(
        &self,
        pg: &PrincipalGenesis,
        genesis: crate::Genesis,
    ) -> Result<DerivedRoots, EngineError> {
        self.ensure_healed().await?;
        let principal = self.load_principal(pg, genesis).await?;
        roots_of(&principal)
    }

    /// The roots `tip` names, read from the roots the index stored for that
    /// commit when it was admitted: nothing is replayed. A commit landing
    /// after `tip` was read changes nothing here, so what comes back is a
    /// statement about the commit `tip` names whatever the principal does
    /// meanwhile. `None` if the chain no longer has that commit at that
    /// position (a fork resolved under the read).
    ///
    /// Memoized by (principal, commit).
    ///
    /// # Errors
    ///
    /// [`EngineError`] if the index read fails.
    #[tracing::instrument(skip(self))]
    pub async fn derive_roots_at(
        &self,
        tip: &TipState,
    ) -> Result<Option<DerivedRoots>, EngineError> {
        self.ensure_healed().await?;
        let key = (tip.pg.clone(), tip.commit_id.clone());
        if let Some(hit) = self.roots_at.get(&key) {
            return Ok(Some(hit));
        }
        let position = match tip.commit_count {
            0 => return Ok(None),
            count => count - 1,
        };
        let chain = self
            .indexer
            .get_commit_chain(&tip.pg, Some(position), Some(position))
            .await?;
        let Some(stored) = chain
            .into_iter()
            .find(|c| c.sequence == position && c.commit_id == tip.commit_id)
        else {
            return Ok(None);
        };
        let roots = DerivedRoots {
            pr: stored.pr,
            sr: stored.sr,
            ar: stored.ar,
            cr: stored.cr,
        };
        self.roots_at.insert(key, roots.clone());
        Ok(Some(roots))
    }

    /// Reconstruct a principal by replaying stored commits, as a read-only
    /// [`AtTip`]: it holds the engine's durable log but hands out only a
    /// shared reference, so the caller cannot append to it. Writes go through
    /// [`Self::submit_commit`].
    ///
    /// Always a replay, whatever state the engine keeps: the commit chain
    /// from the indexer, each blob from the blob store, through
    /// [`import::replay_commits`], then the stored action-only bundles
    /// ([`Self::replay_onto`]). A reader that wants the state takes
    /// [`Self::at_tip`]. `pg` is the principal's tagged-digest identifier and
    /// `genesis` how it was created.
    ///
    /// # Errors
    ///
    /// `EngineError::Indexer` or `BlobStore` when a lookup fails, `NotFound`
    /// for a blob the index references and the store lacks, `MalformedBlob`
    /// for a stored blob that is not valid JSON, `Load` when replay or
    /// validation fails.
    #[tracing::instrument(skip(self, genesis))]
    pub async fn load_principal(
        &self,
        pg: &PrincipalGenesis,
        genesis: crate::Genesis,
    ) -> Result<AtTip<S>, EngineError> {
        self.ensure_healed().await?;
        let key = self.resolve_key(pg).await?;
        let stored = key.as_ref().unwrap_or(pg);
        // The writer's lock: a push appends to the durable log before it
        // writes the index, and a load in that window sees a log one leaf
        // ahead of the chain and regenerates it for nothing.
        let lock = self.principal_lock(stored);
        let _no_write_in_flight = lock.lock().await;
        self.replay_stored(stored, genesis).await.map(AtTip::new)
    }

    /// [`load_principal`](Self::load_principal) for an id already known to
    /// be the stored spelling.
    pub(super) fn replay_stored<'a>(
        &'a self,
        pg: &'a PrincipalGenesis,
        genesis: crate::Genesis,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<cyphr::Principal<S>, EngineError>> + Send + 'a>,
    > {
        // Type-erased: a replay reaches back to the write path that asks for
        // it, and the compiler's auto-trait check would cycle through the
        // two otherwise.
        Box::pin(async move {
            let generation = self.logs.generation(pg)?;
            let replayed = self
                .replay_generation(pg, genesis.clone(), generation)
                .await;
            if !log_is_stale(&replayed) {
                // The replay passed through every state without touching
                // the stored trees; at the tip they are compared with the
                // state's roots and rebuilt where they differ.
                return Self::attached(replayed).await;
            }
            // The log is not a cache of the canonical chain: a resolved fork
            // re-pointed the chain under it, it was written before the
            // two-phase commit. It is a cache of the blob store (I1), so it
            // is regenerated into a fresh generation from the blobs, one
            // regeneration at a time (the write lock may already be held by
            // this caller, so this one is separate).
            let lock = self.named_lock(LockKey::EmlGeneration(pg.to_string()));
            let _regenerating = lock.lock().await;
            let current = self.logs.generation(pg)?;
            if current != generation {
                let replayed = self.replay_generation(pg, genesis, current).await;
                return Self::attached(replayed).await;
            }
            let next = generation + 1;
            let storage = self.logs.open(pg, next)?;
            let regenerated = self.replay_onto(pg, genesis, storage, None).await?;
            self.logs.retire_below(pg, next)?;
            Ok(regenerated)
        })
    }

    /// `replayed` with the stored state trees attached to its tip.
    async fn attached(
        replayed: Result<cyphr::Principal<S>, EngineError>,
    ) -> Result<cyphr::Principal<S>, EngineError> {
        let mut principal = replayed?;
        principal.attach_trees().await?;
        Ok(principal)
    }

    /// Replay `pg`'s canonical chain onto generation
    /// `generation` of its log.
    pub(super) async fn replay_generation(
        &self,
        pg: &PrincipalGenesis,
        genesis: crate::Genesis,
        generation: u64,
    ) -> Result<cyphr::Principal<S>, EngineError> {
        let storage = self.logs.open(pg, generation)?;
        self.replay_onto(pg, genesis, storage, None).await
    }

    /// Replay the first `through` stored commits (all of them for `None`)
    /// of `pg` onto a principal built from `genesis` over
    /// `storage`.
    ///
    /// The storage is the caller's so a retention check can replay over a
    /// private in-memory Commit Tree: a rival verified at an earlier
    /// position must never read, append to or mismatch the principal's
    /// durable log.
    ///
    /// The stored action-only bundles are held once the commits are in. An
    /// action the key history does not authorize at its own `now` (SPEC 6.2,
    /// 6.5), as when a commit dated before it removes its key, is held but
    /// not shown in DT, and shown again if a later commit restores its key;
    /// its blobs stay stored (I1). The naked revokes the engine holds are
    /// no part of the state: they gate each arriving bundle
    /// ([`StorageEngine::refuse_dead`]).
    pub(super) async fn replay_onto<T: cyphr::eml::Storage>(
        &self,
        pg: &PrincipalGenesis,
        genesis: crate::Genesis,
        storage: T,
        through: Option<u64>,
    ) -> Result<cyphr::Principal<T>, EngineError> {
        let mut principal = Self::principal_from_genesis(genesis.clone(), storage).await?;

        let stored = self.stored_entries(pg, through).await?;
        let source = PinSource::stored();
        for (position, (entry, pins)) in stored.entries.iter().zip(&stored.pins).enumerate() {
            self.replay_pinned(&mut principal, &source, entry, pins, position, true)
                .await?;
        }
        // Held actions are held as they are, with no verdict: whether one
        // counts is read from the key timeline, whatever order they are
        // taken in.
        self.replay_held_actions(pg, &mut principal, &source)
            .await?;

        Ok(principal)
    }

    /// Hold `pg`'s stored action-only bundles on `principal`, and
    /// return the ones that do not replay onto it (logged; their blobs stay
    /// stored, I1).
    ///
    /// Type-erased, as [`Self::follow_held`] is: it adds no async layer to
    /// the auto-trait proof of `replay_stored`.
    pub(super) fn replay_held_actions<'a, T: cyphr::eml::Storage + Send>(
        &'a self,
        pg: &'a PrincipalGenesis,
        principal: &'a mut cyphr::Principal<T>,
        source: &'a PinSource<'a>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ActionHistory, EngineError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let mut refused = ActionHistory::new();
            for held in self.action_history(pg).await? {
                if let Err(why) = self.apply_pins(principal, source, &held.embedded).await {
                    tracing::warn!(
                        principal = %pg,
                        manifest = %held.manifest,
                        error = %why,
                        "an embedded principal a stored action bundle was judged through does not replay; left out of DT"
                    );
                    refused.push(held);
                    continue;
                }
                if let Err(why) = cyphr::replay::replay_held(principal, &held.bundle).await {
                    tracing::warn!(
                        principal = %pg,
                        manifest = %held.manifest,
                        error = %why,
                        "a stored action bundle does not replay; left out of DT"
                    );
                    refused.push(held);
                }
            }
            Ok(refused)
        })
    }

    /// Stop holding the action bundles that do not replay onto the chain
    /// the index now holds for `pg`: a data action from a branch
    /// that lost is not kept, so it is not served and a rebuild agrees
    /// (SPEC 15.8). Their blobs stay stored (I1).
    pub(super) async fn drop_unreplayable_actions(
        &self,
        pg: &PrincipalGenesis,
        genesis: &crate::Genesis,
    ) -> Result<(), EngineError> {
        let mut principal =
            Self::principal_from_genesis(genesis.clone(), cyphr::eml::MemoryStorage::new()).await?;
        let stored = self.stored_entries(pg, None).await?;
        let source = PinSource::stored();
        for (position, (entry, pins)) in stored.entries.iter().zip(&stored.pins).enumerate() {
            self.replay_pinned(&mut principal, &source, entry, pins, position, true)
                .await?;
        }
        let refused = self
            .replay_held_actions(pg, &mut principal, &source)
            .await?;
        if refused.is_empty() {
            return Ok(());
        }
        let refused_manifests: std::collections::HashSet<_> =
            refused.iter().map(|a| a.manifest).collect();
        // A digest another held action still resolves under stays held.
        let kept: std::collections::HashSet<String> = self
            .action_history(pg)
            .await?
            .iter()
            .filter(|a| !refused_manifests.contains(&a.manifest))
            .flat_map(|a| {
                action_index_entries(pg, &a.blobs, &a.bundle)
                    .into_iter()
                    .flatten()
            })
            .map(|(digest, _)| digest)
            .collect();
        let token = DeriveToken::new();
        for action in refused {
            let entries: Vec<_> = action_index_entries(pg, &action.blobs, &action.bundle)?
                .into_iter()
                .filter(|(digest, _)| !kept.contains(digest))
                .collect();
            self.indexer
                .drop_action(pg, &action.manifest, &entries, &token)
                .await?;
        }
        Ok(())
    }

    /// The action manifests the index holds for `pg`, read back
    /// from the blob store. A manifest the index names that the store does
    /// not hold or cannot read is damage, never an absent bundle.
    pub(super) async fn action_manifests_of(
        &self,
        pg: &PrincipalGenesis,
    ) -> Result<Vec<(Blake3Hash, ActionManifest)>, EngineError> {
        let mut held = Vec::new();
        for hash in self.indexer.actions(pg).await? {
            let data = self.blob_store.get(&hash).await?.ok_or_else(|| {
                EngineError::NotFound(format!(
                    "action manifest {hash} of {pg} is indexed but not stored"
                ))
            })?;
            let manifest = decode_as(RecordKind::ActionManifest, &data)
                .map_err(|e| EngineError::MalformedBlob(format!("action manifest {hash}: {e}")))?;
            held.push((hash, manifest));
        }
        Ok(held)
    }

    /// The action-only bundles accepted for `pg`, read back from
    /// storage, in replay order.
    pub(super) async fn action_history(
        &self,
        pg: &PrincipalGenesis,
    ) -> Result<ActionHistory, EngineError> {
        let mut history = ActionHistory::new();
        for (manifest, stored) in self.action_manifests_of(pg).await? {
            let blobs = self.read_blobs(&stored.blob_hashes).await?;
            let bundle = action_bundle(blobs).map_err(|why| {
                EngineError::MalformedBlob(format!("action manifest {manifest}: {why}"))
            })?;
            history.push(HeldActions {
                manifest,
                blobs: stored.blob_hashes,
                embedded: stored.embedded,
                bundle,
            });
        }
        replay_order(&mut history);
        Ok(history)
    }

    /// The key `tmb` of `principal` that was active in the state it stands
    /// at (the last commit's), as a resync's signer is read at the state a
    /// line reaches: by position, never by a date the signer chose.
    pub(super) fn active_key<T: cyphr::eml::Storage>(
        principal: &cyphr::Principal<T>,
        tmb: &coz::Thumbprint,
    ) -> Result<cyphr::Key, EngineError> {
        let state = principal.state();
        let last = match u64::try_from(state.commit_count()) {
            Ok(0) | Err(_) => None,
            Ok(count) => Some(count - 1),
        };
        last.and_then(|position| state.key_at_position(tmb, position))
            .cloned()
            .ok_or(EngineError::Protocol(cyphr::Error::UnknownKey))
    }

    /// A principal holding only its genesis key, over `storage`.
    pub(super) async fn principal_from_genesis<T: cyphr::eml::Storage>(
        genesis: crate::Genesis,
        storage: T,
    ) -> Result<cyphr::Principal<T>, EngineError> {
        let key = genesis
            .key()
            .ok_or_else(|| EngineError::InvalidInput("genesis requires at least one key".into()))?;
        Ok(cyphr::Principal::open(key.clone(), storage).await?)
    }

    /// The first `through` stored commits (all for `None`) of
    /// `pg` as replayable entries: each commit's bundle read and
    /// parsed. No protocol check.
    pub(super) async fn stored_entries(
        &self,
        pg: &PrincipalGenesis,
        through: Option<u64>,
    ) -> Result<StoredChain, EngineError> {
        let last = match through {
            Some(0) => return Ok(StoredChain::default()),
            Some(count) => Some(count - 1),
            None => None,
        };
        let chain = self.chain(pg, None, last).await?;
        let mut stored = StoredChain::default();
        for commit_ref in &chain {
            let (bundle, frame) = self.commit_bundle_framed(pg, commit_ref).await?;
            stored.entries.push(replay_entry(
                bundle.wire(),
                Some(&commit_ref.commit_id),
                Some(&commit_ref.pr),
            )?);
            stored.prs.push(commit_ref.pr.clone());
            stored.pins.push(frame.embedded);
        }

        Ok(stored)
    }

    /// Replay `entry`, the `position`-th commit of a chain, onto
    /// `principal`, first pinning each embedded principal the commit was
    /// admitted through at the state it was admitted against (SPEC 6.2,
    /// 10.7: a commit once admitted is never judged against a later state).
    pub(super) async fn replay_pinned<T: cyphr::eml::Storage>(
        &self,
        principal: &mut cyphr::Principal<T>,
        source: &PinSource<'_>,
        entry: &crate::CommitEntry,
        pins: &[EmbeddedPin],
        position: usize,
        counted: bool,
    ) -> Result<(), EngineError> {
        self.apply_pins(principal, source, pins).await?;
        // The single count of replay: every commit of a chain re-applied
        // from stored blobs, on whichever path. Commits re-applied while
        // following an embedded principal are part of the commit that embeds
        // it (`counted` is false), not counted again.
        if counted {
            self.counters.bump(Counter::CommitsReplayed);
        }
        crate::import::replay_commit(principal, entry, position).await?;
        Ok(())
    }

    /// Pin each of `pins` on `principal`: replay the embedded principal to
    /// the PR the admission recorded, and hold that as its tip. `b` was held
    /// before the commit was admitted, so a pin depends only on earlier
    /// admissions, so the walk ends; a store that forged a cycle finds a
    /// line it already holds ([`Self::state_at`]).
    pub(super) async fn apply_pins<T: cyphr::eml::Storage>(
        &self,
        principal: &mut cyphr::Principal<T>,
        source: &PinSource<'_>,
        pins: &[EmbeddedPin],
    ) -> Result<(), EngineError> {
        for pin in pins {
            let tip = self.pinned_tip(source, pin).await?;
            principal
                .reveal_embedded(&pin.member.to_string(), cyphr::Tracking::Pin(Box::new(tip)))
                .map_err(EngineError::Protocol)?;
        }
        Ok(())
    }

    /// The tip `pin` names: B at the PR the admission recorded, holding
    /// each principal below it on the authorizing path pinned as it
    /// stood. Boxed: it recurses down the path.
    fn pinned_tip<'a>(
        &'a self,
        source: &'a PinSource<'a>,
        pin: &'a EmbeddedPin,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<cyphr::Tip, EngineError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let (member, at) = (pin.member.to_string(), pin.b.to_string());
            let b = self.state_at(source, &member, &at).await?;
            let mut tip = cyphr::Tip::new(&b, 0);
            for below in &pin.via {
                let inner = self.pinned_tip(source, below).await?;
                tip = tip
                    .with_pinned_member(&below.member.to_string(), inner)
                    .map_err(EngineError::Protocol)?;
            }
            Ok(tip)
        })
    }

    /// The state of the principal `member` names at the commit that left it
    /// at PR `b`, each of its own commits replayed against the embedded
    /// states it was admitted through. A `b` on B's canonical chain is read
    /// from one forward pass over it per call, resumed for a later `b`
    /// ([`PinSource`]). A `b` B has since reorganized away from is read from
    /// the ancestry of that commit alone ([`Self::ancestry`]). Boxed: it
    /// recurses through [`Self::apply_pins`].
    pub(super) fn state_at<'a>(
        &'a self,
        source: &'a PinSource<'a>,
        member: &'a str,
        b: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<cyphr::PrincipalState, EngineError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            // A chain that pins itself (only a forged store can) finds its
            // own slot held: refused, not waited on.
            let cycle =
                || EngineError::MalformedBlob(format!("embedded principal {member} pins itself"));
            // The canonical pass over `member` is held further up this call
            // when `member` and the principal being replayed embed each
            // other (SPEC 10.7): the state asked for here is an earlier one
            // than that pass has reached, so it is read from its own
            // ancestry below. A true self-pin finds that line held as well.
            let slot = source.slot(member);
            if let Ok(mut canonical) = slot.try_lock() {
                if canonical.is_none()
                    && let Some(chain) = self.embedded_chain(source, member).await?
                {
                    *canonical = Some(Self::chain_memo(chain, member).await?);
                }
                if let Some(memo) = canonical.as_mut() {
                    match self.advance(memo, source, b).await {
                        Ok(Some(state)) => return Ok(state),
                        Ok(None) => {},
                        Err(e) => {
                            *canonical = None;
                            return Err(e);
                        },
                    }
                }
            }
            let line = source.slot(&format!("{member}\0{b}"));
            let mut line = line.try_lock().map_err(|_| cycle())?;
            if line.is_none() {
                let chain = self.ancestry(source, member, b).await?;
                *line = Some(Self::chain_memo(chain, member).await?);
            }
            let Some(memo) = line.as_mut() else {
                return Err(EngineError::EmbeddedPinLost {
                    member: member.to_string(),
                    b: b.to_string(),
                });
            };
            let found = self.advance(memo, source, b).await;
            if found.is_err() {
                *line = None;
            }
            found?.ok_or_else(|| EngineError::EmbeddedPinLost {
                member: member.to_string(),
                b: b.to_string(),
            })
        })
    }

    /// Replay `memo`'s chain forward until it stands at PR `b`, taking the
    /// state at every PR passed; `None` when `b` is not on this chain.
    pub(super) async fn advance(
        &self,
        memo: &mut ChainMemo,
        source: &PinSource<'_>,
        b: &str,
    ) -> Result<Option<cyphr::PrincipalState>, EngineError> {
        if let Some(state) = memo.at.get(b) {
            return Ok(Some(state.clone()));
        }
        if !memo.chain.prs.iter().any(|pr| pr.to_string() == b) {
            return Ok(None);
        }
        while let (Some(entry), Some(pins)) = (
            memo.chain.entries.get(memo.next),
            memo.chain.pins.get(memo.next),
        ) {
            self.replay_pinned(&mut memo.principal, source, entry, pins, memo.next, false)
                .await?;
            memo.next += 1;
            let pr = memo.principal.pr_tagged().map_err(EngineError::Protocol)?;
            let state = (*memo.principal).clone();
            let done = pr == b;
            memo.at.insert(pr, state.clone());
            if done {
                return Ok(Some(state));
            }
        }
        Ok(None)
    }

    /// A principal at the genesis `chain` begins with, to replay it onto.
    pub(super) async fn chain_memo(
        chain: StoredChain,
        member: &str,
    ) -> Result<ChainMemo, EngineError> {
        let first = chain.entries.first().ok_or_else(|| {
            EngineError::NotFound(format!("embedded principal {member} has no commits"))
        })?;
        let first = first.bundle().decode_commit().map_err(|e| {
            EngineError::MalformedBlob(format!("the first commit of {member} does not decode: {e}"))
        })?;
        let genesis = Self::genesis_from_bundle(&first)?;
        let principal =
            Self::principal_from_genesis(genesis, cyphr::eml::MemoryStorage::new()).await?;
        Ok(ChainMemo {
            chain,
            principal,
            next: 0,
            at: HashMap::new(),
        })
    }

    /// The principal `member` names (SPEC 10.3: B's PG or a PR B held), by
    /// the PG alias or the index's PR holders: the stored key. `None` when
    /// it names no principal held, or several, which no verifier can follow
    /// to one tip. The index is a locator only: what B's key history says
    /// is replayed from B's blobs.
    pub async fn principal_named(
        &self,
        member: &str,
    ) -> Result<Option<PrincipalGenesis>, EngineError> {
        let Ok(named) = member.parse::<TaggedDigest>() else {
            return Ok(None);
        };
        Ok(match self.locate_principal(&named).await? {
            Located::One(id) => Some(id),
            Located::None | Located::Several => None,
        })
    }

    /// [`principal_named`](Self::principal_named) for a digest already
    /// parsed, keeping apart the two ways it can fail to name one principal
    /// ([`Located`]): a reader that answers the caller (`GET /tip?pr=`)
    /// reports several holders, where the embedding locator fails closed.
    pub async fn locate_principal(&self, named: &TaggedDigest) -> Result<Located, EngineError> {
        let Ok(pg) = PrincipalGenesis::from_digest(named.alg(), named.as_bytes().to_vec()) else {
            return Ok(Located::None);
        };
        if let Some(id) = self.stored_id(&pg).await? {
            return Ok(Located::One(id));
        }
        let mut holders: Vec<PrincipalGenesis> = self
            .indexer
            .resolve_digest_holders(named)
            .await?
            .into_iter()
            .filter(|h| h.principal_root)
            .filter_map(|h| h.pg)
            .collect();
        holders.sort_unstable();
        holders.dedup();
        match holders.as_slice() {
            [one] => Ok(self
                .stored_id(one)
                .await?
                .map_or(Located::None, Located::One)),
            [] => Ok(Located::None),
            _ => Ok(Located::Several),
        }
    }

    /// The stored commits of the principal `member` (its PG or a PR it
    /// held) names, or `None` when `source` holds no such principal.
    pub(super) async fn embedded_chain(
        &self,
        source: &PinSource<'_>,
        member: &str,
    ) -> Result<Option<StoredChain>, EngineError> {
        let Some((manifests, _)) = source.manifests else {
            let Some(id) = self.principal_named(member).await? else {
                return Ok(None);
            };
            return self.stored_entries(&id, None).await.map(Some);
        };
        let Some(named) = manifest_principal(source, member) else {
            return Ok(None);
        };
        let mut chain = StoredChain::default();
        for (_, manifest) in manifests.iter().filter(|(_, m)| m.commit.pg == named) {
            let (entry, pins) = self.manifest_entry(manifest).await?;
            chain.prs.extend(entry.pr.clone());
            chain.entries.push(entry);
            chain.pins.push(pins);
        }
        Ok(Some(chain))
    }

    pub(super) async fn manifest_entry(
        &self,
        manifest: &CommitManifest,
    ) -> Result<(crate::CommitEntry, Vec<EmbeddedPin>), EngineError> {
        let bundle = self.manifest_bundle(manifest).await?;
        let primary = manifest.commit.primary()?;
        let entry = replay_entry(bundle.wire(), Some(primary.commit_id), Some(primary.pr))?;
        Ok((entry, manifest.embedded.clone()))
    }

    /// The commits of B's that lead to the one at PR `b`, oldest first,
    /// walked back by `pre` over every commit B holds, canonical and
    /// retained alike (SPEC 2.3.2, 14.12: B choosing another branch undoes
    /// nothing A did through it). The commit at `b` is the last.
    ///
    /// # Errors
    ///
    /// [`EngineError::EmbeddedPinLost`] when the ancestry has a gap: held
    /// blobs were lost, and a pin never degrades to an opaque digest.
    pub(super) async fn ancestry(
        &self,
        source: &PinSource<'_>,
        member: &str,
        b: &str,
    ) -> Result<StoredChain, EngineError> {
        let lost = || EngineError::EmbeddedPinLost {
            member: member.to_string(),
            b: b.to_string(),
        };
        let (id, held) = match source.manifests {
            Some((canonical, rest)) => {
                let id = manifest_principal(source, member)
                    .or_else(|| manifest_principal(source, b))
                    .ok_or_else(lost)?;
                let held = canonical
                    .iter()
                    .chain(rest)
                    .filter(|(_, m)| m.commit.pg == id)
                    .map(|(_, m)| {
                        Ok(HeldCommit {
                            sequence: m.commit.sequence,
                            pr: m.commit.primary()?.pr.clone(),
                            pre: m.commit.pre.clone(),
                            origin: HeldOrigin::Manifest(m),
                        })
                    })
                    .collect::<Result<Vec<_>, EngineError>>()?;
                (id, held)
            },
            None => {
                let id = match self.principal_named(member).await? {
                    Some(id) => id,
                    None => match self.principal_of_pr(member).await? {
                        Some(id) => id,
                        None => self.principal_of_pr(b).await?.ok_or_else(lost)?,
                    },
                };
                let mut held: Vec<HeldCommit<'_>> = self
                    .chain(&id, None, None)
                    .await?
                    .into_iter()
                    .map(|c| HeldCommit {
                        sequence: c.sequence,
                        pr: c.pr.clone(),
                        pre: c.pre.clone(),
                        origin: HeldOrigin::Canonical(Box::new(c)),
                    })
                    .collect();
                let retained = self.retained(&id).await?;
                held.extend(retained.into_iter().map(|r| HeldCommit {
                    sequence: r.tip.sequence,
                    pr: r.pr.clone(),
                    pre: r.tip.pre.clone(),
                    origin: HeldOrigin::Retained(Box::new(r)),
                }));
                (id, held)
            },
        };
        let mut at = held
            .iter()
            .find(|h| h.pr.to_string() == b)
            .ok_or_else(lost)?;
        let mut line = vec![at];
        while let Some(pre) = &at.pre {
            at = held
                .iter()
                .find(|h| h.pr == *pre && h.sequence + 1 == at.sequence)
                .ok_or_else(lost)?;
            line.push(at);
        }
        let mut chain = StoredChain::default();
        for h in line.into_iter().rev() {
            let (entry, pins) = match &h.origin {
                HeldOrigin::Canonical(c) => {
                    let (bundle, frame) = self.commit_bundle_framed(&id, c).await?;
                    (
                        replay_entry(bundle.wire(), Some(&c.commit_id), Some(&c.pr))?,
                        frame.embedded,
                    )
                },
                HeldOrigin::Retained(r) => {
                    let blobs = self.read_blobs(&r.blobs).await?;
                    let bundle = r.shape.commit(blobs, r.keys.clone()).map_err(|e| {
                        EngineError::MalformedBlob(format!("retained commit {}: {e}", r.tip.tip))
                    })?;
                    (
                        replay_entry(bundle.wire(), Some(&r.tip.tip), Some(&r.pr))?,
                        r.embedded.clone(),
                    )
                },
                HeldOrigin::Manifest(m) => self.manifest_entry(m).await?,
            };
            chain.prs.push(h.pr.clone());
            chain.entries.push(entry);
            chain.pins.push(pins);
        }
        Ok(chain)
    }

    /// How many leading commits of `chain`, a peer's chain oldest first,
    /// this engine holds (canonical or retained): a PoP is offered with the
    /// line that starts after them ([`Self::submit_resync`]). A commit
    /// whose id cannot be read ends the prefix. Zero for a principal that
    /// is not stored.
    pub async fn held_prefix(
        &self,
        pg: &PrincipalGenesis,
        chain: &[CommitBundle],
    ) -> Result<usize, EngineError> {
        let Some(tip) = self.get_tip(pg).await? else {
            return Ok(0);
        };
        let alg = tip.commit_id.alg();
        for (i, bundle) in chain.iter().enumerate() {
            let Some(id) = bundle.commit_id(alg) else {
                return Ok(i);
            };
            if !self.holds_commit(pg, &id.to_string()).await? {
                return Ok(i);
            }
        }
        Ok(chain.len())
    }

    pub(super) async fn read_blobs(
        &self,
        hashes: &[Blake3Hash],
    ) -> Result<Vec<Vec<u8>>, EngineError> {
        let mut blobs = Vec::with_capacity(hashes.len());
        for hash in hashes {
            blobs.push(
                self.blob_store
                    .get(hash)
                    .await?
                    .ok_or_else(|| EngineError::NotFound(format!("blob {hash} missing")))?,
            );
        }
        Ok(blobs)
    }

    /// Resolve genesis for a principal, auto-detecting from stored or submitted data.
    ///
    /// - If the principal already exists in storage, extracts key material from the first stored
    ///   commit's blobs.
    /// - If the principal is new, extracts key material from the first of the caller's `submitted`
    ///   bundles, its genesis commit.
    ///
    /// Both cases apply the identical genesis-discovery rule ([`disclosed_genesis`]) over their
    /// respective bundle.
    pub async fn resolve_genesis(
        &self,
        pg: &PrincipalGenesis,
        submitted: &[CommitBundle],
    ) -> Result<crate::Genesis, EngineError> {
        self.ensure_healed().await?;

        if let Some(stored_id) = self.stored_id(pg).await? {
            // Existing principal: its genesis is in its first stored commit.
            self.genesis_of_stored(&stored_id).await
        } else {
            // New principal — the caller's own first bundle is its first commit.
            let first = submitted
                .first()
                .ok_or_else(|| EngineError::NotFound("no blobs to resolve genesis from".into()))?;
            Self::genesis_from_bundle(first)
        }
    }

    /// Genesis of the principal stored under exactly `stored_id`, read from
    /// its first stored commit's blobs.
    pub(super) async fn genesis_of_stored(
        &self,
        stored_id: &PrincipalGenesis,
    ) -> Result<crate::Genesis, EngineError> {
        let chain = self.chain(stored_id, Some(0), Some(0)).await?;
        let first_commit = chain.first().ok_or_else(|| {
            EngineError::NotFound(format!("principal {stored_id} has no stored commits"))
        })?;
        let bundle = self.commit_bundle(stored_id, first_commit).await?;
        Self::genesis_from_bundle(bundle.decoded())
    }

    /// The id under which `pg` is stored, if a principal is.
    ///
    /// The id's own spelling names a stored chain; so does a Principal
    /// Root alias (the PG, or any other PR the principal has had), which
    /// the index resolves to the principal's canonical id.
    pub(super) async fn stored_id(
        &self,
        pg: &PrincipalGenesis,
    ) -> Result<Option<PrincipalGenesis>, EngineError> {
        // A tip with no stored chain is a corrupt index, not a stored
        // principal.
        let Some(tip) = self.indexer.get_tip(pg).await? else {
            return Ok(None);
        };
        let chain = self.chain(pg, Some(0), Some(0)).await?;
        Ok((!chain.is_empty()).then_some(tip.pg))
    }

    /// The id a principal is stored and reported under (its key), or
    /// `pg` unchanged if no such principal is stored. Read paths
    /// resolve on the key, so every address (key, PG or PG variant) reaches
    /// one chain.
    pub async fn canonical_pg(
        &self,
        pg: &PrincipalGenesis,
    ) -> Result<PrincipalGenesis, EngineError> {
        self.ensure_healed().await?;
        Ok(self.resolve_key(pg).await?.unwrap_or_else(|| pg.clone()))
    }

    /// The storage key `pg` addresses, if any.
    pub(super) async fn resolve_key(
        &self,
        pg: &PrincipalGenesis,
    ) -> Result<Option<PrincipalGenesis>, EngineError> {
        self.stored_id(pg).await
    }

    /// The genesis a principal's first commit bundle discloses
    /// ([`disclosed_genesis`]). Every chain begins with a genesis commit
    /// whose `key/create`s disclose its keys (SPEC 5.1), so a bundle that
    /// discloses none names no principal.
    pub(super) fn genesis_from_bundle(
        bundle: &CommitBundle,
    ) -> Result<crate::Genesis, EngineError> {
        disclosed_genesis(bundle).unwrap_or_else(|| Err(no_disclosed_genesis()))
    }
}
/// The four roots of `principal`'s state.
pub(super) fn roots_of<T: cyphr::eml::Storage>(
    principal: &cyphr::Principal<T>,
) -> Result<DerivedRoots, EngineError> {
    let pr = multihash_all(principal.pr().as_multihash())?
        .into_iter()
        .next()
        .ok_or_else(|| EngineError::InvalidInput("empty PR".into()))?;

    // SR and AR are absent for a Dead principal (SPEC 3.7: an empty
    // component is omitted).
    let sr = multihash_opt(principal.sr().map(|s| s.as_multihash()))?
        .into_iter()
        .next();

    let ar = multihash_opt(principal.auth_root().map(|a| a.as_multihash()))?
        .into_iter()
        .next();

    let cr = multihash_opt(principal.cr().map(|c| c.as_multihash()))?
        .into_iter()
        .next();

    Ok(DerivedRoots { pr, sr, ar, cr })
}

/// Why an action manifest's stored blobs are not an action-only bundle.
#[derive(Debug, thiserror::Error)]
pub(super) enum ActionBundleError {
    /// The manifest names no blob.
    #[error("not an action-only bundle")]
    Empty,
    /// A blob does not decode.
    #[error("{0}")]
    Decode(#[from] cyphr::replay::BundleWireError),
}

/// The action-only bundle of an action manifest's stored blobs, or why
/// they are not one.
pub(super) fn action_bundle(
    blobs: Vec<Vec<u8>>,
) -> Result<cyphr::replay::ActionBundle, ActionBundleError> {
    if blobs.is_empty() {
        return Err(ActionBundleError::Empty);
    }
    Ok(WireBundle::actions(blobs).decode_actions()?)
}

/// Order action-only bundles by their earliest `now`, then manifest hash
/// (SPEC 4.8.1: actions are ordered by `now`, then lexically).
pub(super) fn replay_order(bundles: &mut [HeldActions]) {
    bundles.sort_by_cached_key(|b| {
        let first = b.bundle.actions().iter().map(|c| c.header().now).min();
        (first, *b.manifest.as_bytes())
    });
}

/// The [`CommitEntry`](crate::CommitEntry) replay reads from a stored
/// commit's bundle. State digest fields are inert during replay.
pub(super) fn replay_entry(
    bundle: &WireBundle,
    commit_id: Option<&TaggedDigest>,
    pr: Option<&TaggedDigest>,
) -> Result<crate::CommitEntry, EngineError> {
    let entry = crate::CommitEntry::from_bundle(bundle).map_err(|e| {
        let named = commit_id.map_or_else(String::new, |id| format!(" {id}"));
        EngineError::MalformedBlob(format!("commit{named} blob is not valid JSON: {e}"))
    })?;
    Ok(crate::CommitEntry {
        commit_id: commit_id.cloned(),
        pr: pr.cloned(),
        ..entry
    })
}

/// The principal `bundle` replays to as its first bundle, or `None` when
/// it does not replay from `genesis`.
pub(super) async fn replay_first(
    genesis: &crate::Genesis,
    bundle: &CommitBundle,
) -> Option<cyphr::Principal> {
    let mut principal = cyphr::Principal::implicit(genesis.key()?.clone())
        .await
        .ok()?;
    let entry = replay_entry(&bundle.to_wire(), None, None).ok()?;
    crate::import::replay_commits(&mut principal, &[entry])
        .await
        .ok()?;
    Some(principal)
}
