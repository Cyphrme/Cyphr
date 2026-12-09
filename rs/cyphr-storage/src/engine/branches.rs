//! # Branches and the fork read
//!
//! The retained rivals of each principal (rows of the index's branch table,
//! a cache of the branch manifests in the blob store, I1), the fork reads
//! kept between uses, and the engine methods that retain, resolve, promote
//! and report forks. [`BranchStore`] owns the bounded fork-read cache; the
//! rivals are read from the index.

use std::collections::HashMap;

use cyphr::fork::{Authorship, Parent, parent_of};

use super::*;

/// A commit that was ever canonical is never removed, by a cap or
/// otherwise: promotion retains each commit it displaces one for one and
/// without quota, and the caps below refuse a new rival at admission and
/// evict nothing. An embedding principal's pin names a state of this one
/// (SPEC 14.12), and finds it again only because nothing held is deleted.
///
/// Retained rival lines kept per principal. A line is a retained root and
/// the retained commits under it, at most [`BRANCH_DEPTH`] in all. A key
/// holder can mint any number of rivals at one position; the quotas bound
/// what one principal can make the store keep by offer: [`BRANCH_LIMIT`] *
/// [`BRANCH_DEPTH`] commits. An offer the quotas refuse is still kept when
/// it changes the principal's standing or fork point (rule X), which adds
/// at most two commits per chain position: the bound is 32 + 2h, h the
/// principal's chain length. A refused offer answers
/// [`EngineError::BranchLimit`] while the principal is Active and
/// [`EngineError::Errored`] in Error.
pub const BRANCH_LIMIT: usize = 16;

/// Retained lines one signer may open (the signer of a line's first
/// commit). The quota bounds what one key can have kept as junk, nothing
/// more: a key holder can fill it, and what it refuses is kept anyway when
/// it would change the standing or the fork point, so filling it keeps
/// nothing out that matters.
pub const BRANCH_PER_KEY: usize = 2;

/// Commits kept in one retained line, its root included. The fork rule
/// reads a line's root and whether one commit extends it; a further commit
/// changes no verdict, so a holder keeps a line to this size and refuses
/// what grows it.
pub const BRANCH_DEPTH: usize = 2;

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
    tip_id: String,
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

    fn touch(&mut self, principal_id: &PrincipalGenesis) {
        self.order.retain(|id| id != principal_id);
        self.order.push_back(principal_id.clone());
    }

    /// The entry of `principal_id`, marked as just used.
    fn get(&mut self, principal_id: &PrincipalGenesis) -> Option<&ForkCache> {
        if self.entries.contains_key(principal_id) {
            self.touch(principal_id);
        }
        self.entries.get(principal_id)
    }

    fn put(&mut self, principal_id: &PrincipalGenesis, cache: ForkCache) {
        if self.capacity == 0 {
            return;
        }
        self.entries.insert(principal_id.clone(), cache);
        self.touch(principal_id);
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

/// A retained rival as the engine reads it: the listed [`BranchTip`], the
/// key that signed its closing `commit/create`, and the stored blobs the
/// evidence route serves back. Built from the commit's row in the index's
/// branch table and the manifest the row names ([`StorageEngine::retained`]);
/// nothing of it is held between uses.
#[derive(Debug, Clone)]
pub(super) struct Retained {
    pub(super) tip: BranchTip,
    /// The commit's Principal Root: what a commit extending it names as
    /// its `pre`.
    pub(super) pr: String,
    /// Every hash family's spelling of that Principal Root, the first being
    /// `pr`: each names the rival (SPEC 3.7.1, 12.1).
    pub(super) prs: Vec<TaggedDigest>,
    pub(super) blobs: Vec<Blake3Hash>,
    /// The manifest blob that records the commit, where its frame is read.
    pub(super) manifest: Blake3Hash,
    pub(super) shape: Shape,
    pub(super) keys: Vec<KeyEntry>,
    /// The rival as [`assessment`] reads it.
    pub(super) held: Held,
    /// The embedded principals its signers were authorized through, as the
    /// branch manifest records them.
    pub(super) embedded: Vec<EmbeddedPin>,
}

/// A commit as the fork rule reads it, built from what the engine stores
/// of it. A stored commit no commit can be (no signer, a parent where there
/// is none) is a corrupt record, not a verdict.
pub(super) fn held_stored(
    position: u64,
    id: TaggedDigest,
    pre: Option<TaggedDigest>,
    pr: TaggedDigest,
    signers: Vec<coz::Thumbprint>,
    introduced: Vec<coz::Thumbprint>,
    embedded: bool,
) -> Result<Held, EngineError> {
    let bad = |e: cyphr::fork::ForkInputError| {
        EngineError::MalformedBlob(format!("the stored commit {id} is not a commit: {e}"))
    };
    let via = if embedded {
        cyphr::fork::Via::Embedded
    } else {
        cyphr::fork::Via::Direct
    };
    let authorship = Authorship::from_parts(signers, introduced, via).map_err(bad)?;
    let parent = pre.map_or(Parent::Genesis, Parent::After);
    Held::new(position, id.clone(), parent, pr, authorship).map_err(bad)
}

/// The row as [`assessment`] reads the commit.
///
/// # Errors
///
/// [`EngineError::MalformedBlob`] for a row no commit can be.
pub(super) fn held_of_row(row: &BranchRow) -> Result<Held, EngineError> {
    held_stored(
        row.sequence,
        row.id.clone(),
        row.pre.clone(),
        row.pr.clone(),
        row.signed.clone(),
        row.introduced.clone(),
        row.via_embedded,
    )
}

/// The listed branch a row stands for.
pub(super) fn tip_of_row(row: &BranchRow) -> BranchTip {
    BranchTip {
        tip: row.id.to_string(),
        pre: row.pre.as_ref().map(ToString::to_string),
        sequence: row.sequence,
        canonical: false,
        seen: row.seen,
    }
}

/// A digest spelled in an index commit, as the typed form a row holds. A
/// spelling that is not a labelled digest is a commit the index should
/// never have been given.
pub(super) fn labelled(what: &str, text: &str) -> Result<TaggedDigest, EngineError> {
    text.parse().map_err(|e| {
        EngineError::MalformedBlob(format!("the {what} `{text}` is not a labelled digest: {e}"))
    })
}

/// The thumbprints of a commit's signers, as a row holds them.
fn signed_thumbprints(signed: &[String]) -> Result<Vec<coz::Thumbprint>, EngineError> {
    signed.iter().map(|tmb| thumbprint_of(tmb)).collect()
}

/// The branch row of the commit `commit`, recorded by `manifest` and first
/// stored at `seen`.
pub(super) fn row_of(
    commit: &IndexableCommit,
    seen: i64,
    manifest: Blake3Hash,
    embedded: &[EmbeddedPin],
) -> Result<BranchRow, EngineError> {
    let primary = commit.primary()?;
    Ok(BranchRow {
        sequence: commit.sequence,
        id: primary.commit_id.clone(),
        pre: commit.pre.clone(),
        pr: primary.pr.clone(),
        signed: signed_thumbprints(&signed_of(commit))?,
        introduced: introduced_thumbprints(commit)?,
        via_embedded: !embedded.is_empty(),
        signer: commit_signer(commit)?,
        seen,
        blobs: commit.blob_hashes.clone(),
        manifest,
    })
}

/// The branch row of a commit the index holds as canonical: what retaining
/// it as a rival keeps, from its manifest.
pub(super) async fn row_of_indexed<
    B: BlobStore,
    I: Indexer + IndexerWrite,
    S: cyphr::eml::Storage,
>(
    engine: &StorageEngine<B, I, S>,
    commit: &CommitRef,
) -> Result<BranchRow, EngineError> {
    let inconsistent = |why: &str| {
        EngineError::Indexer(crate::index::IndexerError::Consistency(format!(
            "index commit {} {why}",
            commit.commit_id
        )))
    };
    let hash = commit
        .manifest
        .ok_or_else(|| inconsistent("has no commit manifest"))?;
    let manifest = engine
        .manifest_of(hash)
        .await?
        .ok_or_else(|| inconsistent("names a manifest the store does not hold"))?;
    row_of(&manifest.commit, manifest.seen, hash, &manifest.embedded)
}

/// Whether a rival commit `candidate`, signed by `signer`, may still be
/// retained beside `kept` by the
/// caps alone: an extension needs its line (the retained commits under one
/// root) below [`BRANCH_DEPTH`] in all; a commit that opens a line needs a
/// free line for its signer and for the principal. The caps count lines,
/// not commits. They never refuse what would change the standing or the
/// fork point: that is [`StorageEngine::keep_branch`]'s rule X.
pub(super) fn has_slot(
    kept: &[BranchRow],
    candidate: &Held,
    signer: &coz::Thumbprint,
) -> Result<bool, EngineError> {
    let held = kept
        .iter()
        .map(held_of_row)
        .collect::<Result<Vec<Held>, _>>()?;
    let root_of = |r: &Held| {
        let mut at = r;
        while let Some(up) = parent_of(&held, at) {
            at = up;
        }
        (at.position(), at.pr().clone())
    };
    if let Some(parent) = parent_of(&held, candidate) {
        let root = root_of(parent);
        return Ok(held.iter().filter(|r| root_of(r) == root).count() < BRANCH_DEPTH);
    }
    let mut lines = 0;
    let mut by_signer = 0;
    for (r, row) in held.iter().zip(kept) {
        if parent_of(&held, r).is_some() {
            continue;
        }
        lines += 1;
        by_signer += usize::from(row.signer == *signer);
    }
    Ok(lines < BRANCH_LIMIT && by_signer < BRANCH_PER_KEY)
}

/// A retained line replayed onto the canonical chain below it
/// ([`StorageEngine::replay_line`]).
pub(super) struct ReplayedLine {
    /// The principal after the line's last commit.
    pub(super) principal: cyphr::Principal,
    /// The retained commits of the line, lowest first.
    pub(super) line: Vec<Retained>,
    /// Each as the replay built it, for the index.
    pub(super) line_commits: Vec<IndexableCommit>,
}

/// A PoP's line replayed onto the held commit its first commit extends.
pub(super) struct Attached {
    /// The principal after the line's last commit.
    pub(super) principal: cyphr::Principal,
    /// Each commit as the replay built it, with the embedded principals it
    /// was authorized through.
    pub(super) commits: Vec<(IndexableCommit, Vec<EmbeddedPin>)>,
}

/// A pair's two commits as one candidate state built them, with the
/// embedded principals each was authorized through.
struct BuiltPair {
    root: IndexableCommit,
    root_embedded: Vec<EmbeddedPin>,
    ext: IndexableCommit,
    ext_embedded: Vec<EmbeddedPin>,
}

/// What `retain_pair` did with an offered pair.
pub(super) enum PairKept {
    /// Neither commit was kept: the pair verifies as no fork participant,
    /// or its root is already held.
    No,
    /// Both commits are retained.
    Kept,
    /// The fork rule selected the extension, and its line became the
    /// canonical chain.
    Promoted(Box<IngestResult>),
}

/// A fork of a stored principal: two distinct commits that both verify at
/// the same `pre`, as the wire blobs of each. One is the canonical commit
/// at `sequence`, the other a retained rival.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkEvidence {
    /// The chain position both commits take.
    pub sequence: u64,
    /// The Principal Root both extend, tagged; `None` at sequence 0.
    pub pre: Option<String>,
    /// The canonical commit's bundle.
    pub canonical: CommitWire,
    /// The retained rival's bundle.
    pub rival: CommitWire,
    /// When this engine first stored the canonical commit, if recorded.
    pub canonical_seen: i64,
    /// When this engine first stored the rival, if recorded.
    pub rival_seen: i64,
}

/// One branch head of a principal: its canonical chain's tip or a
/// retained rival, as listed by [`StorageEngine::list_branches`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct BranchTip {
    /// The branch commit's id, in the form of [`TipState::commit_id`].
    pub tip: String,
    /// The Principal Root the commit was verified against (the parent PR,
    /// in the tagged anchor form `/patch` takes); `None` at sequence 0.
    pub pre: Option<String>,
    /// The commit's 0-indexed chain position.
    pub sequence: u64,
    /// Whether this is the head of the principal's canonical chain.
    pub canonical: bool,
    /// When this engine first stored the commit (Unix seconds), if
    /// recorded: kept across a rebuild (I1).
    pub seen: i64,
}

/// One fork as a viewer sees it: two commits over one `pre`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkView {
    /// The commit position both commits take.
    pub height: u64,
    /// The two commit ids.
    pub heads: [String; 2],
    /// The head the chain kept, once it continued past one branch (SPEC
    /// 15.8); `None` while the fork is unresolved.
    pub kept: Option<String>,
}

impl ForkView {
    /// The heads a viewer may choose to trust instead of the protocol's
    /// answer: both while the fork is unresolved, else only the abandoned
    /// one (trusting the kept head is the protocol's own answer).
    #[must_use]
    pub fn alternatives(&self) -> Vec<&str> {
        self.heads
            .iter()
            .map(String::as_str)
            .filter(|h| self.kept.as_deref() != Some(h))
            .collect()
    }
}

/// What a recovery strategy adopted, reported beside the protocol's
/// verdict, never in place of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Review {
    /// The branch head the strategy trusts, if it chose one.
    pub trusted: Option<String>,
    /// Why, or that nothing was chosen, in words for the viewer.
    pub note: String,
}

/// A recovery strategy (SPEC 14): how a viewer reviews the protocol's
/// verdict on a principal, for when a resolution was itself fraudulent
/// (say, a stolen key resolved the fork first). Recovery is not fully
/// defined by the protocol and a viewer may bring its own, so it is a seam
/// a viewer consults over the forks it holds and never a rule the engine
/// applies: what the engine admits is the protocol alone,
/// and a strategy never overrides the [`Consensus`] it is shown.
pub trait Recovery: Send + Sync {
    /// The head this strategy trusts for `principal_id`, given the
    /// protocol's verdict and every fork the viewer holds, resolved or not.
    fn review(
        &self,
        principal_id: &PrincipalGenesis,
        protocol: Consensus,
        forks: &[ForkView],
    ) -> Review;
}

/// A head and when this engine first stored it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldHead {
    /// The head's commit id.
    pub commit_id: String,
    /// The head's commit position.
    pub sequence: u64,
    /// When this engine first stored the commit (Unix seconds), if
    /// recorded: kept across a rebuild (I1). SPEC 13.6 "first seen".
    pub held_since: i64,
}

/// A principal in Error as a reader is told of it: the fork point and
/// every head, in place of a tip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorState {
    /// Where the heads part.
    pub fork_point: ForkPoint,
    /// The heads, sorted by commit id.
    pub heads: Vec<HeldHead>,
}

/// One commit of a branch, as served.
///
/// Not a [`CommitRef`] ([`StoredEntry`](super::StoredEntry)): a retained
/// rival's branch row holds its id, position, `pre`, PR and blobs but not
/// its SR, AR or CR, which only its manifest records. The entry is built
/// from the fork rule's view of the commit, and reading every manifest of a
/// branch to fill roots a `/patch` branch entry does not serve would cost
/// a blob read per commit for nothing.
#[derive(Debug, Clone)]
pub struct BranchEntry {
    /// The commit id.
    pub commit_id: String,
    /// The commit position.
    pub sequence: u64,
    /// The commit's Principal Root.
    pub pr: String,
    /// The commit's bundle, grouped as accepted.
    pub bundle: CommitWire,
}

/// One branch of an Error principal: the commits from the fork point
/// to its head, in order.
#[derive(Debug, Clone)]
pub struct PatchBranch {
    /// The branch's head commit id.
    pub head: String,
    /// Whether this is the head of the chain the engine's index serves
    /// (what `/branches` marks canonical): the chain `/evidence` items are
    /// stated against. Exactly one branch is.
    pub canonical: bool,
    /// The branch's commits, lowest first.
    pub entries: Vec<BranchEntry>,
}

/// Sort the outcome of trying a rival at one position: a store fault is
/// the caller's error to return, since the rival could not be tried and
/// dropping it would drop fork evidence; a verification refusal is only
/// "it does not verify here", `Ok(None)`, and the next position is tried.
fn refusal_or_fault<T>(tried: Result<T, EngineError>) -> Result<Option<T>, EngineError> {
    match tried {
        Ok(v) => Ok(Some(v)),
        Err(
            fault @ (EngineError::BlobStore(_)
            | EngineError::Indexer(_)
            | EngineError::DurabilityLost(_)
            | EngineError::NotFound(_)
            | EngineError::EmbeddedPinLost { .. }
            | EngineError::Storage(_)
            | EngineError::Protocol(cyphr::Error::Storage(_))),
        ) => Err(fault),
        Err(_) => Ok(None),
    }
}

/// The commit as [`assessment`] reads it.
///
/// # Errors
///
/// The commit lacks a digest every indexed commit carries, or is no commit
/// ([`held_stored`]).
pub(super) fn held_of(
    commit: &IndexableCommit,
    embedded: &[EmbeddedPin],
) -> Result<Held, EngineError> {
    let primary = commit.primary()?;
    held_stored(
        commit.sequence,
        primary.commit_id.clone(),
        commit.pre.clone(),
        primary.pr.clone(),
        signed_thumbprints(&signed_of(commit))?,
        introduced_thumbprints(commit)?,
        !embedded.is_empty(),
    )
}

/// The thumbprints of the keys a commit's transactions introduce.
fn introduced_thumbprints(commit: &IndexableCommit) -> Result<Vec<coz::Thumbprint>, EngineError> {
    commit
        .keys
        .iter()
        .map(|k| thumbprint_of(&k.thumbprint))
        .collect()
}

/// Whether a principal is in Error: [`assessment`]'s consensus.
pub(super) fn in_error(held: &[Held], asserted: &[cyphr::fork::Asserted]) -> bool {
    assessment(held, asserted).consensus == Consensus::Error
}

/// Whether the principal `held` describes, in Error, stays in Error once
/// `candidate` is held too: the Error gate, which admits a commit only if
/// the fork rule over the held commits plus it is Active ([`assessment`]).
pub(super) fn stays_errored(
    held: &[Held],
    asserted: &[cyphr::fork::Asserted],
    candidate: &IndexableCommit,
    embedded: &[EmbeddedPin],
) -> Result<bool, EngineError> {
    let mut after = held.to_vec();
    after.push(held_of(candidate, embedded)?);
    Ok(in_error(&after, asserted))
}

/// Whether the state `at` can have signed what `signers` signed: each is a
/// key it holds, or it holds a Key Tree digest an embedded principal's key
/// may stand behind. Only a way to skip positions that cannot verify the
/// bundle; the verdict is the admission path's.
fn signers_present(at: &cyphr::PrincipalState, signers: &[coz::Thumbprint]) -> bool {
    at.has_kt_digests() || signers.iter().all(|t| at.get_key(t).is_some())
}

/// The retained line `rival` ends, lowest first: `rival` and, while one is
/// retained, the commit it extends ([`parent_of`]). A commit has one
/// parent among those retained: PR = MR(SR, CR) and CR covers every
/// commit's TR (SPEC 3.7.6), so two distinct commits never share a PR, and
/// a commit already held is never retained twice
/// ([`StorageEngine::is_already_stored`]).
pub(super) fn retained_line(rivals: &[Retained], rival: &Retained) -> Vec<Retained> {
    let held: Vec<Held> = rivals.iter().map(|r| r.held.clone()).collect();
    let mut line = vec![rival.clone()];
    let mut at = rival.held.clone();
    while let Some(parent) = parent_of(&held, &at) {
        let Some(found) = rivals.iter().find(|r| r.tip.tip == parent.id().to_string()) else {
            break;
        };
        line.push(found.clone());
        at = parent.clone();
    }
    line.reverse();
    line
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
        principal_id: &PrincipalGenesis,
        from: u64,
        count: u64,
        tip_id: &str,
    ) -> Option<CachedFork> {
        self.forks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(principal_id)
            .filter(|c| c.from <= from && c.count <= count)
            .map(|c| CachedFork {
                count: c.count,
                same_tip: c.tip_id == tip_id,
                canonical: c.canonical.clone(),
            })
    }

    /// Keep `canonical`, the fork read of `principal_id` from position
    /// `from` to its tip `tip_id` of `count` commits.
    pub(super) fn cache_fork(
        &self,
        principal_id: &PrincipalGenesis,
        from: u64,
        count: u64,
        tip_id: &str,
        canonical: &[Held],
    ) {
        if canonical.is_empty() {
            return;
        }
        self.forks.lock().unwrap_or_else(|p| p.into_inner()).put(
            principal_id,
            ForkCache {
                from,
                count,
                tip_id: tip_id.to_string(),
                canonical: canonical.to_vec(),
            },
        );
    }
}

impl<B: BlobStore, I: Indexer + IndexerWrite, S: cyphr::eml::Storage> StorageEngine<B, I, S> {
    /// How many principals' fork reads are kept ([`ForkCache`]), at most
    /// the kept-state capacity.
    pub fn forks_cached(&self) -> usize {
        self.branches.forks_cached()
    }

    /// The most commits a retained line holds ([`BRANCH_DEPTH`]): what a
    /// peer's line is kept to.
    pub fn branch_depth(&self) -> usize {
        self.branches.depth()
    }

    /// The rivals held beside `principal_id`'s chain, as rows.
    pub(super) async fn retained_rows(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> Result<Vec<BranchRow>, EngineError> {
        Ok(self.indexer.branches(principal_id).await?)
    }

    /// The rivals held beside `principal_id`'s chain, each with the
    /// manifest its row names read: the grouping, keys and embedded pins
    /// the row does not carry.
    pub(super) async fn retained(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> Result<Vec<Retained>, EngineError> {
        let mut retained = Vec::new();
        for row in self.retained_rows(principal_id).await? {
            retained.push(self.retained_of(row).await?);
        }
        Ok(retained)
    }

    /// The rival `row` stands for, its manifest read.
    pub(super) async fn retained_of(&self, row: BranchRow) -> Result<Retained, EngineError> {
        let manifest = self.manifest_of(row.manifest).await?.ok_or_else(|| {
            EngineError::MalformedBlob(format!(
                "the manifest {} of retained commit {} is not a commit manifest in the blob store",
                row.manifest, row.id
            ))
        })?;
        Ok(Retained {
            tip: tip_of_row(&row),
            pr: row.pr.to_string(),
            prs: manifest.commit.prs.clone(),
            held: held_of_row(&row)?,
            blobs: row.blobs,
            manifest: row.manifest,
            shape: manifest.shape,
            keys: key_entries(&manifest.commit.keys),
            embedded: manifest.embedded,
        })
    }

    /// Whether a rival with these blobs and grouping is retained for
    /// `principal_id`. The rows are compared by blobs; the grouping is
    /// read only for those whose blobs are the bundle's.
    pub(super) async fn is_retained(
        &self,
        principal_id: &PrincipalGenesis,
        hashes: &[Blake3Hash],
        shape: &Shape,
    ) -> Result<bool, EngineError> {
        for row in self.retained_rows(principal_id).await? {
            if row.blobs == hashes && self.retained_of(row).await?.shape == *shape {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The rivals of `principal_id` as the fork rule reads them.
    pub(super) async fn held_rivals(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> Result<Vec<Held>, EngineError> {
        self.retained_rows(principal_id)
            .await?
            .iter()
            .map(held_of_row)
            .collect()
    }

    /// The principal that retains the commit whose Principal Root is `pr`,
    /// if any: a walk of the branch table by pages of principals, since the
    /// table is keyed by principal first. Only a pin whose embedded
    /// principal is known by nothing else reaches it.
    pub(super) async fn principal_of_pr(
        &self,
        pr: &str,
    ) -> Result<Option<PrincipalGenesis>, EngineError> {
        const PAGE: usize = 256;
        let mut after: Option<PrincipalGenesis> = None;
        loop {
            let page = self.indexer.principals_after(after.as_ref(), PAGE).await?;
            for summary in &page {
                let rows = self.retained_rows(&summary.principal_id).await?;
                if rows.iter().any(|r| r.pr.to_string() == pr) {
                    return Ok(Some(summary.principal_id.clone()));
                }
            }
            match page.last() {
                Some(last) => after = Some(last.principal_id.clone()),
                None => return Ok(None),
            }
        }
    }

    /// Retain a refused bundle as a non-canonical branch if it is a fork:
    /// a bundle that verifies against the principal's state at an earlier
    /// position, where the chain already holds a different commit. The
    /// bundle is still refused as the tip by the caller (I2: a fork is
    /// detected, never merged); this only keeps the evidence.
    ///
    /// The search is one forward pass: the stored chain is replayed once
    /// onto a private in-memory Commit Tree, and at each position a clone
    /// of that prefix state tries the bundle through [`Self::build_commit`],
    /// the admission path's own verification, so a rival is verified the
    /// way a canonical commit is, against the state at its fork point.
    /// There is no cheaper pre-check of its own: a bundle nothing of the
    /// principal signed costs the replay, which the engine's rate limits
    /// and retention caps bound. At most one replay per stored commit.
    ///
    /// A bundle that verifies at no position (a key not active at its
    /// `pre`, an arrow that fits no state) is not retained. The private
    /// tree matters: replaying a rival over the principal's durable log
    /// would hit `DurableLeafMismatch`.
    ///
    /// Returns whether the bundle verified at a position and is now held
    /// as a rival (a no-op for one already held counts), so the caller
    /// answers the retained-rival refusal; `false` keeps nothing.
    ///
    /// Caller holds the principal's write lock.
    pub(super) async fn retain_rival(
        &self,
        principal_id: &PrincipalGenesis,
        genesis: crate::Genesis,
        bundle: &WireBundle,
        signers: &[coz::Thumbprint],
    ) -> Result<bool, EngineError> {
        // Pushed again, a held rival is answered as the fork it is; the
        // canonical commit pushed again is no rival.
        let hashes: Vec<Blake3Hash> = bundle
            .cozies()
            .map(|b| Blake3Hash::from_bytes(*blake3::hash(b).as_bytes()))
            .collect();
        if self
            .is_retained(principal_id, &hashes, &Shape::of(bundle))
            .await?
        {
            return Ok(true);
        }
        if self.is_already_stored(principal_id, bundle).await? {
            return Ok(false);
        }
        let stored = self.stored_entries(principal_id, None).await?;
        let mut walk = None;
        let mut held = HeldCache::new();
        for position in 0..stored.entries.len() {
            let at = self
                .state_after(principal_id, &genesis, &stored, position, &mut walk)
                .await?;
            if !signers_present(at.state(), signers) {
                continue;
            }
            self.counters.bump(Counter::RetentionTrials);
            // Verified on a fork and never committed: the staged build is
            // dropped, and only its manifest is kept. The bundle is an
            // arrival, and passed the revoke gate as one
            // ([`StorageEngine::refuse_dead`], SPEC 6.4); the held history
            // below it is not judged again.
            let mut candidate = at.fork().await?;
            // The rival is authenticated against the tips held now (R3),
            // and its manifest records them.
            let Some(embedded) = refusal_or_fault(
                self.follow_held(principal_id, &mut candidate, bundle, &mut held)
                    .await,
            )?
            else {
                continue;
            };
            if let Some(Some(build)) = refusal_or_fault(
                Self::build_commit(&mut candidate, bundle, principal_id, position as u64).await,
            )? {
                // Writing the evidence is best-effort (a refusal that cannot
                // be kept is still the refusal): the failure is said, and
                // the caller answers the fork's own refusal. Only a verdict
                // about the rival itself, no slot for it, is an error.
                return match self.keep_branch(bundle, build.commit, &embedded).await {
                    Ok(()) => Ok(true),
                    Err(full @ EngineError::BranchLimit { .. }) => Err(full),
                    Err(err) => {
                        tracing::warn!(
                            principal = %principal_id,
                            error = %err,
                            "could not retain a refused rival; answering the original refusal"
                        );
                        Ok(false)
                    },
                };
            }
        }
        Ok(false)
    }

    /// The signers of `bundle`'s transactions, asked of the core before any
    /// replay ([`cyphr::replay::bundle_signers`]) against `tip`, the
    /// principal's verified state, the keys of its retained rivals and
    /// `extra`; the keys the bundle introduces itself are not among them.
    /// `None` when some coz of the bundle is signed by nobody the principal
    /// holds (or its signature fails the core's rule) or the bundle has no
    /// transaction: such a bundle is no rival of this principal, and nothing
    /// of the stored chain is read to find that out.
    pub(super) async fn tx_signers(
        &self,
        principal_id: &PrincipalGenesis,
        tip: &cyphr::PrincipalState,
        bundle: &WireBundle,
        extra: &[KeyEntry],
    ) -> Result<Option<Vec<coz::Thumbprint>>, EngineError> {
        let Ok(decoded) = bundle.decode() else {
            return Ok(None);
        };
        let mut also: Vec<cyphr::Key> = extra.iter().filter_map(|k| k.to_key().ok()).collect();
        for rival in self.retained(principal_id).await? {
            also.extend(rival.keys.iter().filter_map(|k| k.to_key().ok()));
        }
        if cyphr::replay::bundle_signers(tip, &decoded, &also).is_err() {
            return Ok(None);
        }
        // A key the bundle introduces that the principal does not hold yet
        // is no signer to look for in the states below the fork; one it
        // holds already is.
        let introduced: Vec<coz::Thumbprint> = decoded
            .introduced_keys()
            .map(|k| k.tmb().clone())
            .filter(|t| tip.get_key(t).is_none() && also.iter().all(|k| k.tmb() != t))
            .collect();
        let mut signers: Vec<coz::Thumbprint> = Vec::new();
        for coz in decoded.txs().iter().flatten() {
            let tmb = &coz.header().tmb;
            if !introduced.contains(tmb) && !signers.contains(tmb) {
                signers.push(tmb.clone());
            }
        }
        Ok((!signers.is_empty()).then_some(signers))
    }

    /// A cap refusal as the engine answers it: [`EngineError::Errored`]
    /// while the principal is in Error (the Error refusal is true whether
    /// or not the commit is kept), the refusal itself otherwise.
    pub(super) async fn answer_in_error(
        &self,
        principal_id: &PrincipalGenesis,
        refusal: EngineError,
    ) -> EngineError {
        if !matches!(refusal, EngineError::BranchLimit { .. }) {
            return refusal;
        }
        // A fault reading the verdict is the answer, not "not in Error".
        match self.is_errored(principal_id).await {
            Ok(true) => EngineError::Errored {
                principal_id: principal_id.clone(),
            },
            Ok(false) => refusal,
            Err(fault) => fault,
        }
    }

    /// Test a refused `bundle` as the extension of the rival line root
    /// `parent`, neither held: verify the root as a rival (as
    /// [`Self::retain_rival`] does), then `bundle` over it, and keep both
    /// or neither. Both are kept when the caps allow them, and otherwise
    /// when the pair moves the principal's consensus or fork point (rule
    /// X); a pair that changes nothing is refused whole. `Ok(false)` is a
    /// pair that verifies as no fork participant (or a root already held).
    /// Caller holds the principal's write lock.
    pub(super) async fn retain_pair(
        &self,
        principal_id: &PrincipalGenesis,
        genesis: &crate::Genesis,
        parent: &WireBundle,
        bundle: &WireBundle,
        tip: &cyphr::PrincipalState,
    ) -> Result<PairKept, EngineError> {
        if self.pair_root_held(principal_id, parent).await? {
            return Ok(PairKept::No);
        }
        // The root is signed by keys of the principal or of a retained
        // rival, and the extension by those or by keys the root introduces.
        let Some(root_signers) = self.tx_signers(principal_id, tip, parent, &[]).await? else {
            return Ok(PairKept::No);
        };
        if self
            .tx_signers(principal_id, tip, bundle, &parent.keys)
            .await?
            .is_none()
        {
            return Ok(PairKept::No);
        }
        let stored = self.stored_entries(principal_id, None).await?;
        let mut walk = None;
        let mut held = HeldCache::new();
        for position in 0..stored.entries.len() {
            let at = self
                .state_after(principal_id, genesis, &stored, position, &mut walk)
                .await?;
            if !signers_present(at.state(), &root_signers) {
                continue;
            }
            self.counters.bump(Counter::RetentionTrials);
            let mut candidate = at.fork().await?;
            let Some(pair) = self
                .build_pair(
                    principal_id,
                    &mut candidate,
                    (parent, bundle),
                    position as u64,
                    &mut held,
                )
                .await?
            else {
                continue;
            };
            self.admit_pair(principal_id, &pair).await?;
            let selects_extension = self.pair_selects_extension(principal_id, &pair).await?;
            return self
                .write_pair(
                    principal_id,
                    genesis,
                    (parent, bundle),
                    pair,
                    selects_extension,
                )
                .await;
        }
        Ok(PairKept::No)
    }

    /// Whether the pair's root is already held, retained or on the chain.
    async fn pair_root_held(
        &self,
        principal_id: &PrincipalGenesis,
        parent: &WireBundle,
    ) -> Result<bool, EngineError> {
        let hashes: Vec<Blake3Hash> = parent
            .cozies()
            .map(|b| Blake3Hash::from_bytes(*blake3::hash(b).as_bytes()))
            .collect();
        Ok(self
            .is_retained(principal_id, &hashes, &Shape::of(parent))
            .await?
            || self.is_already_stored(principal_id, parent).await?)
    }

    /// The pair's root, then its extension, verified as commits on
    /// `candidate` at `position` and the next. `None` when either does not
    /// verify there: the pair is tried at the next position.
    async fn build_pair(
        &self,
        principal_id: &PrincipalGenesis,
        candidate: &mut cyphr::Principal,
        (parent, bundle): (&WireBundle, &WireBundle),
        position: u64,
        held: &mut HeldCache<S>,
    ) -> Result<Option<BuiltPair>, EngineError> {
        let Some(root_embedded) = refusal_or_fault(
            self.follow_held(principal_id, candidate, parent, held)
                .await,
        )?
        else {
            return Ok(None);
        };
        let Some(Some(root)) =
            refusal_or_fault(Self::build_commit(candidate, parent, principal_id, position).await)?
        else {
            return Ok(None);
        };
        let root_commit = root.commit.clone();
        let staged = root
            .staged
            .commit()
            .await
            .map_err(|e| EngineError::Protocol(e.source));
        if refusal_or_fault(staged)?.is_none() {
            return Ok(None);
        }
        let Some(ext_embedded) = refusal_or_fault(
            self.follow_held(principal_id, candidate, bundle, held)
                .await,
        )?
        else {
            return Ok(None);
        };
        let Some(Some(ext)) = refusal_or_fault(
            Self::build_commit(candidate, bundle, principal_id, position + 1).await,
        )?
        else {
            return Ok(None);
        };
        Ok(Some(BuiltPair {
            root: root_commit,
            root_embedded,
            ext: ext.commit,
            ext_embedded,
        }))
    }

    /// The caps' answer to a built pair: allowed when a slot is free, and
    /// otherwise only when the pair moves the principal's consensus or fork
    /// point (rule X); a pair that changes nothing is refused whole.
    async fn admit_pair(
        &self,
        principal_id: &PrincipalGenesis,
        pair: &BuiltPair,
    ) -> Result<(), EngineError> {
        let signer = commit_signer(&pair.root)?;
        let allowed = has_slot(
            &self.retained_rows(&pair.root.principal_id).await?,
            &held_of(&pair.root, &pair.root_embedded)?,
            &signer,
        )?;
        if !allowed
            && !self
                .changes_verdict(
                    principal_id,
                    &[
                        (&pair.root, pair.root_embedded.as_slice()),
                        (&pair.ext, pair.ext_embedded.as_slice()),
                    ],
                )
                .await?
        {
            return Err(EngineError::BranchLimit {
                key: signer.to_b64(),
            });
        }
        Ok(())
    }

    /// Whether the fork rule over the held commits plus the pair selects the
    /// extension: the same two commits pushed one by one would promote it,
    /// so the pair does too (the served tip is the assessment's head).
    async fn pair_selects_extension(
        &self,
        principal_id: &PrincipalGenesis,
        pair: &BuiltPair,
    ) -> Result<bool, EngineError> {
        let lowest = Some(pair.root.sequence);
        let mut after = self.held_with(principal_id, lowest).await?;
        after.push(held_of(&pair.root, &pair.root_embedded)?);
        after.push(held_of(&pair.ext, &pair.ext_embedded)?);
        let after = self.assessed(principal_id, &after).await?;
        Ok(after.consensus == Consensus::Active
            && after.heads == [pair.ext.primary()?.commit_id.to_string()])
    }

    /// Write the pair: the root, then the extension, or the resolved fork
    /// when the extension is selected. Writing the evidence is best-effort,
    /// as for a single rival: only a refusal of the pair itself is an error.
    async fn write_pair(
        &self,
        principal_id: &PrincipalGenesis,
        genesis: &crate::Genesis,
        (parent, bundle): (&WireBundle, &WireBundle),
        pair: BuiltPair,
        selects_extension: bool,
    ) -> Result<PairKept, EngineError> {
        let written = async {
            self.keep_branch_with(parent, pair.root, &pair.root_embedded, true)
                .await?;
            if selects_extension
                && let Some(resolved) = self.resolve_fork(principal_id, genesis, bundle).await?
            {
                return Ok(PairKept::Promoted(Box::new(resolved)));
            }
            self.keep_branch_with(bundle, pair.ext, &pair.ext_embedded, true)
                .await?;
            Ok(PairKept::Kept)
        }
        .await;
        match written {
            Ok(kept) => Ok(kept),
            Err(refusal @ (EngineError::BranchLimit { .. } | EngineError::Errored { .. })) => {
                Err(refusal)
            },
            Err(err) => {
                tracing::warn!(
                    principal = %principal_id,
                    error = %err,
                    "could not retain an offered pair; answering the original refusal"
                );
                Ok(PairKept::No)
            },
        }
    }

    /// The principal after the first `through` commits of the stored chain
    /// on a private in-memory Commit Tree: the state a commit at position
    /// `through` is verified against.
    ///
    /// Read through the engine's bounded state cache, keyed by the
    /// principal and the Principal Root of the last commit it folds
    /// (empty for none): a hit replays nothing, a miss replays from the
    /// nearest state `walk` holds below `through` (the genesis state when
    /// it holds none) and keeps what it built. `walk` carries the last
    /// state a caller stepped through, so a forward search over positions
    /// replays each commit once.
    pub(super) async fn state_after(
        &self,
        principal_id: &PrincipalGenesis,
        genesis: &crate::Genesis,
        stored: &StoredChain,
        through: usize,
        walk: &mut Option<(usize, std::sync::Arc<cyphr::Principal>)>,
    ) -> Result<std::sync::Arc<cyphr::Principal>, EngineError> {
        let (Some(entries), Some(pins)) =
            (stored.entries.get(..through), stored.pins.get(..through))
        else {
            return Err(EngineError::NotFound(format!(
                "the stored chain holds {} commits, not {through}",
                stored.entries.len()
            )));
        };
        let key = (
            principal_id.clone(),
            match through {
                0 => String::new(),
                n => stored.prs.get(n - 1).cloned().ok_or_else(|| {
                    EngineError::NotFound(format!(
                        "the stored chain of {principal_id} holds no PR at position {}",
                        n - 1
                    ))
                })?,
            },
        );
        if let Some(hit) = self.states.get(&key) {
            self.counters.bump(Counter::StateCacheHits);
            *walk = Some((through, hit.clone()));
            return Ok(hit);
        }
        let (from, mut principal) = match walk.as_ref().filter(|(at, _)| *at <= through) {
            Some((at, state)) => (*at, state.fork().await?),
            None => (
                0,
                Self::principal_from_genesis(genesis.clone(), cyphr::eml::MemoryStorage::new())
                    .await?,
            ),
        };
        let source = PinSource::stored();
        for (position, (entry, pins)) in entries.iter().zip(pins).enumerate().skip(from) {
            self.counters.bump(Counter::RetentionReplays);
            self.replay_pinned(&mut principal, &source, entry, pins, position, true)
                .await?;
        }
        let state = std::sync::Arc::new(principal);
        self.states.insert(key, state.clone());
        *walk = Some((through, state.clone()));
        Ok(state)
    }

    /// The retained line `rival` ends, replayed: the canonical prefix below
    /// its root, then each commit of the line, through the admission
    /// path's own [`Self::build_commit`] on a private in-memory Commit
    /// Tree. `None` when the stored prefix is shorter than the line's base
    /// or a retained commit no longer replays. The principal returned
    /// stands at `rival`.
    pub(super) async fn replay_line(
        &self,
        principal_id: &PrincipalGenesis,
        genesis: &crate::Genesis,
        stored: &StoredChain,
        rivals: &[Retained],
        rival: &Retained,
    ) -> Result<Option<ReplayedLine>, EngineError> {
        // The retained line the rival ends: it and its retained
        // ancestors, down to the one whose parent is canonical.
        let line = retained_line(rivals, rival);
        let base = line.first().map_or(rival.tip.sequence, |r| r.tip.sequence);
        let upto = usize::try_from(base).unwrap_or(usize::MAX);
        if upto > stored.entries.len() {
            return Ok(None);
        }
        let mut bundles = Vec::with_capacity(line.len());
        for r in &line {
            bundles.push(
                r.shape
                    .group(self.read_blobs(&r.blobs).await?, r.keys.clone())
                    .ok_or_else(|| {
                        EngineError::MalformedBlob(
                            "a retained branch's shape groups a different number of blobs".into(),
                        )
                    })?,
            );
        }
        let mut principal = self
            .state_after(principal_id, genesis, stored, upto, &mut None)
            .await?
            .fork()
            .await?;
        let source = PinSource::stored();
        let mut line_commits = Vec::with_capacity(line.len());
        for (r, b) in line.iter().zip(&bundles) {
            // The retained commit is replayed against the embedded
            // states it was admitted through.
            if self
                .apply_pins(&mut principal, &source, &r.embedded)
                .await
                .is_err()
            {
                return Ok(None);
            }
            let Ok(Some(staged)) =
                Self::build_commit(&mut principal, b, principal_id, r.tip.sequence).await
            else {
                return Ok(None);
            };
            let commit = staged.commit.clone();
            if staged.staged.commit().await.is_err() {
                return Ok(None);
            }
            line_commits.push(commit);
        }
        Ok(Some(ReplayedLine {
            principal,
            line,
            line_commits,
        }))
    }

    /// Test a refused `bundle` as the extension of a retained rival, the
    /// one record a fork resolution leaves (SPEC 15.8: a new commit whose
    /// `pre` is the chosen branch's tip; the engine keeps no other).
    ///
    /// The extension is verified by replaying the canonical prefix below
    /// the rival, then the rival, then `bundle` through the admission
    /// path's own [`Self::build_commit`], on a private in-memory Commit
    /// Tree. Then:
    ///
    /// * the rival is at the head position: `bundle` becomes the tip, the rival's branch becomes
    ///   the canonical chain ([`IndexerWrite::replace_chain_from`]) and the displaced head is
    ///   retained in its place. The durable commit log is a cache of the displaced chain and is
    ///   regenerated on the next load ([`Self::replay_stored`]).
    /// * the rival is below the head: `bundle` is one more fork, retained beside the commit it
    ///   competes with, and the principal is in Error. The engine never picks between two
    ///   resolutions.
    ///
    /// `Ok(None)` is a bundle extending no retained rival. Authenticated
    /// first, like [`Self::retain_rival`], against the key history of
    /// Caller holds the principal's write lock.
    ///
    /// Known cost: the canonical prefix is replayed once per retained
    /// rival, because a retained commit's `pre` is bound only inside its
    /// arrow, `MR(pre, fwd, TMR)`, and the engine stores no verifiable
    /// `pre` per retained commit to resume from. The pass is reached only
    /// by an authenticated bundle, so an unauthenticated one never pays it.
    pub(super) async fn resolve_fork(
        &self,
        principal_id: &PrincipalGenesis,
        genesis: &crate::Genesis,
        bundle: &WireBundle,
    ) -> Result<Option<IngestResult>, EngineError> {
        let rivals = self.retained(principal_id).await?;
        if rivals.is_empty() || self.is_already_stored(principal_id, bundle).await? {
            return Ok(None);
        }
        let stored = self.stored_entries(principal_id, None).await?;
        let mut held = HeldCache::new();
        for rival in &rivals {
            let at = rival.tip.sequence;
            let Some(ReplayedLine {
                mut principal,
                line,
                mut line_commits,
            }) = self
                .replay_line(principal_id, genesis, &stored, &rivals, rival)
                .await?
            else {
                continue;
            };
            // `bundle` is an arrival, and passed the revoke gate as one
            // ([`StorageEngine::refuse_dead`], SPEC 6.4); the held line above is not
            // judged again.
            let Ok(embedded) = self
                .follow_held(principal_id, &mut principal, bundle, &mut held)
                .await
            else {
                continue;
            };
            let Ok(Some(next)) =
                Self::build_commit(&mut principal, bundle, principal_id, at + 1).await
            else {
                continue;
            };
            let next_commit = next.commit;
            // `bundle` resolves the fork only where the fork rule over the
            // held commits plus it is Active on `bundle` ([`assessment`]);
            // otherwise its line is kept as evidence (an extended rival and
            // an extended canonical branch are both out of compliance).
            // It passed the revoke gate on arrival ([`StorageEngine::refuse_dead`]).
            let before = self.held(principal_id).await?;
            let next_id = next_commit.primary()?.commit_id.to_string();
            let mut after = before.clone();
            after.push(held_of(&next_commit, &embedded)?);
            let after = self.assessed(principal_id, &after).await?;
            if after.consensus == Consensus::Error || after.heads != [next_id] {
                if self.assessed(principal_id, &before).await?.consensus == Consensus::Error {
                    // SPEC 15.5: it leaves nothing standing, so it is
                    // refused as the Error gate refuses; kept as evidence
                    // only where a slot is left.
                    self.keep_evidence(bundle, next_commit, &embedded).await;
                    return Err(EngineError::Errored {
                        principal_id: principal_id.clone(),
                    });
                }
                self.keep_branch(bundle, next_commit, &embedded).await?;
                return Ok(None);
            }
            return self
                .promote_branch(
                    principal_id,
                    genesis,
                    &line,
                    &mut line_commits,
                    Some((bundle, next_commit, &embedded)),
                )
                .await
                .map(Some);
        }
        Ok(None)
    }

    /// Make the retained `line`'s branch the canonical chain, extended by
    /// `next` where there is one (a resolving commit, [`Self::resolve_fork`])
    /// or ending at the line's last commit (a resync PoP selected it,
    /// [`Self::submit_resync`]). Each canonical commit it displaces is
    /// retained as a branch, whether the displaced chain is longer or
    /// shorter than the line.
    pub(super) async fn promote_branch(
        &self,
        principal_id: &PrincipalGenesis,
        genesis: &crate::Genesis,
        line: &[Retained],
        line_commits: &mut [IndexableCommit],
        next: Option<(&WireBundle, IndexableCommit, &[EmbeddedPin])>,
    ) -> Result<IngestResult, EngineError> {
        let Some(base) = line.first().map(|r| r.tip.sequence) else {
            return Err(EngineError::InvalidInput(
                "a promotion names no retained commit".into(),
            ));
        };
        // The line's blobs are already stored behind its branch manifests;
        // only the chain index needs them named.
        for (r, commit) in line.iter().zip(line_commits.iter_mut()) {
            commit.manifest = Some(r.manifest);
            commit.blob_hashes = r.blobs.clone();
            for (coz, hash) in commit.cozies.iter_mut().zip(&r.blobs) {
                coz.blob_hash = *hash;
            }
        }
        let displaced_chain = self.chain(principal_id, Some(base), None).await?;
        // A line that extends the chain's own tip displaces nothing.
        if displaced_chain.is_empty()
            && self
                .indexer
                .get_tip(principal_id)
                .await?
                .is_none_or(|tip| tip.commit_count != base)
        {
            return Err(EngineError::NotFound(format!(
                "no commit at {base} of {principal_id}"
            )));
        }
        let mut displaced = Vec::with_capacity(displaced_chain.len());
        for c in &displaced_chain {
            displaced.push(row_of_indexed(self, c).await?);
        }

        // The displaced commits are blobs already held, retained in the
        // line's place and never counted against a signer's quota: a quota
        // a thief can fill must never refuse the owner's resolution. A
        // chain and a line of unequal length trade places all the same;
        // what the retained set gains is commits the principal once had as
        // its chain.

        // Claims first, so a refusal leaves no manifest behind; the alias
        // locks make the check and the writes below one step. The line is
        // not checked: it was verified when retained and sits where the
        // displaced chain is, which `check_commit` refuses as a rival.
        let mut claimants: Vec<&IndexableCommit> = line_commits.iter().collect();
        claimants.extend(next.as_ref().map(|(_, commit, _)| commit));
        let alias_locks = self.alias_locks(&claimants);
        let mut _alias_guards = Vec::with_capacity(alias_locks.len());
        for lock in &alias_locks {
            _alias_guards.push(lock.lock().await);
        }
        let token = DeriveToken::new();
        // A resolving commit at a position the displaced chain holds is
        // the chain's replacement there, not a rival of it: the index's
        // rival refusal would refuse every such resolution, and the
        // replacement below withdraws what it displaces.
        let past_chain = base.saturating_add(displaced_chain.len() as u64);
        if let Some((_, next, _)) = next.as_ref().filter(|(_, c, _)| c.sequence >= past_chain) {
            self.indexer.check_commit(next, &token).await?;
        }

        // I1 order: the resolving commit is the one new record. A walk of
        // the blobs then picks the same chain this replaces.
        let next_seen = self.receipt_time()?;
        let next = match next {
            Some((bundle, next, embedded)) => {
                let (next, manifest_hash) = self
                    .store_blobs_and_manifest(bundle, next, next_seen, embedded)
                    .await?;
                self.persist_record().await?;
                self.note_self_revokes(&next, next_seen, manifest_hash)
                    .await?;
                Some((bundle, next, manifest_hash, embedded))
            },
            None => None,
        };
        let mut chain = line_commits.to_vec();
        chain.extend(next.iter().map(|(_, next, ..)| next.clone()));
        self.indexer
            .replace_chain_from(principal_id, base, &chain, &token)
            .await?;

        // The line is the chain now and the commits it displaced are the
        // rivals: a crash between these writes leaves rows a rebuild
        // reconciles with the blobs.
        for r in line {
            self.indexer
                .drop_branch(principal_id, &labelled("commit id", &r.tip.tip)?, &token)
                .await?;
        }
        for row in &displaced {
            self.indexer.keep_branch(principal_id, row, &token).await?;
        }
        // The key timeline changed under the held actions: one signed by a
        // key only the displaced chain had is no longer admitted.
        if !displaced.is_empty() {
            self.drop_unreplayable_actions(principal_id, genesis)
                .await?;
        }
        let head = chain.last().ok_or_else(|| {
            EngineError::InvalidInput("a promotion names no retained commit".into())
        })?;
        Ok(IngestResult {
            principal_id: principal_id.clone(),
            blob_hashes: head.blob_hashes.clone(),
            manifest_hash: next.as_ref().map(|(_, _, hash, _)| *hash),
            tip: Some(CommittedTip::of(head)?),
        })
    }

    /// Replay `line` onto the held commit its first commit extends, each
    /// commit through the admission path's own [`Self::build_commit`]: the
    /// canonical states in turn, then each retained rival's. The replay
    /// ends at the commit whose Principal Root is `target`; commits past
    /// it are not read, so a peer's whole chain from a fork can be offered
    /// as the line to any tip on it. `None` when no held commit takes it,
    /// or the line never reaches `target`. Caller holds the principal's
    /// write lock.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn attach_line(
        &self,
        principal_id: &PrincipalGenesis,
        genesis: &crate::Genesis,
        stored: &StoredChain,
        rivals: &[Retained],
        tip: &cyphr::PrincipalState,
        line: &[WireBundle],
        target: &str,
    ) -> Result<Option<Attached>, EngineError> {
        let Some(first) = line.first() else {
            return Ok(None);
        };
        let Some(signers) = self.tx_signers(principal_id, tip, first, &[]).await? else {
            return Ok(None);
        };
        let mut walk = None;
        let mut held = HeldCache::new();
        for position in 0..=stored.entries.len() {
            let at = self
                .state_after(principal_id, genesis, stored, position, &mut walk)
                .await?;
            if signers_present(at.state(), &signers)
                && let Some(attached) = self
                    .try_line(principal_id, &at, position as u64, line, target, &mut held)
                    .await?
            {
                return Ok(Some(attached));
            }
        }
        for rival in rivals {
            let Some(replayed) = self
                .replay_line(principal_id, genesis, stored, rivals, rival)
                .await?
            else {
                continue;
            };
            let sequence = rival.tip.sequence + 1;
            if let Some(attached) = self
                .try_line(
                    principal_id,
                    &replayed.principal,
                    sequence,
                    line,
                    target,
                    &mut held,
                )
                .await?
            {
                return Ok(Some(attached));
            }
        }
        Ok(None)
    }

    /// `line` replayed over `parent`, its first commit at `sequence`, up to
    /// the commit whose Principal Root is `target`: `None` at the first
    /// commit that does not verify, or when none reaches `target`.
    pub(super) async fn try_line(
        &self,
        principal_id: &PrincipalGenesis,
        parent: &cyphr::Principal,
        sequence: u64,
        line: &[WireBundle],
        target: &str,
        held: &mut HeldCache<S>,
    ) -> Result<Option<Attached>, EngineError> {
        let mut principal = parent.fork().await?;
        let mut commits = Vec::with_capacity(line.len());
        for (i, bundle) in line.iter().enumerate() {
            let Ok(embedded) = self
                .follow_held(principal_id, &mut principal, bundle, held)
                .await
            else {
                return Ok(None);
            };
            let Ok(Some(build)) =
                Self::build_commit(&mut principal, bundle, principal_id, sequence + i as u64).await
            else {
                return Ok(None);
            };
            let StagedBuild { commit, staged, .. } = build;
            if staged.commit().await.is_err() {
                return Ok(None);
            }
            commits.push((commit, embedded));
            if principal.pr_tagged().is_ok_and(|pr| pr == target) {
                return Ok(Some(Attached { principal, commits }));
            }
        }
        Ok(None)
    }

    /// Keep a commit refused because the principal is in Error, as
    /// evidence ([`Self::keep_branch`]), within the branch limits. The
    /// refusal stands for Error whether or not it is kept: a full quota or
    /// a storage fault is logged, never answered in its place.
    pub(super) async fn keep_evidence(
        &self,
        bundle: &WireBundle,
        commit: IndexableCommit,
        embedded: &[EmbeddedPin],
    ) {
        let principal_id = commit.principal_id.clone();
        if let Err(err) = self.keep_branch(bundle, commit, embedded).await {
            tracing::warn!(
                principal = %principal_id,
                error = %err,
                "could not keep a commit refused in Error; answering the Error refusal"
            );
        }
    }

    /// Whether `bundle` is, byte for byte and in its grouping, a commit this engine already
    /// holds: on the canonical chain or retained as a rival. Such a bundle
    /// is nobody's rival at any other position, since its arrow binds
    /// exactly one `pre`, so it settles with no replay and no clone. This
    /// is the cheap check made before any state is cloned: the arrow binds
    /// `pre` only through the post-state root, which cannot be recomputed
    /// without applying the bundle, so a hash identity is the one sound
    /// filter that needs no state.
    pub(super) async fn is_already_stored(
        &self,
        principal_id: &PrincipalGenesis,
        bundle: &WireBundle,
    ) -> Result<bool, EngineError> {
        let hashes: Vec<Blake3Hash> = bundle
            .cozies()
            .map(|b| Blake3Hash::from_bytes(*blake3::hash(b).as_bytes()))
            .collect();
        // The same cozies grouped otherwise are another commit (its arrow
        // binds another TMR), so the grouping is part of the identity.
        let shape = Shape::of(bundle);
        if self.is_retained(principal_id, &hashes, &shape).await? {
            return Ok(true);
        }
        // A chain commit made of these blobs holds the bundle's last coz,
        // and the index names every position that coz is held at: those
        // commits are read, never the chain.
        let Some(last) = hashes.last() else {
            return Ok(false);
        };
        if !self.indexer.is_blob_indexed(last).await? {
            return Ok(false);
        }
        let Ok(decoded) = bundle.decode() else {
            return Ok(false);
        };
        let Some(coz) = decoded.cozies().last() else {
            return Ok(false);
        };
        // The index files a coz under its czd in its own hash family.
        let mut positions = std::collections::BTreeSet::new();
        let Ok(digest) = TaggedDigest::new(coz.hash_alg(), coz.czd().as_bytes().to_vec()) else {
            return Ok(false);
        };
        for holder in self.indexer.resolve_digest_holders(&digest).await? {
            if holder.principal_id.as_ref() == Some(principal_id)
                && let Some(at) = holder.sequence
            {
                positions.insert(at);
            }
        }
        for at in positions {
            let there = self.chain(principal_id, Some(at), Some(at)).await?;
            for c in &there {
                if c.blob_hashes == hashes && self.frame(c).await?.is_some_and(|f| f.shape == shape)
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Store a verified rival `commit` and its blobs behind
    /// [`BRANCH_MANIFEST_PREFIX`] and list it. A commit past the canonical
    /// head (one refused while the principal is in Error) is kept the same
    /// way. A rival that is the
    /// canonical commit or an already-kept branch is a no-op; one that
    /// opens a line past a key's [`BRANCH_PER_KEY`] or the principal's
    /// [`BRANCH_LIMIT`], or extends a line past [`BRANCH_DEPTH`], is
    /// [`EngineError::BranchLimit`] and stores nothing.
    pub(super) async fn keep_branch(
        &self,
        bundle: &WireBundle,
        commit: IndexableCommit,
        embedded: &[EmbeddedPin],
    ) -> Result<(), EngineError> {
        self.keep_branch_with(bundle, commit, embedded, false).await
    }

    /// Whether retaining `commit` (and `also`, the extension offered with
    /// it) moves the principal's consensus or fork point: the test of
    /// rule X, run over the held commits plus the offer.
    pub(super) async fn changes_verdict(
        &self,
        principal_id: &PrincipalGenesis,
        offer: &[(&IndexableCommit, &[EmbeddedPin])],
    ) -> Result<bool, EngineError> {
        let lowest = offer.iter().map(|(c, _)| c.sequence).min();
        let before = self
            .assessed(principal_id, &self.held_with(principal_id, lowest).await?)
            .await?;
        let mut held = self.held_with(principal_id, lowest).await?;
        for (commit, embedded) in offer {
            held.push(held_of(commit, embedded)?);
        }
        let after = self.assessed(principal_id, &held).await?;
        Ok(after.consensus != before.consensus || after.fork_point != before.fork_point)
    }

    /// [`Self::keep_branch`], where `force` skips the caps (rule X has
    /// already found the offer changes the standing or the fork point). A
    /// single commit the caps would refuse is kept all the same when it
    /// changes either; a forced commit counts toward the quotas.
    pub(super) async fn keep_branch_with(
        &self,
        bundle: &WireBundle,
        commit: IndexableCommit,
        embedded: &[EmbeddedPin],
        force: bool,
    ) -> Result<(), EngineError> {
        let tip = commit.primary()?.commit_id.to_string();
        let canonical = self
            .chain(
                &commit.principal_id,
                Some(commit.sequence),
                Some(commit.sequence),
            )
            .await?;
        if canonical.first().is_some_and(|c| c.commit_id == tip) {
            return Ok(());
        }
        let signer = commit_signer(&commit)?;
        let rows = self.retained_rows(&commit.principal_id).await?;
        // This very commit is already retained.
        if rows
            .iter()
            .any(|b| b.id.to_string() == tip && b.sequence == commit.sequence)
        {
            return Ok(());
        }
        let capped = !force && !has_slot(&rows, &held_of(&commit, embedded)?, &signer)?;
        if capped
            && !self
                .changes_verdict(&commit.principal_id, &[(&commit, embedded)])
                .await?
        {
            return Err(EngineError::BranchLimit {
                key: signer.to_b64(),
            });
        }
        let seen = self.receipt_time()?;
        let principal_id = commit.principal_id.clone();
        let (stored, manifest) = self
            .store_manifest(bundle, commit, RecordKind::BranchManifest, seen, embedded)
            .await?;
        // A retained rival makes the principal Error, and an attestor signs
        // a held statement over its heads (and their first-seen times) the
        // moment it is listed. A power cut that erased the rival would
        // restart the principal Active at the same height, to sign again
        // over different heads: durable before it is visible.
        self.persist_record().await?;
        self.note_self_revokes(&stored, seen, manifest).await?;
        self.indexer
            .keep_branch(
                &principal_id,
                &row_of(&stored, seen, manifest, embedded)?,
                &DeriveToken::new(),
            )
            .await?;
        // The retained set just changed, which can lower where the fork rule
        // reads from: read it now, under the write lock, so no reader pays
        // for it. A failure is the next reader's to meet.
        let _ = self.held(&principal_id).await;
        Ok(())
    }

    /// How many stored commits retention has replayed so far: the cost
    /// refused bundles have put on this engine. Exposed so a test can pin
    /// that an unauthenticated bundle costs none.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn retention_replays(&self) -> u64 {
        self.counters.get(Counter::RetentionReplays)
    }

    /// How many positions retention has tried a bundle at so far (the
    /// positions where the bundle's signers were active).
    #[cfg(any(test, feature = "test-utils"))]
    pub fn retention_trials(&self) -> u64 {
        self.counters.get(Counter::RetentionTrials)
    }

    /// Every branch head of a principal: the canonical chain's tip
    /// (`canonical`, the commit [`Self::get_tip`] reports) and each
    /// retained rival, by position (the canonical head first at a shared
    /// position).
    ///
    /// A rival is a commit that verified at its `pre` but took a position
    /// the chain already held, so it was refused as the tip
    /// ([`Self::submit_commit`]) and kept as evidence of a fork. A
    /// principal that is not stored is [`EngineError::NotFound`].
    #[tracing::instrument(skip(self))]
    pub async fn list_branches(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> Result<Vec<BranchTip>, EngineError> {
        self.ensure_healed().await?;
        let principal_id = self.canonical_principal_id(principal_id).await?;
        let not_stored = || EngineError::NotFound(format!("principal {principal_id} not found"));
        let tip = self
            .indexer
            .get_tip(&principal_id)
            .await?
            .ok_or_else(not_stored)?;
        let last = match tip.commit_count {
            0 => return Err(not_stored()),
            count => count - 1,
        };
        let head = self
            .chain(&principal_id, Some(last), Some(last))
            .await?
            .into_iter()
            .next()
            .ok_or_else(not_stored)?;
        let seen = self.seen_of(&head).await?;
        let mut branches = vec![BranchTip {
            tip: head.commit_id,
            pre: head.pre,
            sequence: head.sequence,
            canonical: true,
            seen,
        }];
        branches.extend(
            self.retained_rows(&principal_id)
                .await?
                .iter()
                .map(tip_of_row),
        );
        branches.sort_by(|a, b| {
            (a.sequence, !a.canonical, &a.tip).cmp(&(b.sequence, !b.canonical, &b.tip))
        });
        Ok(branches)
    }

    /// Whether the principal is in Error by the protocol ([`in_error`]),
    /// computed from the commits the engine holds, canonical and retained,
    /// and the revocations it holds, so a live engine and one rebuilt from
    /// the blobs answer alike. `false` for a principal that is not stored.
    /// No [`Recovery`] is consulted: what the engine admits is the protocol
    /// alone.
    pub async fn is_errored(&self, principal_id: &PrincipalGenesis) -> Result<bool, EngineError> {
        Ok(self.assess(principal_id).await?.consensus == Consensus::Error)
    }

    /// The principal's forks by the protocol ([`Assessment`]), from the
    /// commits the engine holds, canonical and retained, and the
    /// revocations it holds: the rule [`Self::is_errored`] reads, with the
    /// live heads and settled forks a viewer reports. A principal that is
    /// not stored has no heads and no forks.
    pub async fn assess(&self, principal_id: &PrincipalGenesis) -> Result<Assessment, EngineError> {
        self.ensure_healed().await?;
        let principal_id = self.canonical_principal_id(principal_id).await?;
        let held = self.held(&principal_id).await?;
        self.assessed(&principal_id, &held).await
    }

    /// The principal's fork point and heads while it is in Error, `None`
    /// while Active or not stored: what a reader is told in place of a tip.
    /// From the held commits alone, so a live engine and one rebuilt from
    /// the blobs answer alike (I1).
    pub async fn error_state(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> Result<Option<ErrorState>, EngineError> {
        self.ensure_healed().await?;
        let principal_id = self.canonical_principal_id(principal_id).await?;
        Ok(self
            .error_state_of(&principal_id)
            .await?
            .map(|(fork_point, heads)| ErrorState { fork_point, heads }))
    }

    /// Whether the held commit `child_id` extends the held commit
    /// `parent_id` of `principal_id` (its `pre` is the parent's Principal
    /// Root, one position up), read over the commits the fork rule reads.
    /// `None` when either is not among them, canonical or retained.
    pub async fn extends(
        &self,
        principal_id: &PrincipalGenesis,
        parent_id: &str,
        child_id: &str,
    ) -> Result<Option<bool>, EngineError> {
        self.ensure_healed().await?;
        let principal_id = self.canonical_principal_id(principal_id).await?;
        let held = self.held(&principal_id).await?;
        let find = |id: &str| held.iter().find(|h| h.id().to_string() == id);
        let (Some(parent), Some(child)) = (find(parent_id), find(child_id)) else {
            return Ok(None);
        };
        Ok(Some(child.extends(parent)))
    }

    /// Whether the engine holds the commit `commit_id` of `principal_id`,
    /// on its canonical chain or as a retained branch. `false` for a
    /// principal that is not stored.
    pub async fn holds_commit(
        &self,
        principal_id: &PrincipalGenesis,
        commit_id: &str,
    ) -> Result<bool, EngineError> {
        self.ensure_healed().await?;
        let principal_id = self.canonical_principal_id(principal_id).await?;
        if self
            .retained_rows(&principal_id)
            .await?
            .iter()
            .any(|r| r.id.to_string() == commit_id)
        {
            return Ok(true);
        }
        // On the canonical chain: the index names the position a commit id
        // is held at, and the commit there is read to confirm it.
        let Ok(digest) = commit_id.parse::<TaggedDigest>() else {
            return Ok(false);
        };
        for holder in self.indexer.resolve_digest_holders(&digest).await? {
            if holder.principal_id.as_ref() != Some(&principal_id) {
                continue;
            }
            let Some(at) = holder.sequence else { continue };
            let there = self.chain(&principal_id, Some(at), Some(at)).await?;
            if there.first().is_some_and(|c| c.commit_id == commit_id) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether a peer's attested `head` is bound to the branch `line` of
    /// the patch it served, judged against what this engine holds. `line`
    /// is the commit ids of the branch's entries, oldest first, and
    /// `refused_by_cap` says, for each, whether offering it was answered by
    /// the retention caps ([`EngineError::BranchLimit`] or
    /// [`EngineError::Errored`]). All of:
    ///
    /// 1. `head` is the last entry of `line`;
    /// 2. the entries of `line` this engine holds chain, each extending the held entry before it
    ///    ([`Held::extends`]);
    /// 3. if this engine does not hold `head`, it holds the line to the cap (its first entry off
    ///    its own chain, and the entry after it if there is one), and every entry past the cap is
    ///    one it does not hold and the cap refused.
    ///
    /// What this does not check is that entries this engine does not hold
    /// chain to each other: a commit's `pre` is bound only inside its
    /// arrow. The harm is bounded: this engine's own standing and fork
    /// point do not depend on it.
    ///
    /// # Errors
    ///
    /// [`EngineError::InvalidInput`] when `refused_by_cap` is not one entry
    /// per entry of `line`; a store fault is returned, never read as "not
    /// held".
    pub async fn head_is_bound(
        &self,
        principal_id: &PrincipalGenesis,
        head: &TaggedDigest,
        line: &[TaggedDigest],
        refused_by_cap: &[bool],
    ) -> Result<bool, EngineError> {
        if refused_by_cap.len() != line.len() {
            return Err(EngineError::InvalidInput(format!(
                "{} cap answers for a line of {}",
                refused_by_cap.len(),
                line.len()
            )));
        }
        if line.last() != Some(head) {
            return Ok(false);
        }
        self.ensure_healed().await?;
        let principal_id = self.canonical_principal_id(principal_id).await?;
        let mut held = Vec::with_capacity(line.len());
        for id in line {
            held.push(self.holds_commit(&principal_id, &id.to_string()).await?);
        }
        let window = self.held(&principal_id).await?;
        let find = |id: &TaggedDigest| window.iter().find(|h| h.id() == id);
        for (i, pair) in line.windows(2).enumerate() {
            if held[i] && held[i + 1] {
                let chained = find(&pair[0])
                    .zip(find(&pair[1]))
                    .is_some_and(|(parent, child)| child.extends(parent));
                if !chained {
                    return Ok(false);
                }
            }
        }
        if held.last().copied().unwrap_or(false) {
            return Ok(true);
        }
        let rivals: Vec<String> = self
            .retained_rows(&principal_id)
            .await?
            .iter()
            .map(|r| r.id.to_string())
            .collect();
        let on_chain = |i: usize| held[i] && !rivals.contains(&line[i].to_string());
        let Some(first_off) = (0..line.len()).find(|&i| !on_chain(i)) else {
            return Ok(false);
        };
        let cap = self.branch_depth();
        let line_held = held[first_off] && held.get(first_off + 1).is_none_or(|h| *h);
        let mut past = (first_off + cap..line.len()).peekable();
        let answered = past.peek().is_some() && past.all(|i| !held[i] && refused_by_cap[i]);
        Ok(line_held && answered)
    }

    pub(super) async fn error_state_of(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> Result<Option<(ForkPoint, Vec<HeldHead>)>, EngineError> {
        let held = self.held(principal_id).await?;
        let assessed = self.assessed(principal_id, &held).await?;
        let Some(fork_point) = assessed.fork_point else {
            return Ok(None);
        };
        let by_id: HashMap<String, &Held> = held.iter().map(|h| (h.id().to_string(), h)).collect();
        let retained = self.retained_rows(principal_id).await?;
        let mut heads = Vec::with_capacity(assessed.heads.len());
        for id in &assessed.heads {
            // Heads are drawn from `held` by `assessment`, so each is in
            // `by_id`; a miss is an inconsistency, reported, not a panic.
            let head = by_id.get(id).ok_or_else(|| {
                EngineError::NotFound(format!("head {id} of {principal_id} is not held"))
            })?;
            let held_since = match retained.iter().find(|r| r.id.to_string() == *id) {
                Some(r) => r.seen,
                None => {
                    let at = head.position();
                    let there = self.chain(principal_id, Some(at), Some(at)).await?;
                    let c = there.first().ok_or_else(|| {
                        EngineError::NotFound(format!("no commit of {principal_id} at {at}"))
                    })?;
                    self.seen_of(c).await?
                },
            };
            heads.push(HeldHead {
                commit_id: id.clone(),
                sequence: head.position(),
                held_since,
            });
        }
        Ok(Some((fork_point, heads)))
    }

    /// Each branch from the fork point to its head: a commit is read
    /// from the canonical chain when the index holds it, else from the
    /// retained rival of that id.
    pub(super) async fn branches_of(
        &self,
        principal_id: &PrincipalGenesis,
        fork_point: &ForkPoint,
        heads: &[HeldHead],
    ) -> Result<Vec<PatchBranch>, EngineError> {
        // Each line is walked down to the fork point and no further.
        let held = self.held_from(principal_id, fork_point.height).await?;
        let chain = self
            .chain(principal_id, Some(fork_point.height), None)
            .await?;
        let retained = self.retained(principal_id).await?;
        let indexed_head = self
            .indexer
            .get_tip(principal_id)
            .await?
            .map(|tip| tip.commit_id);
        let mut branches = Vec::with_capacity(heads.len());
        for head in heads {
            // The line from the head down to the fork point, then flipped.
            let mut line: Vec<&Held> = Vec::new();
            let mut at = held.iter().find(|h| h.id().to_string() == head.commit_id);
            while let Some(h) = at.filter(|h| h.position() >= fork_point.height) {
                line.push(h);
                at = parent_of(&held, h);
            }
            line.reverse();
            let mut entries = Vec::with_capacity(line.len());
            for h in line {
                let bundle = match chain.iter().find(|c| c.commit_id == h.id().to_string()) {
                    Some(c) => self.commit_bundle(principal_id, c).await?,
                    None => {
                        let r = retained
                            .iter()
                            .find(|r| r.tip.tip == h.id().to_string())
                            .ok_or_else(|| {
                                EngineError::NotFound(format!(
                                    "branch commit {} of {principal_id} is neither indexed nor \
                                     retained",
                                    h.id()
                                ))
                            })?;
                        retained_commit(r, self.read_blobs(&r.blobs).await?)?
                    },
                };
                entries.push(BranchEntry {
                    commit_id: h.id().to_string(),
                    sequence: h.position(),
                    pr: h.pr().to_string(),
                    bundle,
                });
            }
            branches.push(PatchBranch {
                head: head.commit_id.clone(),
                canonical: indexed_head.as_deref() == Some(head.commit_id.as_str()),
                entries,
            });
        }
        Ok(branches)
    }

    /// [`assessment`] of `held` with the PoPs this engine holds for
    /// `principal_id`: the one rule every fork read here applies.
    pub(super) async fn assessed(
        &self,
        principal_id: &PrincipalGenesis,
        held: &[Held],
    ) -> Result<Assessment, EngineError> {
        Ok(assessment(held, &self.asserted(principal_id).await?))
    }

    /// The commits the engine holds for `principal_id` that its forks are
    /// read from ([`assessment`]): every retained branch, and the canonical
    /// chain from one position below the lowest of them, or its tip alone
    /// when none is retained.
    ///
    /// The canonical chain below that has one commit at each position and
    /// no retained commit beside or above it, so it holds no head, no fork,
    /// and no point where two lines part: [`assessment`] over this is its
    /// answer over every held commit, whose fork point, where the lines
    /// share anything, is at or above the first commit read here. Reading
    /// the fork state so costs the depth of the fork, not the length of the
    /// history, on every write and every read of a tip or a proof. Both
    /// inputs are caches rebuilt from the blobs (I1), and nothing else is
    /// kept for it.
    pub(super) async fn held(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> Result<Vec<Held>, EngineError> {
        self.held_with(principal_id, None).await
    }

    /// [`Self::held`] read as if a commit at position `offer` were
    /// retained too: the window reaches one below it, so the fork rule can
    /// be run over the held commits plus that offer.
    pub(super) async fn held_with(
        &self,
        principal_id: &PrincipalGenesis,
        offer: Option<u64>,
    ) -> Result<Vec<Held>, EngineError> {
        let rivals = self.held_rivals(principal_id).await?;
        let lowest_retained = rivals.iter().map(Held::position).chain(offer).min();
        let Some(tip) = self.indexer.get_tip(principal_id).await? else {
            return self.held_from(principal_id, 0).await;
        };
        let last = tip.commit_count.saturating_sub(1);
        let from = assessed_from(lowest_retained, last);
        let mut held = self
            .canonical_held(
                principal_id,
                from,
                tip.commit_count,
                &tip.commit_id,
                lowest_retained.is_some(),
            )
            .await?;
        held.extend(rivals);
        if self.kept.shadow() {
            let fresh = self.held_from(principal_id, from).await?;
            let (kept, cold) = (
                self.assessed(principal_id, &held).await?,
                self.assessed(principal_id, &fresh).await?,
            );
            if format!("{kept:?}") != format!("{cold:?}") {
                self.counters.bump(Counter::KeptDivergences);
                let why = format!(
                    "kept fork assessment of {principal_id} at {} differs from a fresh read",
                    tip.commit_id
                );
                tracing::error!("{why}");
                return Err(EngineError::Storage(why));
            }
        }
        Ok(held)
    }

    /// The canonical commits of `principal_id` from position `from` to its
    /// tip (`count` commits, the last `tip_id`), from the [`ForkCache`] where
    /// it still holds them (only for a principal with a retained rival, `keep`): the tip itself, or
    /// a prefix the new commits link to, which then reads only those. Anything else is read whole.
    pub(super) async fn canonical_held(
        &self,
        principal_id: &PrincipalGenesis,
        from: u64,
        count: u64,
        tip_id: &str,
        keep: bool,
    ) -> Result<Vec<Held>, EngineError> {
        // With no retained rival the read is the head alone, one row: not
        // worth an entry, which an anonymous reader of every principal could
        // otherwise fill.
        if !keep {
            return self.held_canonical_from(principal_id, from).await;
        }
        let cached = self.branches.cached_fork(principal_id, from, count, tip_id);
        let mut canonical = match cached {
            Some(c) if c.count == count && c.same_tip => c.canonical,
            Some(c) if c.count < count => {
                let new = self.held_canonical_from(principal_id, c.count).await?;
                if new
                    .first()
                    .zip(c.canonical.last())
                    .is_some_and(|(next, last)| next.extends(last))
                {
                    let mut canonical = c.canonical;
                    canonical.extend(new);
                    canonical
                } else {
                    self.held_canonical_from(principal_id, from).await?
                }
            },
            _ => self.held_canonical_from(principal_id, from).await?,
        };
        // Only what the fork rule reads is kept: a principal with no rival
        // holds its head alone.
        let skip = canonical
            .iter()
            .position(|h| h.position() >= from)
            .unwrap_or(canonical.len());
        canonical.drain(..skip);
        self.branches
            .cache_fork(principal_id, from, count, tip_id, &canonical);
        Ok(canonical)
    }

    /// The canonical commits from position `from` up, as read from the
    /// index.
    pub(super) async fn held_canonical_from(
        &self,
        principal_id: &PrincipalGenesis,
        from: u64,
    ) -> Result<Vec<Held>, EngineError> {
        let chain = self.chain(principal_id, Some(from), None).await?;
        let mut held = Vec::with_capacity(chain.len());
        for c in chain {
            let frame = self.frame(&c).await?.ok_or_else(|| {
                EngineError::Indexer(crate::index::IndexerError::Consistency(format!(
                    "index commit {} of {principal_id} has no commit manifest",
                    c.commit_id
                )))
            })?;
            held.push(held_stored(
                c.sequence,
                labelled("commit id", &c.commit_id)?,
                c.pre
                    .as_deref()
                    .map(|pre| labelled("pre", pre))
                    .transpose()?,
                labelled("pr", &c.pr)?,
                signed_thumbprints(&frame.signed)?,
                frame
                    .keys
                    .iter()
                    .map(|k| thumbprint_of(&k.tmb))
                    .collect::<Result<_, _>>()?,
                !frame.embedded.is_empty(),
            )?);
        }
        Ok(held)
    }

    /// Every retained branch of `principal_id`, and its canonical chain
    /// from position `from` up.
    pub(super) async fn held_from(
        &self,
        principal_id: &PrincipalGenesis,
        from: u64,
    ) -> Result<Vec<Held>, EngineError> {
        let mut held = self.held_canonical_from(principal_id, from).await?;
        held.extend(self.held_rivals(principal_id).await?);
        Ok(held)
    }

    /// Every fork of a principal the store can prove: for each retained
    /// rival, the canonical commit it took the position of and the rival
    /// itself, as wire blobs. A principal that is not stored is
    /// [`EngineError::NotFound`]; a principal never forked yields none.
    #[tracing::instrument(skip(self))]
    pub async fn fork_evidence(
        &self,
        principal_id: &PrincipalGenesis,
    ) -> Result<(PrincipalGenesis, Vec<ForkEvidence>), EngineError> {
        self.ensure_healed().await?;
        let principal_id = self.canonical_principal_id(principal_id).await?;
        if self.indexer.get_tip(&principal_id).await?.is_none() {
            return Err(EngineError::NotFound(format!(
                "principal {principal_id} not found"
            )));
        }
        let rivals = self.retained(&principal_id).await?;
        let mut out = Vec::with_capacity(rivals.len());
        for rival in rivals {
            let at = rival.tip.sequence;
            let chain = self.chain(&principal_id, Some(at), Some(at)).await?;
            let Some(canonical) = chain.first() else {
                continue;
            };
            let rival_bundle = retained_commit(&rival, self.read_blobs(&rival.blobs).await?)?;
            out.push(ForkEvidence {
                sequence: at,
                pre: rival.tip.pre.clone(),
                canonical: self.commit_bundle(&principal_id, canonical).await?,
                rival: rival_bundle,
                canonical_seen: self.seen_of(canonical).await?,
                rival_seen: rival.tip.seen,
            });
        }
        out.sort_by(|a, b| {
            let key = |e: &ForkEvidence| {
                (
                    e.sequence,
                    e.rival
                        .wire()
                        .cozies()
                        .map(<[u8]>::to_vec)
                        .collect::<Vec<_>>(),
                )
            };
            key(a).cmp(&key(b))
        });
        Ok((principal_id, out))
    }
}

/// The commit a retained branch stored as `blobs`: grouped by its shape and
/// held only as a commit.
fn retained_commit(retained: &Retained, blobs: Vec<Vec<u8>>) -> Result<CommitWire, EngineError> {
    let wire = retained
        .shape
        .group(blobs, retained.keys.clone())
        .ok_or_else(|| {
            EngineError::MalformedBlob(
                "a retained branch's shape groups a different number of blobs".into(),
            )
        })?;
    CommitWire::try_from(wire).map_err(|e| {
        EngineError::MalformedBlob(format!("a retained branch's commit is no commit: {e}"))
    })
}
