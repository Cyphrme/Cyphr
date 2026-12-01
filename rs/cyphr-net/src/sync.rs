//! The pull step: one verifier procedure over the peers it chose.
//!
//! A peer here is a mirror of principal-signed objects, never a source of
//! truth, and a pinned one ([`crate::gossip`]). [`pull`] reads three things
//! from each chosen peer over its [`Connector`]: the heads it states
//! (`/tip`), the patch from the verifier's own tip (`/patch`), and the naked
//! revokes of the keys the verifier's record holds (`/revoked`). The
//! peer's own statements (its heads, and the tip a patch attests) count
//! only when the principal it was pinned as signed them; an answer that
//! does not verify refuses that peer for the round. Everything else is
//! replayed by the core from the verifier's own [`Record`], so what a peer
//! says changes the verdict only through commits and revokes whose
//! signatures verify:
//!
//! - **prefix-consistent**: the record becomes the longest verified chain;
//! - **two commits over one `pre`**: a [`ForkFinding`] naming both (SPEC 15.8). The record keeps
//!   the chain it held; a fork is evidence, never a merge (I2);
//! - **a verified naked revoke**: the key is inactive in the record from then on (SPEC 6.4);
//! - **a lower tip**: the peer is behind. The record never regresses.
//!
//! The anchor is the verifier's own and out of band: the genesis key, or
//! the genesis commit id ([`Anchor`]). A PG alone is not an anchor, because
//! one key set under different openers derives one PG from different
//! genesis commits, so the PG cannot tell the anchored chain from another
//! opener's.
//!
//! Peer heads are signed hints that decide what to fetch, never what to
//! believe: a head is compared with the commit ids the verifier already
//! replayed, and anything it names that the verifier does not hold is
//! fetched and replayed or ignored. A signed tip that names a commit the
//! peer's own served chain does not hold is refused.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use coz::Thumbprint;
use cyphr::eml::MemoryStorage;
use cyphr::fork::Held as HeldCommit;
use cyphr::principal::{Clock, system_clock};
use cyphr::proof::Root;
use cyphr::replay::WireBundle;
use cyphr::revoke::Cutoff;
use cyphr::{Commit, Key, Principal, PrincipalGenesis, StateDigest as _};
use serde::Deserialize as _;
use serde_json::Value;

use crate::connector::{BindingPolicy, Connector, Request};
use crate::evidence::{EvidenceFailure, pg_names, verify_fork_items};
use crate::exchange::ExchangeBundle;
use crate::extension::{ExtensionFailure, ExtensionOffer, confirm_extension, verify_extension_at};
use crate::gossip::{Attested, PinnedPeer};
use crate::patch::{
    ActionBundle, ENVELOPE_VERSION, PatchEntry, PatchFailure, PatchRequest, PeerKey, Statement,
    Step, VerifiedPatch, fetch_patch_keyed, percent_encode_query_value, replay_order,
};
use crate::peer::{EntryRefusal, PeerChain, PeerFailure, replay_entry};
use crate::report::{HeldReport, TipReport};
use crate::revoke::{RevokeFailure, verify_naked_revoke};

/// Most patch entries one pull replays from one peer; the same bound
/// [`PeerLimits`](crate::PeerLimits) defaults to.
pub const DEFAULT_PATCH_CAP: usize = 10_000;

/// Most evidence items read from one peer per pull. A principal with more
/// distinct forks than this is already in `Error`.
const MAX_EVIDENCE_ITEMS: usize = 32;

/// Keys asked about per `/revoked` request.
const REVOKE_BATCH: usize = 64;

/// Most resync proofs read from one peer's answer. A peer holds at most
/// one per commit it holds; the rest of a longer answer is not read, so a
/// peer cannot make a holder verify without bound.
pub const MAX_RESYNCS: usize = 256;

/// What the verifier holds out of band: the root a record replays from.
#[derive(Debug, Clone)]
pub enum Anchor {
    /// The genesis key. The record replays from the principal this key
    /// opens, so a chain opened by another key fails replay.
    GenesisKey(Key),
    /// The id of the genesis commit, as `ALG:digest`. The opener key is
    /// read from the genesis commit a peer serves, and the replayed commit
    /// must have exactly this id.
    GenesisCommit(String),
}

/// The verifier's own record of one principal: the chain it has replayed,
/// and the keys it has seen revoked. Built only from [`Record::new`],
/// [`Record::from_entries`], [`Record::resume`] and what [`pull`] verifies;
/// it never regresses.
pub struct Record {
    id: PrincipalGenesis,
    anchor: Anchor,
    clock: Clock,
    held: Option<Held>,
    /// Where the commits a [`resume`](Record::resume)d record holds only as
    /// verified state are stored.
    source: Option<Arc<dyn ChainSource>>,
    /// Naked-revoked keys, by thumbprint, each with its cutoff: the record's
    /// clock when it accepted the first revoke of the key.
    dead: BTreeMap<String, i64>,
    /// Commits this record has run through the core, whether the chain they
    /// built was kept or compared and dropped: what a pull cost in protocol
    /// checks, for a test or a metric to hold to "only what is new".
    replayed: AtomicU64,
}

struct Held {
    principal: Principal<MemoryStorage>,
    /// How many commits were verified before this record opened (its
    /// [`resume`](Record::resume) state): their entries are not held here,
    /// the record's [`ChainSource`] has them. 0 for a record built by
    /// replay.
    base: usize,
    /// The entries of the commits replayed since `base`, in chain order.
    entries: Vec<PatchEntry>,
    /// Every bundle replayed since the record opened, commits and
    /// action-only bundles, in replay order: what a holder that keeps the
    /// chain must store to catch up.
    log: Vec<WireBundle>,
}

/// Where the chain a resumed [`Record`] does not hold is stored. The
/// record needs it only to read the commits below a fork point, to check
/// a peer's evidence against; everything else it asks of its verified
/// state. What it reads is replayed by the core like anything a peer
/// serves, so the source is no more trusted than a peer.
pub trait ChainSource: Send + Sync {
    /// The first `count` stored commits, in chain order, or why they
    /// cannot be read.
    fn first(
        &self,
        count: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<PatchEntry>, String>> + Send + '_>>;
}

/// How far a record reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordTip {
    /// Commits held.
    pub commits: usize,
    /// The tip Principal Root, tagged (`ALG:digest`).
    pub pr: String,
    /// The tip commit's id, tagged.
    pub commit_id: String,
}

impl Record {
    /// An empty record of the principal `principal_id` (its PG), anchored
    /// at `anchor`. The first pull fills it.
    #[must_use]
    pub fn new(principal_id: &PrincipalGenesis, anchor: Anchor) -> Self {
        Self {
            id: principal_id.clone(),
            anchor,
            clock: system_clock,
            held: None,
            source: None,
            dead: BTreeMap::new(),
            replayed: AtomicU64::new(0),
        }
    }

    /// A record holding `entries` and the action-only bundles `actions`,
    /// replayed from `anchor`: how a holder that keeps the chain itself (a
    /// peer's store) opens a record to pull with.
    ///
    /// # Errors
    ///
    /// The [`PeerFailure`] of the first entry that does not replay from the
    /// anchor.
    pub async fn from_entries(
        principal_id: &PrincipalGenesis,
        anchor: Anchor,
        clock: Clock,
        entries: &[PatchEntry],
        actions: &[ActionBundle],
    ) -> Result<Self, PeerFailure> {
        let mut record = Self::new(principal_id, anchor).with_clock(clock);
        if !entries.is_empty() {
            record.held = Some(record.replay_full(entries, actions).await?);
        }
        Ok(record)
    }

    /// A record of `principal_id` that starts from `principal`, a state
    /// already verified (the engine's kept state, or a client's own), so
    /// a pull verifies only what is past its tip: O(new), where
    /// [`from_entries`](Self::from_entries) replays the chain. The anchor
    /// is the genesis commit the state itself holds.
    ///
    /// The commits the state covers are not held as entries, so
    /// [`entries`](Self::entries) and [`bundles_since`](Self::bundles_since)
    /// cover what the record replays after this, and `source` answers for
    /// the rest when a peer's fork evidence needs them.
    ///
    /// # Errors
    ///
    /// [`PeerFailure::PrincipalMismatch`] if `principal` is not the
    /// principal `principal_id` names, or holds no commit.
    pub fn resume(
        principal_id: &PrincipalGenesis,
        mut principal: Principal<MemoryStorage>,
        clock: Clock,
        source: Arc<dyn ChainSource>,
    ) -> Result<Self, PeerFailure> {
        let mut record = Self::new(principal_id, Anchor::GenesisCommit(String::new()));
        let mismatch = || PeerFailure::PrincipalMismatch {
            id: principal_id.clone(),
        };
        let genesis = principal
            .commit_at(0)
            .and_then(commit_id_of)
            .ok_or_else(mismatch)?;
        if !pg_names(&principal, &record.id) {
            return Err(mismatch());
        }
        principal.set_clock(clock);
        record.anchor = Anchor::GenesisCommit(genesis);
        record.clock = clock;
        record.source = Some(source);
        record.held = Some(Held {
            base: principal.commit_count(),
            principal,
            entries: Vec::new(),
            log: Vec::new(),
        });
        Ok(record)
    }

    /// How many commits this record has run through the core, over its
    /// lifetime. A pull of a record that already holds the chain adds only
    /// the commits past its tip; a rebuild adds the whole chain.
    #[must_use]
    pub fn replayed(&self) -> u64 {
        self.replayed.load(Ordering::Relaxed)
    }

    /// Replay with `clock` instead of the system clock (which reads 0 on
    /// wasm32).
    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// The tip the record holds; `None` before the first verified pull.
    #[must_use]
    pub fn tip(&self) -> Option<RecordTip> {
        let held = self.held.as_ref()?;
        Some(RecordTip {
            commits: held.principal.commit_count(),
            pr: held.principal.pr_tagged().ok()?,
            commit_id: held.principal.commits().last().and_then(commit_id_of)?,
        })
    }

    /// The anchor the record replays from.
    #[must_use]
    pub fn anchor(&self) -> &Anchor {
        &self.anchor
    }

    /// The principal this record is of, as given to [`Record::new`].
    #[must_use]
    pub fn principal_id(&self) -> &PrincipalGenesis {
        &self.id
    }

    /// The tagged id of the commit at `index`, if the record holds one.
    #[must_use]
    pub fn commit_id_at(&self, index: usize) -> Option<String> {
        self.held.as_ref()?.commit_id_at(index)
    }

    /// The commits of the record's chain from position `from` up, as the
    /// protocol's fork rule reads them ([`cyphr::fork::assessment`]). A
    /// commit the record holds only as verified state has no signers here.
    #[must_use]
    pub fn commits_from(&self, from: usize) -> Vec<HeldCommit> {
        self.held
            .as_ref()
            .map_or_else(Vec::new, |held| held.commits_from(from))
    }

    /// The entries of the commits this record replayed, in chain order: all
    /// of them for a record built by replay, only those after its state for
    /// a [`resume`](Self::resume)d one.
    #[must_use]
    pub fn entries(&self) -> &[PatchEntry] {
        self.held.as_ref().map_or(&[], |h| h.entries.as_slice())
    }

    /// How many bundles the record has replayed. Take it before a pull and
    /// pass it to [`bundles_since`](Self::bundles_since) after, to learn
    /// what the pull added.
    #[must_use]
    pub fn log_len(&self) -> usize {
        self.held.as_ref().map_or(0, |h| h.log.len())
    }

    /// The bundles replayed after the first `mark` (see
    /// [`log_len`](Self::log_len)), in replay order: every commit, then
    /// every action bundle. A record only ever grows by chains
    /// that agree with what it held, so the first `mark` bundles are
    /// unchanged.
    #[must_use]
    pub fn bundles_since(&self, mark: usize) -> &[WireBundle] {
        self.held
            .as_ref()
            .and_then(|h| h.log.get(mark..))
            .unwrap_or(&[])
    }

    /// Whether `tmb` may sign for the principal at `now`: the chain's own
    /// answer ([`Principal::authorize`]) and no verified naked revoke whose
    /// cutoff stops `now` ([`Cutoff::stops`]). A relying party asks at its
    /// own clock, never at a date the signer chose.
    #[must_use]
    pub fn authorizes(&self, tmb: &Thumbprint, now: i64) -> bool {
        !self.stopped(tmb, Some(now))
            && self
                .held
                .as_ref()
                .is_some_and(|h| h.principal.authorize(tmb, now).is_ok())
    }

    /// Whether a verified naked revoke of `tmb` stops a statement dated
    /// `now` (`None`: undated).
    fn stopped(&self, tmb: &Thumbprint, now: Option<i64>) -> bool {
        self.dead
            .get(&tmb.to_b64())
            .is_some_and(|cutoff| Cutoff(*cutoff).stops(now))
    }

    /// The thumbprints of the keys a naked revoke could still change:
    /// every key the chain ever held, active or not (the owner removing a
    /// key does not make its revoke any less news to a holder that never
    /// heard it), less the keys with a verified revoke already. What
    /// [`pull`] asks each peer about, and what a holder that skips a pull
    /// must ask about instead.
    #[must_use]
    pub fn unrevoked_keys(&self) -> Vec<Thumbprint> {
        self.held.as_ref().map_or_else(Vec::new, |h| {
            h.principal
                .ever_held_keys()
                .into_iter()
                .filter(|t| !self.dead.contains_key(&t.to_b64()))
                .collect()
        })
    }

    /// Note `tmb` as already revoked, on the strength of a revoke this
    /// holder verified and keeps elsewhere, so [`Self::unrevoked_keys`]
    /// stops asking about it. Its cutoff here is the record's own clock,
    /// as for a revoke a pull accepts; a key already noted keeps its
    /// first cutoff.
    pub fn note_revoked(&mut self, tmb: &Thumbprint) {
        let now = (self.clock)();
        self.dead.entry(tmb.to_b64()).or_insert(now);
    }

    /// The Principal Roots that the resync proofs in `pops` assert (SPEC
    /// 15.8 item 2), for [`cyphr::fork::assessment`], and the ones it
    /// cannot check.
    ///
    /// A proof is *verified* when its `id` is the PR of a commit of the
    /// record's chain, or of a commit on one of `lines` (a rival branch
    /// and its extensions, each verified on the chain below `height`),
    /// its signer is a key active in the state at that commit (read off
    /// the key history for the chain's own commits, replayed for a line) and
    /// not dead at the proof's `now`, and its signature verifies.
    ///
    /// A proof whose `id` is in `branch_prs`, the PRs of branch commits
    /// the holder keeps, and that is not verified is *unverified*: it
    /// names a commit this holder has but cannot check the signer of (its
    /// line is not at hand, or its key is not the principal's), so a
    /// holder that reads Active over it may read what the servers do not.
    /// The caller fails closed on it. A record resumed from verified
    /// state holds no entries to replay and verifies nothing.
    pub async fn asserted(
        &self,
        pops: &[Value],
        lines: &[BranchLine],
        branch_prs: &[String],
    ) -> Asserted {
        let mut out = Asserted::default();
        let Some(held) = self.held.as_ref().filter(|h| h.base == 0) else {
            return out;
        };
        let pr_at = |principal: &Principal<MemoryStorage>, index: usize| {
            principal
                .commit_at(index)
                .and_then(|c| c.pr().as_multihash().tagged_first().ok())
                .map(|d| d.to_string())
        };
        // Each line replayed once, over the chain below its fork.
        let mut replayed: Vec<(usize, Vec<PatchEntry>, Held)> = Vec::new();
        for line in lines {
            let Some(below) = held.entries.get(..line.height) else {
                continue;
            };
            let mut entries = below.to_vec();
            entries.extend(line.bundles.iter().enumerate().map(|(i, b)| PatchEntry {
                sequence: (line.height + i) as u64,
                bundle: Ok(b.clone()),
            }));
            if let Ok(h) = self.replay_full(&entries, &[]).await {
                replayed.push((line.height, entries, h));
            }
        }
        for pop in pops.iter().take(MAX_RESYNCS) {
            let Ok(resync) = cyphr::resync::parse_resync(pop) else {
                continue;
            };
            if self.stopped(&resync.tmb, Some(resync.now)) {
                continue;
            }
            // On the record's own chain the signer is read off its key
            // history, in the state the proof names: no replay to the commit,
            // and never by the proof's own date, which its signer controls
            // (SPEC 15.9).
            let on_chain = (0..held.principal.commit_count())
                .find(|&i| pr_at(&held.principal, i).as_ref() == Some(&resync.id));
            let verified = if let Some(at) = on_chain {
                held.principal
                    .key_at_position(&resync.tmb, at as u64)
                    .is_some_and(|key| cyphr::resync::verify_resync(pop, key).is_ok())
            } else {
                // A commit on a rival line: the entries up to it, replayed.
                let prefix = replayed.iter().find_map(|(height, entries, h)| {
                    let at = (*height..h.principal.commit_count())
                        .find(|&i| pr_at(&h.principal, i).as_ref() == Some(&resync.id))?;
                    entries.get(..=at).map(<[PatchEntry]>::to_vec)
                });
                match prefix {
                    Some(entries) => match self.replay_full(&entries, &[]).await {
                        Ok(state) => state
                            .principal
                            .key_at_position(&resync.tmb, (entries.len() as u64).saturating_sub(1))
                            .is_some_and(|key| cyphr::resync::verify_resync(pop, key).is_ok()),
                        Err(_) => false,
                    },
                    None => false,
                }
            };
            if verified {
                if !out.verified.contains(&resync.id) {
                    out.verified.push(resync.id);
                }
            } else if branch_prs.contains(&resync.id) && !out.unverified.contains(&resync.id) {
                out.unverified.push(resync.id);
            }
        }
        out
    }

    /// The record's key `tmb` as the replayed chain holds it, active or
    /// not: how a relying party reads the public half it verifies against.
    #[must_use]
    pub fn key(&self, tmb: &Thumbprint) -> Option<&Key> {
        self.held.as_ref()?.principal.get_key(tmb)
    }

    /// Whether the replayed chain's lifecycle state is `Active` (not
    /// frozen, deleted or errored by a fork). `false` before the first pull.
    #[must_use]
    pub fn is_principal_active(&self) -> bool {
        self.held
            .as_ref()
            .is_some_and(|h| h.principal.require_active().is_ok())
    }

    /// The newest `now` any chain transaction of the principal carries:
    /// the principal's own latest word on time. Data actions are not
    /// counted, so every holder of the chain computes the same floor
    /// whether or not it stores actions.
    #[must_use]
    pub fn latest_now(&self) -> Option<i64> {
        self.held
            .as_ref()?
            .principal
            .iter_all_cozies()
            .map(|coz| coz.now())
            .max()
    }

    /// The principal the record has replayed; `None` before the first
    /// verified pull.
    #[must_use]
    pub fn principal(&self) -> Option<&Principal<MemoryStorage>> {
        self.held.as_ref().map(|h| &h.principal)
    }

    /// The keys with a verified naked revoke, and each key's cutoff: the
    /// record's own clock at the first revoke of it accepted, never the
    /// revoke's `rvk` (SPEC 14.12).
    pub fn dead_keys(&self) -> impl Iterator<Item = (&str, i64)> {
        self.dead
            .iter()
            .map(|(tmb, cutoff)| (tmb.as_str(), *cutoff))
    }

    /// The entries of the first `count` commits the record holds (all of
    /// them if it holds fewer), in chain order: those below a resumed
    /// record's state read from its [`ChainSource`], and no more of them
    /// than `count` asks for.
    async fn chain_entries(&self, count: usize) -> Result<Vec<PatchEntry>, &'static str> {
        let held = self.held.as_ref().ok_or("the record holds no chain")?;
        let stored = held.base.min(count);
        let mut entries = Vec::new();
        if stored > 0 {
            let source = self
                .source
                .as_ref()
                .ok_or("the record's stored chain is not available")?;
            entries = source
                .first(stored)
                .await
                .map_err(|_| "the record's stored chain could not be read")?;
            if entries.len() != stored {
                return Err("the record's stored chain is shorter than its state");
            }
        }
        entries.extend(held.entries.iter().take(count - stored).cloned());
        Ok(entries)
    }

    /// Extend the held chain by `entries` and `actions`, all or nothing.
    async fn extend(
        &mut self,
        entries: &[PatchEntry],
        actions: &[ActionBundle],
        claim: Option<&ExtensionOffer>,
    ) -> Result<(), PeerFailure> {
        let Some(held) = &mut self.held else {
            self.held = Some(self.replay_full(entries, actions).await?);
            return Ok(());
        };
        held.extend(entries, actions, claim, self.clock, &self.replayed)
            .await
    }

    /// The chain `entries` form from the anchor, replayed from scratch.
    async fn replay_full(
        &self,
        entries: &[PatchEntry],
        actions: &[ActionBundle],
    ) -> Result<Held, PeerFailure> {
        let root = match &self.anchor {
            Anchor::GenesisKey(key) => key.clone(),
            Anchor::GenesisCommit(_) => opener_key(entries)?,
        };
        let mut principal = Principal::implicit(root)
            .await
            .map_err(|source| PeerFailure::Replay { commit: 0, source })?;
        principal.set_clock(self.clock);
        let named_by_key = principal.pr_id().is_ok_and(|pr| pr == self.id);
        let mut held = Held {
            principal,
            base: 0,
            entries: Vec::with_capacity(entries.len()),
            log: Vec::new(),
        };
        held.replay(entries, actions, &self.replayed).await?;
        if let Anchor::GenesisCommit(want) = &self.anchor
            && held.commit_id_at(0).as_ref() != Some(want)
        {
            return Err(PeerFailure::AnchorMismatch);
        }
        if !named_by_key && !pg_names(&held.principal, &self.id) {
            return Err(PeerFailure::PrincipalMismatch {
                id: self.id.clone(),
            });
        }
        Ok(held)
    }
}

impl Held {
    /// Replay `entries` (the commits after the ones held) and the action
    /// bundles that go with them onto this chain: every commit, then every
    /// action bundle ([`patch::replay_order`]).
    async fn replay(
        &mut self,
        entries: &[PatchEntry],
        actions: &[ActionBundle],
        tally: &AtomicU64,
    ) -> Result<(), PeerFailure> {
        for step in replay_order(self.principal.commit_count(), entries, actions) {
            match step {
                Step::Commit(index, entry) => {
                    let bundle = entry.bundle.as_ref().map_err(|defect| PeerFailure::Entry {
                        index,
                        defect: *defect,
                    })?;
                    replay_entry(&mut self.principal, bundle)
                        .await
                        .map_err(|refusal| entry_failure(index, refusal))?;
                    tally.fetch_add(1, Ordering::Relaxed);
                    self.entries.push(entry.clone());
                    self.log.push(bundle.clone());
                },
                Step::Actions(bundle) => {
                    let index = self.principal.commit_count();
                    let blobs = bundle.blobs.as_ref().map_err(|defect| PeerFailure::Entry {
                        index,
                        defect: *defect,
                    })?;
                    let only = WireBundle::actions(blobs.clone());
                    // A bundle already held is not replayed twice: a peer
                    // serves every action it holds with each patch.
                    if self.holds_actions(&only) {
                        continue;
                    }
                    replay_entry(&mut self.principal, &only)
                        .await
                        .map_err(|refusal| entry_failure(index, refusal))?;
                    self.log.push(only);
                },
            }
        }
        Ok(())
    }

    /// The commits from position `from` up as the fork rule reads them.
    /// Each commit's `pre` is the Principal Root of the commit before it,
    /// carried along the walk from the commit below `from`, so no caller
    /// does position arithmetic on parents.
    fn commits_from(&self, from: usize) -> Vec<HeldCommit> {
        let pr_of = |index: usize| {
            self.principal
                .commit_at(index)
                .and_then(|c| c.pr().as_multihash().tagged_first().ok())
                .map(|d| d.to_string())
        };
        let mut out = Vec::new();
        let mut below: Option<String> = None;
        for index in from.saturating_sub(1)..self.principal.commit_count() {
            let pr = pr_of(index);
            if index >= from
                && let (Some(id), Some(pr)) = (self.commit_id_at(index), pr.clone())
            {
                let signed = index
                    .checked_sub(self.base)
                    .and_then(|i| self.entries.get(i))
                    .and_then(|e| e.bundle.as_ref().ok())
                    .map_or_else(Vec::new, signers);
                out.push(HeldCommit {
                    sequence: index as u64,
                    id,
                    pre: if index == 0 { None } else { below.clone() },
                    pr,
                    signed,
                });
            }
            below = pr;
        }
        out
    }

    /// Whether every head is a commit this chain holds.
    fn holds_all(&self, heads: &[Head]) -> bool {
        heads
            .iter()
            .all(|h| self.commit_id_at(h.sequence).as_deref() == Some(h.tip.as_str()))
    }

    /// The tagged id of the commit at `index`.
    fn commit_id_at(&self, index: usize) -> Option<String> {
        self.principal.commit_at(index).and_then(commit_id_of)
    }

    /// Whether every action of `only` is one the principal already holds.
    fn holds_actions(&self, only: &WireBundle) -> bool {
        let Ok(decoded) = only.decode() else {
            return false;
        };
        let actions = decoded.action_cozies();
        !actions.is_empty()
            && actions
                .iter()
                .all(|a| self.principal.has_included(a.czd().as_bytes()))
    }

    /// Each commit as the pair a chain is compared by.
    fn links(&self) -> Vec<Link> {
        self.principal
            .commits()
            .map(|c| Link {
                tr: c.tr().clone(),
                pr: c.pr().clone(),
            })
            .collect()
    }

    /// Extend this chain by `entries` and `actions`, all or nothing: the
    /// replay runs on a copy of the principal and the held lists grow only
    /// as it succeeds, so a patch that does not replay leaves the record as
    /// it was without copying what it already holds.
    async fn extend(
        &mut self,
        entries: &[PatchEntry],
        actions: &[ActionBundle],
        claim: Option<&ExtensionOffer>,
        clock: Clock,
        tally: &AtomicU64,
    ) -> Result<(), PeerFailure> {
        let mut principal = self
            .principal
            .fork()
            .await
            .map_err(|source| PeerFailure::Replay {
                commit: self.principal.commit_count(),
                source,
            })?;
        principal.set_clock(clock);
        let before = (self.entries.len(), self.log.len());
        std::mem::swap(&mut self.principal, &mut principal);
        // The claim is held to the replayed log before the chain is kept, so
        // a claim the commits contradict leaves the chain as it was.
        let replayed = match self.replay(entries, actions, tally).await {
            Ok(()) => claim.map_or(Ok(()), |c| {
                confirm_extension(&self.principal, c).map_err(PeerFailure::from)
            }),
            failed => failed,
        };
        if replayed.is_err() {
            std::mem::swap(&mut self.principal, &mut principal);
            self.entries.truncate(before.0);
            self.log.truncate(before.1);
        }
        replayed
    }
}

fn entry_failure(index: usize, refusal: EntryRefusal) -> PeerFailure {
    match refusal {
        EntryRefusal::Malformed(what) => PeerFailure::Malformed {
            commit: index,
            what,
        },
        EntryRefusal::Replay(source) => PeerFailure::Replay {
            commit: index,
            source,
        },
    }
}

/// The key a genesis commit opens with, read from the commit a peer
/// served. It only picks the replay root: the anchor's commit id, checked
/// after replay, is what authenticates it.
fn opener_key(entries: &[PatchEntry]) -> Result<Key, PeerFailure> {
    let malformed = |what| PeerFailure::Malformed { commit: 0, what };
    let bundle = entries
        .first()
        .and_then(|e| e.bundle.as_ref().ok())
        .ok_or_else(|| malformed("no genesis commit"))?;
    opener_of(bundle).map_err(malformed)
}

/// The key a genesis commit opens with, as the commit itself discloses it.
/// Reading it authenticates nothing: it is a hint a verifier may adopt as
/// its anchor, never proof the commit is the principal's.
///
/// # Errors
///
/// What is wrong with the commit as a genesis commit.
pub fn opener_of(genesis: &WireBundle) -> Result<Key, &'static str> {
    let bundle = genesis
        .decode()
        .map_err(|_| "the genesis commit does not decode")?;
    let opener = bundle
        .cozies()
        .next()
        .map(|c| &c.header().tmb)
        .ok_or("the genesis commit has no opener")?;
    bundle
        .genesis_keys()
        .and_then(Result::ok)
        .unwrap_or_default()
        .into_iter()
        .find(|k| k.tmb() == opener)
        .cloned()
        .ok_or("the genesis commit does not carry its opener's key")
}

fn commit_id_of(commit: &Commit) -> Option<String> {
    commit.tr().0.tagged_first().ok().map(|d| d.to_string())
}

/// What names a commit for comparing two chains: its TR and the PR it
/// leads to. The actions a commit carries inline are recorded data, and a
/// peer that holds them as bundles of their own holds the same commit.
#[derive(PartialEq, Eq)]
struct Link {
    tr: cyphr::TransactionRoot,
    pr: cyphr::PrincipalRoot,
}

/// Where one peer stands against the verifier's record.
#[derive(Debug)]
#[non_exhaustive]
pub enum PeerStanding {
    /// The peer's tip is the record's.
    Current,
    /// The peer was ahead; its `added` commits replayed and now extend the
    /// record.
    Extended {
        /// Commits added to the record.
        added: usize,
    },
    /// The peer's tip is an earlier commit of the record: the peer is
    /// behind (stale), and the record did not change.
    Behind {
        /// Commits the peer holds.
        peer_commits: usize,
    },
    /// The peer's chain diverges from the record's; the [`ForkFinding`] is
    /// in [`PullReport::forks`].
    Forked,
    /// The peer could not be used; nothing it served changed the record.
    Failed(PeerFailure),
}

/// What one peer did, beyond its standing.
#[derive(Debug)]
pub struct PeerOutcome {
    /// The peer's URL, as it was pinned.
    pub peer: String,
    /// Where it stands.
    pub standing: PeerStanding,
    /// What the pinned principal signed about the peer's heads this round:
    /// the one claim of the peer's own that the verdict reads. `None` when
    /// no signed answer was taken.
    pub head: Option<Attested<PeerHeads>>,
    /// Evidence items it served that did not verify.
    pub rejected_evidence: Vec<EvidenceFailure>,
    /// Naked revokes it served that did not verify.
    pub rejected_revokes: Vec<RevokeFailure>,
    /// Why its naked revokes could not be fetched, if they could not.
    pub revoke_fetch: Option<PatchFailure>,
}

/// Two commits over one `pre`: the principal forked (SPEC 15.8). The state
/// is `Error` until a commit on one branch, or a resync, resolves it.
#[derive(Debug, Clone)]
pub struct ForkFinding {
    /// The commit position both commits take.
    pub height: usize,
    /// The Principal Root both extend; `None` at height 0.
    pub pre: Option<String>,
    /// The ids of the two commits.
    pub commits: [String; 2],
    /// The commit that is not the record's, for a holder that keeps
    /// branches. It verified against the record's chain at `pre`.
    pub rival: WireBundle,
}

/// A key a verified naked revoke made inactive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedKey {
    /// The revoked key.
    pub tmb: Thumbprint,
    /// The revocation time the revoke declared. Informational: the key's
    /// cutoff is the receiver's own clock, not this (SPEC 14.12).
    pub rvk: i64,
    /// The first peer that served the revoke.
    pub peer: String,
    /// The verified envelope (`{pay, sig, keys}`), for a holder that keeps
    /// revokes and serves them on.
    pub envelope: Value,
}

/// The classification one [`pull`] reached.
#[derive(Debug, Default)]
pub struct PullReport {
    /// Each peer, in the order given.
    pub peers: Vec<PeerOutcome>,
    /// The forks found. Non-empty means the principal is in `Error`.
    pub forks: Vec<ForkFinding>,
    /// The keys newly made inactive by verified naked revokes.
    pub revoked: Vec<RevokedKey>,
    /// Commits a peer serves as evidence that extend a fork's rival,
    /// each verified on the rival's branch, lowest first per branch.
    pub extensions: Vec<WireBundle>,
    /// The commits the pull verified off the record's chain: each fork's
    /// rival and the commits past it, as the protocol's fork rule reads
    /// them ([`cyphr::fork::assessment`]).
    pub branches: Vec<HeldCommit>,
}

/// A rival branch a pull verified, with the commits that extend it: what a
/// holder replays over the chain below `height` to read a signer on it.
#[derive(Debug, Clone)]
pub struct BranchLine {
    /// The commit position the branch's first commit takes.
    pub height: usize,
    /// The branch's commits, lowest first.
    pub bundles: Vec<WireBundle>,
}

/// What [`Record::asserted`] made of a set of resync proofs.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Asserted {
    /// The PRs of commits that verified proofs assert.
    pub verified: Vec<String>,
    /// The PRs of kept branch commits that proofs name and this holder
    /// could not check.
    pub unverified: Vec<String>,
}

/// The branches `report` verified, each with the commits that extend it,
/// paired with the position they part from the chain at.
#[must_use]
pub fn branch_lines(report: &PullReport) -> Vec<BranchLine> {
    rivals_with_their_extensions(report)
        .into_iter()
        .zip(&report.forks)
        .map(|(bundles, fork)| BranchLine {
            height: fork.height,
            bundles,
        })
        .collect()
}

/// A peer's branch head, as it claims it. A hint, never evidence.
#[derive(Debug, Clone)]
struct Head {
    tip: String,
    sequence: usize,
    canonical: bool,
}

/// The view a peer states of one principal: the commit ids it lists as
/// heads. A plain value, so the idle predicate does not care where it
/// came from; the source is the tip or held statement the peer's pinned
/// principal signed (GitHub #211).
#[derive(Debug, Clone)]
pub struct PeerHeads(Vec<Head>);

impl PeerHeads {
    /// Whether the peer has nothing to teach the holder: every head it
    /// lists, on its canonical chain or as a retained branch, is a commit
    /// `holds` says the holder has. The one idle predicate, asked by
    /// [`pull`] of the record it replayed and by a holder that keeps the
    /// chain itself (a server's gossip gate) of its own store.
    ///
    /// It reads heads only, so it is exactly as blind as the heads: a
    /// peer's data actions that moved no head are invisible to it, as they
    /// are to the pull's own skip (GitHub #211, the spec author's ruling
    /// on data actions is pending).
    #[must_use]
    pub fn idle(&self, holds: impl Fn(&str) -> bool) -> bool {
        Self::idle_of(&self.0, holds)
    }

    fn idle_of(heads: &[Head], holds: impl Fn(&str) -> bool) -> bool {
        heads.iter().all(|h| holds(&h.tip))
    }

    /// The commit ids the peer names as heads.
    pub fn tips(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|h| h.tip.as_str())
    }
}

/// The heads `peer` states for `principal_id`, as the principal it was
/// pinned as signed them. `None` when the peer does not hold the principal
/// (404): it has nothing to pull from, which is idle.
///
/// # Errors
///
/// A [`PeerFailure`] when the peer cannot be reached, its principal's chain
/// cannot be followed, or its answer is not a statement that principal
/// signed: an unsigned answer is never a value.
pub async fn peer_heads<C: Connector>(
    peer: &PinnedPeer<'_, C>,
    principal_id: &PrincipalGenesis,
) -> Result<Option<Attested<PeerHeads>>, PeerFailure> {
    let authority = peer.peer.authority(peer.connector, system_clock).await?;
    match signed_head(peer.connector, &authority, principal_id).await {
        Ok((head, _)) => Ok(Some(head)),
        Err(PeerFailure::Patch(PatchFailure::NonSuccess(404))) => Ok(None),
        Err(other) => Err(other),
    }
}

/// Pull from every peer, in order, into `record`.
///
/// Each peer is asked for its signed heads, the patch from the record's
/// tip, and (after all peers, so late keys are covered) the naked revokes
/// of the record's keys. A peer that fails, or whose answer is not signed
/// by the principal it was pinned as, is reported and skipped; the record
/// changes only by commits that replay and revokes that verify.
pub async fn pull<C: Connector>(record: &mut Record, peers: &[PinnedPeer<'_, C>]) -> PullReport {
    let mut report = PullReport::default();
    for peer in peers {
        let mut outcome = PeerOutcome {
            peer: peer.peer.url.clone(),
            standing: PeerStanding::Current,
            head: None,
            rejected_evidence: Vec::new(),
            rejected_revokes: Vec::new(),
            revoke_fetch: None,
        };
        let mut sink = Sink {
            extensions: &mut report.extensions,
            branches: &mut report.branches,
        };
        match pull_commits(record, peer, &mut outcome, &mut sink).await {
            Ok((standing, forks)) => {
                outcome.standing = standing;
                for fork in forks {
                    if !report.forks.iter().any(|f| f.same_fork(&fork)) {
                        report.forks.push(fork);
                    }
                }
            },
            Err(failure) => outcome.standing = PeerStanding::Failed(failure),
        }
        report.peers.push(outcome);
    }
    for (peer, outcome) in peers.iter().zip(&mut report.peers) {
        pull_revokes(record, peer, outcome, &mut report.revoked).await;
    }
    report
}

/// What a holder that keeps branches is handed after `report`, in order:
/// each fork's rival, the verified commits extending a rival, then the
/// chain of each peer that forked, past the lowest fork position. A peer
/// on the other side of a fork may have extended its branch or resolved
/// the fork; only its commits past the fork show which.
///
/// Of a forked peer's chain, no more is handed on than the record itself
/// holds from the fork up: one commit past the rival already settles the
/// holder's fork rule (extended, or both extended and so Error), and
/// further commits of the peer's branch are ordinary extensions, verified
/// by the next pull. So what a peer can make the holder submit is bounded
/// by the holder's own chain, however long a chain the peer serves.
///
/// Nothing here is verified past what the pull verified: the holder admits
/// or retains each commit only if it verifies, and refuses what it holds.
pub async fn branch_bundles<C: Connector>(
    record: &Record,
    report: &PullReport,
    peers: &[PinnedPeer<'_, C>],
) -> Vec<WireBundle> {
    let mut groups = rivals_with_their_extensions(report);
    let Some(height) = report.forks.iter().map(|f| f.height).min() else {
        return groups.into_iter().flatten().collect();
    };
    let own_past_fork = record
        .held
        .as_ref()
        .map_or(0, |held| held.principal.commit_count())
        .saturating_sub(height);
    let forked = report
        .peers
        .iter()
        .filter(|o| matches!(o.standing, PeerStanding::Forked));
    let mut loose: Vec<WireBundle> = Vec::new();
    for outcome in forked {
        let Some(peer) = peers.iter().find(|p| p.peer.url == outcome.peer) else {
            continue;
        };
        // A peer that cannot serve its chain now, or whose principal does
        // not sign it, adds nothing: its fork finding stands on the rival
        // alone.
        let Ok(authority) = peer.peer.authority(peer.connector, record.clock).await else {
            continue;
        };
        let Ok(patch) = signed_patch(peer.connector, &authority, &record.id, None).await else {
            continue;
        };
        let mut later = Vec::new();
        for entry in patch.entries.iter().skip(height + 1).take(own_past_fork) {
            let Ok(bundle) = entry.bundle.clone() else {
                break;
            };
            later.push(bundle);
        }
        // The peer's commits past its rival follow that rival, so a holder
        // that offers a refused root with the next bundle offers the
        // commit that extends it.
        let rival_id = |b: &WireBundle| -> Option<String> {
            let alg = report
                .forks
                .first()?
                .commits
                .first()?
                .parse::<cyphr::state::TaggedDigest>()
                .ok()?
                .alg();
            Some(b.decode().ok()?.commit_id(alg)?.to_string())
        };
        let theirs = patch
            .entries
            .get(height)
            .and_then(|e| e.bundle.as_ref().ok())
            .and_then(rival_id);
        let home = theirs.and_then(|id| {
            groups
                .iter_mut()
                .find(|g| g.first().and_then(rival_id).as_deref() == Some(id.as_str()))
        });
        match home {
            Some(group) => group.extend(later),
            None => loose.extend(later),
        }
    }
    let mut bundles: Vec<WireBundle> = groups.into_iter().flatten().collect();
    bundles.extend(loose);
    bundles
}

/// The rivals of a pull and the commits that extend them, one group per
/// rival, each rival directly followed by its extensions (a rival's commits are
/// [`PullReport::branches`], linked by `pre` and `pr`). A holder whose
/// caps refuse a rival root alone offers it again with the next bundle, so
/// the next bundle must be the root's own extension: with two rivals a
/// hand-off of every root and then every extension would pair a root with
/// the wrong commit. Extensions that follow no rival come last.
fn rivals_with_their_extensions(report: &PullReport) -> Vec<Vec<WireBundle>> {
    let id_of = |bundle: &WireBundle, like: &str| -> Option<String> {
        let alg = like.parse::<cyphr::state::TaggedDigest>().ok()?.alg();
        Some(bundle.decode().ok()?.commit_id(alg)?.to_string())
    };
    let held_of = |bundle: &WireBundle| -> Option<&HeldCommit> {
        report
            .branches
            .iter()
            .find(|h| id_of(bundle, &h.id).as_deref() == Some(h.id.as_str()))
    };
    let mut pending: Vec<&WireBundle> = report.extensions.iter().collect();
    // Place `bundle`, then each pending extension of it, then theirs.
    fn place<'a>(
        bundle: &'a WireBundle,
        held_of: &dyn Fn(&WireBundle) -> Option<&'a HeldCommit>,
        pending: &mut Vec<&'a WireBundle>,
        out: &mut Vec<WireBundle>,
    ) {
        out.push(bundle.clone());
        let Some(parent) = held_of(bundle) else {
            return;
        };
        while let Some(at) = pending
            .iter()
            .position(|e| held_of(e).is_some_and(|h| h.extends(parent)))
        {
            let next = pending.remove(at);
            place(next, held_of, pending, out);
        }
    }
    let mut groups: Vec<Vec<WireBundle>> = Vec::new();
    for fork in &report.forks {
        let mut group = Vec::new();
        place(&fork.rival, &held_of, &mut pending, &mut group);
        groups.push(group);
    }
    if !pending.is_empty() {
        groups.push(pending.into_iter().cloned().collect());
    }
    groups
}

impl ForkFinding {
    fn same_fork(&self, other: &Self) -> bool {
        let sorted = |f: &Self| {
            let mut c = f.commits.clone();
            c.sort();
            c
        };
        self.height == other.height && sorted(self) == sorted(other)
    }
}

/// A peer's answer: its payload, and the statement slot beside it.
struct Answer {
    payload: Value,
    statement: Statement,
}

/// Fetch `target` and split the envelope. The payload is the peer's
/// unsigned word: callers read from it only what they verify themselves
/// (a proof, a revoke, a commit), and take every claim of the peer's own
/// from the statement, through [`signed_head`].
async fn fetch_answer<C: Connector>(connector: &C, target: &str) -> Result<Answer, PatchFailure> {
    let body = connector.exchange(&Request::get(target)).await?;
    let body: Value = serde_json::from_slice(&body)
        .map_err(|err| PatchFailure::MalformedResponse(err.to_string()))?;
    let found = body
        .get("v")
        .and_then(Value::as_u64)
        .ok_or_else(|| PatchFailure::MalformedResponse("v missing or not an integer".into()))?;
    if found != ENVELOPE_VERSION {
        return Err(PatchFailure::UnsupportedVersion {
            found,
            supported: ENVELOPE_VERSION,
        });
    }
    let payload = body
        .get("payload")
        .cloned()
        .ok_or_else(|| PatchFailure::MalformedResponse("payload missing".into()))?;
    let statement = body
        .get("statement")
        .and_then(|s| Statement::deserialize(s).ok())
        .unwrap_or(Statement::Unsigned);
    Ok(Answer { payload, statement })
}

/// The payload of `target`, for answers the reader verifies itself.
async fn payload_of<C: Connector>(connector: &C, target: &str) -> Result<Value, PatchFailure> {
    fetch_answer(connector, target).await.map(|a| a.payload)
}

/// The peer's `/tip` for `principal_id`, taken only as a statement its
/// pinned principal signed: the heads it states, who signed and when. The
/// answer's own payload is returned beside them for the log root it
/// carries, which the caller checks by proof and never pins.
async fn signed_head<C: Connector>(
    connector: &C,
    authority: &PeerChain,
    principal_id: &PrincipalGenesis,
) -> Result<(Attested<PeerHeads>, Value), PeerFailure> {
    let target = format!(
        "/tip?pg={}",
        percent_encode_query_value(&principal_id.to_string())
    );
    let Answer { payload, statement } = fetch_answer(connector, &target).await?;
    let Statement::Signed(coz) = statement else {
        return Err(PeerFailure::Tip(PatchFailure::EnvelopeUnsignedOrMisSigned));
    };
    let by = authority.verify_statement(&coz)?;
    let heads = if let Ok(report) = TipReport::parse(&coz) {
        if report.pg != *principal_id {
            return Err(PeerFailure::Tip(PatchFailure::PrincipalMismatch));
        }
        let sequence = usize::try_from(report.sequence)
            .map_err(|_| PeerFailure::Tip(PatchFailure::MalformedReport))?;
        vec![Head {
            tip: report.commit_id.to_string(),
            sequence,
            canonical: true,
        }]
    } else if let Ok(report) = HeldReport::parse(&coz) {
        if report.pg != *principal_id {
            return Err(PeerFailure::Tip(PatchFailure::PrincipalMismatch));
        }
        // A held report names every head and marks none canonical: while
        // the principal is in Error a peer has no single tip to state.
        report
            .heads
            .iter()
            .map(|h| {
                Ok(Head {
                    tip: h.commit_id.to_string(),
                    sequence: usize::try_from(h.sequence)
                        .map_err(|_| PeerFailure::Tip(PatchFailure::MalformedReport))?,
                    canonical: false,
                })
            })
            .collect::<Result<Vec<_>, PeerFailure>>()?
    } else {
        return Err(PeerFailure::Tip(PatchFailure::MalformedReport));
    };
    let now = cyphr::parsed_coz::CozHeader::parse(&coz.pay)
        .ok()
        .map(|h| h.now);
    Ok((Attested::new(by, now, PeerHeads(heads)), payload))
}

/// A patch of `principal_id` whose statement the peer's pinned principal
/// signed: the signer is looked up in `authority`, so a statement by any
/// other key is refused before an entry is decoded.
async fn signed_patch<C: Connector>(
    connector: &C,
    authority: &PeerChain,
    principal_id: &PrincipalGenesis,
    anchor: Option<&str>,
) -> Result<VerifiedPatch, PatchFailure> {
    let request = PatchRequest {
        principal_id,
        anchor,
    };
    fetch_patch_keyed(connector, &request, BindingPolicy::NotRequired, |tmb| {
        authority.active_key(tmb).ok().map(|key| PeerKey {
            alg: key.alg().to_owned(),
            pub_key: key.pub_key().to_vec(),
        })
    })
    .await
}

/// Whether the peer's signed tip is a commit its own served chain holds at
/// that position: `entries` are its commits from position `first`, and the
/// positions below `first` are the ones the record already holds, which the
/// peer's patch was anchored on. A held report names no tip and has no
/// claim to check.
fn tip_in_chain(
    patch: &VerifiedPatch,
    first: usize,
    entries: &[PatchEntry],
    held: Option<&Held>,
) -> Result<(), PeerFailure> {
    let Some(report) = &patch.report else {
        return Ok(());
    };
    let refused = || PeerFailure::TipNotInChain {
        sequence: report.sequence,
        commit_id: report.commit_id.to_string(),
    };
    let at = usize::try_from(report.sequence).map_err(|_| refused())?;
    let id = match at.checked_sub(first) {
        None => held.and_then(|h| h.commit_id_at(at)),
        Some(offset) => entries
            .get(offset)
            .and_then(|e| e.bundle.as_ref().ok())
            .and_then(|b| b.decode().ok())
            .and_then(|b| b.commit_id(report.commit_id.alg()))
            .map(|id| id.to_string()),
    };
    (id.as_deref() == Some(report.commit_id.to_string().as_str()))
        .then_some(())
        .ok_or_else(refused)
}

/// Where one peer's pull puts the commits it verified off the record's
/// chain.
struct Sink<'a> {
    extensions: &'a mut Vec<WireBundle>,
    branches: &'a mut Vec<HeldCommit>,
}

/// A verified commit as the protocol's fork rule reads it. The signers are
/// those of the bundle's cozies, in bundle order.
fn held_commit(
    sequence: usize,
    id: String,
    pre: Option<String>,
    pr: String,
    bundle: &WireBundle,
) -> HeldCommit {
    HeldCommit {
        sequence: sequence as u64,
        id,
        pre,
        pr,
        signed: signers(bundle),
    }
}

fn signers(bundle: &WireBundle) -> Vec<String> {
    bundle.decode().map_or_else(
        |_| Vec::new(),
        |b| b.cozies().map(|c| c.header().tmb.to_b64()).collect(),
    )
}

/// Fetch and classify one peer's chain against the record.
async fn pull_commits<C: Connector>(
    record: &mut Record,
    peer: &PinnedPeer<'_, C>,
    outcome: &mut PeerOutcome,
    sink: &mut Sink<'_>,
) -> Result<(PeerStanding, Vec<ForkFinding>), PeerFailure> {
    let connector = peer.connector;
    // What the peer says is believed only as the principal it was pinned
    // as signed it: its chain gives the keys, and every answer is judged
    // against them.
    let authority = peer.peer.authority(connector, record.clock).await?;
    // The gate treats a peer that lacks the principal as idle; a pull
    // still reports it as the failure it is, so callers that read
    // "answered" keep their meaning.
    let (attested, tip) = signed_head(connector, &authority, &record.id).await?;
    let heads = attested.value.0.clone();
    outcome.head = Some(attested);
    let canonical = heads.iter().find(|h| h.canonical);

    let (standing, mut forks) = match (&record.held, canonical) {
        (Some(held), Some(head))
            if held.commit_id_at(head.sequence).as_ref() == Some(&head.tip) =>
        {
            let standing = if head.sequence + 1 == held.principal.commit_count() {
                PeerStanding::Current
            } else {
                PeerStanding::Behind {
                    peer_commits: head.sequence + 1,
                }
            };
            (standing, Vec::new())
        },
        // A peer in Error states no canonical head, and one whose head the
        // record lacks may be ahead: either way the chain is fetched.
        _ => reach(record, connector, &authority, &tip, sink.branches).await?,
    };
    // A peer whose every head is a commit the record holds has no rival
    // branch to prove.
    let idle = record
        .held
        .as_ref()
        .is_some_and(|held| held.holds_all(&heads));
    if heads.len() > 1 && !idle {
        evidence(record, connector, outcome, &mut forks, sink).await;
    }
    Ok((standing, forks))
}

fn check_cap(offered: usize) -> Result<(), PeerFailure> {
    if offered > DEFAULT_PATCH_CAP {
        return Err(PeerFailure::PatchTooLarge {
            offered,
            cap: DEFAULT_PATCH_CAP,
        });
    }
    Ok(())
}

/// The peer's canonical head is not one the record holds: fetch what is
/// past the record's tip, or the whole chain if the peer lacks that tip.
async fn reach<C: Connector>(
    record: &mut Record,
    connector: &C,
    authority: &PeerChain,
    tip_payload: &Value,
    branches: &mut Vec<HeldCommit>,
) -> Result<(PeerStanding, Vec<ForkFinding>), PeerFailure> {
    let tip = match &record.held {
        Some(held) => Some(
            held.principal
                .pr_tagged()
                .map_err(|source| PeerFailure::Replay {
                    commit: held.principal.commit_count(),
                    source,
                })?,
        ),
        None => None,
    };
    let offered = if tip.is_some() {
        match offered_extension(record, connector, tip_payload).await {
            Offer::Extends(offer) => Some(offer),
            // A peer's tree is its own word: when no fork can be proved from
            // it (it is fabricated, or the log does extend), the pull goes
            // on without it, so a fork never hides behind what the peer
            // says of its tree.
            Offer::Diverged(head) => match locate_fork(record, connector, &head, branches).await {
                Some(finding) => return Ok((PeerStanding::Forked, vec![finding])),
                None => None,
            },
            Offer::Unavailable => None,
        }
    } else {
        None
    };
    if let Some(tip) = tip {
        match signed_patch(connector, authority, &record.id, Some(&tip)).await {
            Ok(patch) => {
                check_cap(patch.entries.len())?;
                let held_count = record
                    .held
                    .as_ref()
                    .map_or(0, |h| h.principal.commit_count());
                tip_in_chain(&patch, held_count, &patch.entries, record.held.as_ref())?;
                if patch.entries.is_empty() && patch.actions.is_empty() {
                    return Ok((PeerStanding::Current, Vec::new()));
                }
                record
                    .extend(&patch.entries, &patch.actions, offered.as_deref())
                    .await?;
                return Ok((
                    PeerStanding::Extended {
                        added: patch.entries.len(),
                    },
                    Vec::new(),
                ));
            },
            // The peer does not hold the record's tip, so it is behind or
            // on another branch: only the whole chain can tell which.
            Err(PatchFailure::NonSuccess(_)) => {},
            Err(other) => return Err(other.into()),
        }
    }
    compare_whole_chain(record, connector, authority, branches).await
}

/// What a peer's answer to a request for the proof that its tip extends
/// the record's comes to.
enum Offer {
    Extends(Box<ExtensionOffer>),
    /// The head the peer offered, which the held log cannot be shown to
    /// precede.
    Diverged(Root),
    /// The peer cannot say (it serves no such route, or has nothing the
    /// record can be judged against): the pull goes on without a proof.
    Unavailable,
}

/// Ask the peer for its head and the certificate that it extends the
/// record's log, and judge them against the record's own log. The head is
/// the peer's claim: it is checked and never pinned.
async fn offered_extension<C: Connector>(
    record: &Record,
    connector: &C,
    tip_payload: &Value,
) -> Offer {
    let Some(held) = &record.held else {
        return Offer::Unavailable;
    };
    let held_size = held.principal.commit_count() as u64;
    // A peer that answers with something that is not a root or a
    // certificate is pulled as one that serves none: every commit is still
    // replayed, so the answer decides only what is fetched, never what is
    // believed.
    let Ok(head) = ExtensionOffer::head_from_payload(&tip_payload["root"]) else {
        return Offer::Unavailable;
    };
    if head.size <= held_size {
        return Offer::Diverged(head);
    }
    let target = format!(
        "/proof?pg={}&size={}&claim=extends:{held_size}",
        percent_encode_query_value(&record.id.to_string()),
        head.size
    );
    let Ok(payload) = payload_of(connector, &target).await else {
        return Offer::Unavailable;
    };
    let Ok(certificate) = ExtensionOffer::certificate_from_payload(&payload) else {
        return Offer::Unavailable;
    };
    let offer = ExtensionOffer::new(head, certificate);
    match verify_extension_at(&held.principal, held_size, &offer) {
        Ok(()) => Offer::Extends(Box::new(offer)),
        Err(ExtensionFailure::NotAnExtension | ExtensionFailure::NotLonger) => {
            Offer::Diverged(offer.head)
        },
        Err(_) => Offer::Unavailable,
    }
}

/// Where the peer's log leaves the record's, by extension proofs, and the
/// one commit the peer holds there, proved a fork by its signatures.
///
/// A commit commits to the one before it, so the peer's log extends the
/// record's first `k` commits exactly when the two agree below position
/// `k`, and the first position at which they differ is found in O(log n)
/// asks, each answered by an extension proof (which crosses any algorithm
/// rotation on the way) checked against the record's own log at that size.
/// The peer's answers only steer; what is returned is verified from the
/// record's own chain and the peer's one commit, the way a served fork
/// item is, so a peer's word is never the evidence. `None` when no
/// position within both logs differs, or the peer's answers do not prove
/// one.
async fn locate_fork<C: Connector>(
    record: &Record,
    connector: &C,
    head: &Root,
    branches: &mut Vec<HeldCommit>,
) -> Option<ForkFinding> {
    let held = record.held.as_ref()?;
    let overlap = held
        .principal
        .commit_count()
        .min(usize::try_from(head.size).unwrap_or(usize::MAX));
    // Whether the peer's log extends the record's first `k` commits. The
    // record pins every size of its own chain, so each answer is checked
    // against what the record holds; the head stays the peer's claim.
    let extends = async |k: usize| -> Option<bool> {
        if k as u64 == head.size {
            // The same size: the logs are the same exactly when the roots
            // are.
            return Some(held.principal.root_at(k as u64).as_ref() == Some(head));
        }
        let target = format!(
            "/proof?pg={}&size={}&claim=extends:{k}",
            percent_encode_query_value(&record.id.to_string()),
            head.size
        );
        let payload = payload_of(connector, &target).await.ok()?;
        let certificate = ExtensionOffer::certificate_from_payload(&payload).ok()?;
        let offer = ExtensionOffer::new(head.clone(), certificate);
        match verify_extension_at(&held.principal, k as u64, &offer) {
            Ok(()) => Some(true),
            Err(ExtensionFailure::NotAnExtension) => Some(false),
            Err(_) => None,
        }
    };
    if overlap == 0 || extends(overlap).await? {
        return None;
    }
    let (mut low, mut high) = (0, overlap);
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if extends(mid).await? {
            low = mid;
        } else {
            high = mid;
        }
    }
    let height = low;

    let pre = held.commits_from(height).first()?.pre.clone();
    let mut target = format!(
        "/patch?pg={}",
        percent_encode_query_value(&record.id.to_string())
    );
    if let Some(pre) = &pre {
        target.push_str(&format!("&from={}", percent_encode_query_value(pre)));
    }
    target.push_str(&format!("&to={height}"));
    let body = connector.exchange(&Request::get(target)).await.ok()?;
    let patch = crate::patch::verify_patch_body(&body, &record.id, None).ok()?;
    let [rival] = patch.entries.as_slice() else {
        return None;
    };
    let rival = rival.bundle.clone().ok()?;

    // The prefix below the fork and the record's own commit at it: `a`.
    let (base, context) = fork_context(record, height + 1).await.ok()?;
    let prefix = &context[..height.min(context.len())];
    let ours = context.get(height).and_then(|e| e.bundle.clone().ok())?;
    let proved = |rival: &WireBundle| {
        serde_json::json!({
            "kind": "principal-fork",
            "pg": record.id,
            "height": height,
            "pre": pre,
            "a": ours,
            "b": rival,
        })
    };
    // The prefix is replayed once, by the first attempt; a second reuses it.
    let mut state = None;
    let proof = match crate::evidence::verify_principal_fork_reusing(
        &proved(&rival),
        &record.id,
        &base,
        prefix,
        &mut state,
    )
    .await
    {
        Ok(proof) => (proof, rival),
        // The commit may name data actions the patch carries apart.
        Err(EvidenceFailure::CommitRefused { .. }) => {
            let mut with_actions = rival.clone();
            for action in &patch.actions {
                if let Ok(blobs) = &action.blobs {
                    with_actions.actions.extend(blobs.iter().cloned());
                }
            }
            let proof = crate::evidence::verify_principal_fork_reusing(
                &proved(&with_actions),
                &record.id,
                &base,
                prefix,
                &mut state,
            )
            .await
            .ok()?;
            (proof, with_actions)
        },
        Err(_) => return None,
    };
    // The item named the record's commit `a` and the peer's `b`.
    let [_, id] = proof.0.commits.clone();
    let [_, pr] = proof.0.prs.clone();
    branches.push(held_commit(height, id, proof.0.pre.clone(), pr, &proof.1));
    Some(ForkFinding {
        height,
        pre: proof.0.pre,
        commits: proof.0.commits,
        rival: proof.1,
    })
}

/// How a peer's whole chain relates to the record's.
enum Relation {
    Equal,
    /// The peer's chain is a proper prefix of the record's.
    Behind,
    /// The record's chain is a proper prefix of the peer's.
    Ahead,
    /// First position at which both hold a different bundle.
    Diverges(usize),
}

fn relate(mine: &[Link], theirs: &[Link]) -> Relation {
    if let Some(at) = mine.iter().zip(theirs).position(|(m, t)| m != t) {
        return Relation::Diverges(at);
    }
    match mine.len().cmp(&theirs.len()) {
        std::cmp::Ordering::Equal => Relation::Equal,
        std::cmp::Ordering::Greater => Relation::Behind,
        std::cmp::Ordering::Less => Relation::Ahead,
    }
}

/// The standing of a peer's whole chain when its commit ids show it is the
/// record's chain or a prefix of it; `None` when it differs or extends the
/// record, or an id cannot be read, and the chain must be replayed.
fn standing_by_ids(record: &Record, entries: &[PatchEntry]) -> Option<PeerStanding> {
    let held = record.held.as_ref()?;
    let alg = held
        .commit_id_at(0)?
        .parse::<cyphr::state::TaggedDigest>()
        .ok()?
        .alg();
    if entries.len() > held.principal.commit_count() {
        return None;
    }
    for (index, entry) in entries.iter().enumerate() {
        let id = entry.bundle.as_ref().ok()?.decode().ok()?.commit_id(alg)?;
        if held.commit_id_at(index)? != id.to_string() {
            return None;
        }
    }
    Some(if entries.len() == held.principal.commit_count() {
        PeerStanding::Current
    } else {
        PeerStanding::Behind {
            peer_commits: entries.len(),
        }
    })
}

async fn compare_whole_chain<C: Connector>(
    record: &mut Record,
    connector: &C,
    authority: &PeerChain,
    branches: &mut Vec<HeldCommit>,
) -> Result<(PeerStanding, Vec<ForkFinding>), PeerFailure> {
    let patch = signed_patch(connector, authority, &record.id, None).await?;
    check_cap(patch.entries.len())?;
    tip_in_chain(&patch, 0, &patch.entries, None)?;
    compare_chain(record, &patch.entries, &patch.actions, branches).await
}

/// How a whole chain, however it reached the verifier, relates to the
/// record: replayed from the anchor on its own signatures, then compared.
async fn compare_chain(
    record: &mut Record,
    entries: &[PatchEntry],
    actions: &[ActionBundle],
    branches: &mut Vec<HeldCommit>,
) -> Result<(PeerStanding, Vec<ForkFinding>), PeerFailure> {
    check_cap(entries.len())?;
    if entries.is_empty() {
        return Ok((PeerStanding::Behind { peer_commits: 0 }, Vec::new()));
    }
    // A chain that is the record's own, or a prefix of it, carries nothing
    // new: its commit ids (which bind each commit) say so, and the commits
    // the record already verified are not replayed again.
    if let Some(standing) = standing_by_ids(record, entries) {
        return Ok((standing, Vec::new()));
    }
    // Replayed from the anchor, never from the record: the peer's chain
    // must stand on its own signatures.
    let theirs = record.replay_full(entries, actions).await?;
    let Some(mine) = &record.held else {
        let added = theirs.principal.commit_count();
        record.held = Some(theirs);
        return Ok((PeerStanding::Extended { added }, Vec::new()));
    };
    let (mine_links, their_links) = (mine.links(), theirs.links());
    match relate(&mine_links, &their_links) {
        Relation::Equal => Ok((PeerStanding::Current, Vec::new())),
        Relation::Behind => Ok((
            PeerStanding::Behind {
                peer_commits: their_links.len(),
            },
            Vec::new(),
        )),
        Relation::Ahead => {
            // The peer's chain stands on its own signatures; the record
            // takes only the commits past its tip, onto the state it has,
            // so what it keeps stays what it verified.
            let held = mine_links.len();
            record.extend(&entries[held..], actions, None).await?;
            Ok((
                PeerStanding::Extended {
                    added: their_links.len() - held,
                },
                Vec::new(),
            ))
        },
        Relation::Diverges(at) => {
            let (Some(ours), Some(rival)) = (mine.commit_id_at(at), theirs.commit_id_at(at)) else {
                return Err(PeerFailure::Fork { index: at });
            };
            // One commit, different attached actions: the chains disagree
            // but no commit forked, so it is no finding.
            if ours == rival {
                return Err(PeerFailure::Fork { index: at });
            }
            let bundle = theirs.entries[at]
                .bundle
                .clone()
                .map_err(|defect| PeerFailure::Entry { index: at, defect })?;
            // The peer's whole chain was replayed: its commits from the
            // fork up are a branch the record does not hold.
            branches.extend(theirs.commits_from(at));
            let finding = ForkFinding {
                height: at,
                pre: mine.commits_from(at).first().and_then(|c| c.pre.clone()),
                commits: [ours, rival],
                rival: bundle,
            };
            Ok((PeerStanding::Forked, vec![finding]))
        },
    }
}

/// What a fork is verified against: a principal at the record's genesis
/// and the record's first `count` commits (its whole chain if it holds
/// fewer).
async fn fork_context(
    record: &Record,
    count: usize,
) -> Result<(Principal<MemoryStorage>, Vec<PatchEntry>), &'static str> {
    let prefix = record.chain_entries(count).await?;
    let root = match &record.anchor {
        Anchor::GenesisKey(key) => Ok(key.clone()),
        Anchor::GenesisCommit(_) => opener_key(&prefix),
    };
    const NOT_OPENED: &str = "the record's genesis does not open a principal";
    let root = root.map_err(|_| NOT_OPENED)?;
    let mut base = Principal::implicit(root).await.map_err(|_| NOT_OPENED)?;
    base.set_clock(record.clock);
    Ok((base, prefix))
}

/// A peer that retains more than one branch serves the proof: fork
/// evidence the verifier replays from its own chain.
async fn evidence<C: Connector>(
    record: &Record,
    connector: &C,
    outcome: &mut PeerOutcome,
    forks: &mut Vec<ForkFinding>,
    sink: &mut Sink<'_>,
) {
    let Some(held) = &record.held else { return };
    let target = format!(
        "/evidence?pg={}",
        percent_encode_query_value(&record.id.to_string())
    );
    let Ok(payload) = payload_of(connector, &target).await else {
        outcome.rejected_evidence.push(EvidenceFailure::Malformed(
            "the evidence could not be fetched",
        ));
        return;
    };
    let Some(items) = payload.get("items").and_then(Value::as_array) else {
        outcome
            .rejected_evidence
            .push(EvidenceFailure::Malformed("items is not an array"));
        return;
    };
    let (base, prefix) = match fork_context(record, usize::MAX).await {
        Ok(context) => context,
        Err(why) => {
            outcome
                .rejected_evidence
                .push(EvidenceFailure::Malformed(why));
            return;
        },
    };
    let items: Vec<&Value> = items.iter().take(MAX_EVIDENCE_ITEMS).collect();
    let chain_ids: Vec<Option<String>> = held.principal.commits().map(commit_id_of).collect();
    let set = verify_fork_items(&items, &record.id, &base, &prefix, &chain_ids).await;
    for (proof, rival) in set.forks {
        let height = usize::try_from(proof.height).unwrap_or(usize::MAX);
        if let Some((id, pr)) = proof.rival(&chain_ids) {
            sink.branches
                .push(held_commit(height, id, proof.pre.clone(), pr, &rival));
        }
        forks.push(ForkFinding {
            height,
            pre: proof.pre,
            commits: proof.commits,
            rival,
        });
    }
    for e in set.extensions {
        let height = usize::try_from(e.height).unwrap_or(usize::MAX);
        sink.branches
            .push(held_commit(height, e.id, Some(e.pre), e.pr, &e.bundle));
        sink.extensions.push(e.bundle);
    }
    outcome.rejected_evidence.extend(set.rejected);
}

/// Fetch the naked revokes `connector` holds for `tmbs`, as served and
/// unverified: pass each through [`verify_naked_revoke`] (or
/// [`PeerChain::observe_naked_revoke`](crate::PeerChain::observe_naked_revoke))
/// before believing it.
///
/// # Errors
///
/// A [`PatchFailure`] when the peer cannot be reached or does not answer in
/// the envelope shape.
pub async fn fetch_revoked<C: Connector>(
    connector: &C,
    tmbs: &[Thumbprint],
) -> Result<Vec<Value>, PatchFailure> {
    let list = tmbs
        .iter()
        .map(Thumbprint::to_b64)
        .collect::<Vec<_>>()
        .join(",");
    let target = format!("/revoked?tmbs={}", percent_encode_query_value(&list));
    payload_of(connector, &target)
        .await?
        .get("revoked")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| PatchFailure::MalformedResponse("revoked is not an array".into()))
}

/// The resync proofs `connector` serves for the principal `principal_id`
/// (SPEC 15.8 item 2): each `{pay, sig}` as the peer holds it, unverified,
/// at most [`MAX_RESYNCS`] of them. A reader checks each against the
/// branch it holds ([`Record::asserted`], or the storage engine's
/// `submit_resync`): the peer is a mirror of the proof, not its authority.
///
/// # Errors
///
/// A [`PatchFailure`] when the proofs cannot be fetched or the answer is
/// not the envelope shape.
pub async fn fetch_resyncs<C: Connector>(
    connector: &C,
    principal_id: &PrincipalGenesis,
) -> Result<Vec<Value>, PatchFailure> {
    let target = format!(
        "/resync?pg={}",
        crate::patch::percent_encode_query_value(&principal_id.to_string())
    );
    let mut found = payload_of(connector, &target)
        .await?
        .get("resyncs")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| PatchFailure::MalformedResponse("resyncs is not an array".into()))?;
    found.truncate(MAX_RESYNCS);
    Ok(found)
}

async fn pull_revokes<C: Connector>(
    record: &mut Record,
    peer: &PinnedPeer<'_, C>,
    outcome: &mut PeerOutcome,
    revoked: &mut Vec<RevokedKey>,
) {
    let asked = record.unrevoked_keys();
    if record.held.is_none() {
        return;
    }
    let found = match verified_revokes(peer.connector, &peer.peer.url, &asked).await {
        Ok((found, rejected)) => {
            outcome.rejected_revokes.extend(rejected);
            found
        },
        Err(failure) => {
            outcome.revoke_fetch = Some(failure);
            return;
        },
    };
    for revoke in found {
        // Every Coz-valid revoke is accepted; the first of a key sets its
        // cutoff at our own receipt time, and later ones change nothing.
        if let std::collections::btree_map::Entry::Vacant(slot) =
            record.dead.entry(revoke.tmb.to_b64())
        {
            slot.insert((record.clock)());
            revoked.push(revoke);
        }
    }
}

/// The naked revokes `connector` (named `peer`) serves for `keys`, each
/// verified (SPEC 6.4), and why each other one was refused. Only revokes
/// of keys asked about are kept: a peer cannot grow a holder's memory with
/// revokes of strangers. The pull step and a witness's sync both ask
/// through this.
///
/// # Errors
///
/// A [`PatchFailure`] when the revokes cannot be fetched.
pub async fn verified_revokes<C: Connector>(
    connector: &C,
    peer: &str,
    keys: &[Thumbprint],
) -> Result<(Vec<RevokedKey>, Vec<RevokeFailure>), PatchFailure> {
    let mut found: Vec<RevokedKey> = Vec::new();
    let mut rejected = Vec::new();
    for batch in keys.chunks(REVOKE_BATCH) {
        let served = fetch_revoked(connector, batch).await?;
        verify_served(&served, batch, peer, &mut found, &mut rejected);
    }
    Ok((found, rejected))
}

/// Keep the revokes of `served` that verify (SPEC 6.4) and name a key of
/// `asked`, one per key, the first served; a peer that repeats a key's
/// revoke adds nothing.
fn verify_served(
    served: &[Value],
    asked: &[Thumbprint],
    peer: &str,
    found: &mut Vec<RevokedKey>,
    rejected: &mut Vec<RevokeFailure>,
) {
    for envelope in served {
        match verify_naked_revoke(envelope) {
            Ok(revoke)
                if asked.contains(&revoke.tmb) && !found.iter().any(|f| f.tmb == revoke.tmb) =>
            {
                found.push(RevokedKey {
                    tmb: revoke.tmb,
                    rvk: revoke.rvk,
                    peer: peer.to_owned(),
                    envelope: envelope.clone(),
                });
            },
            Ok(_) => {},
            Err(failure) => rejected.push(failure),
        }
    }
}

/// Take in what an exchange file carries about the principal: each of its
/// chains compared with the record as a peer's whole chain is, and its
/// revokes verified as a peer's are. The file makes no statement of its
/// own, so there is nothing to attest and nothing is believed but what
/// replays from the anchor and verifies by signature.
pub async fn import_bundle(record: &mut Record, bundle: &ExchangeBundle) -> PullReport {
    let mut report = PullReport::default();
    for chain in &bundle.chains {
        let entries: Vec<PatchEntry> = chain
            .commits
            .iter()
            .enumerate()
            .map(|(sequence, b)| PatchEntry {
                sequence: sequence as u64,
                bundle: Ok(b.clone()),
            })
            .collect();
        let actions: Vec<ActionBundle> = chain
            .actions
            .iter()
            .map(|a| ActionBundle { blobs: a.decoded() })
            .collect();
        let mut outcome = PeerOutcome {
            peer: BUNDLE_PEER.to_owned(),
            standing: PeerStanding::Current,
            head: None,
            rejected_evidence: Vec::new(),
            rejected_revokes: Vec::new(),
            revoke_fetch: None,
        };
        match compare_chain(record, &entries, &actions, &mut report.branches).await {
            Ok((standing, forks)) => {
                outcome.standing = standing;
                for fork in forks {
                    if !report.forks.iter().any(|f| f.same_fork(&fork)) {
                        report.forks.push(fork);
                    }
                }
            },
            Err(failure) => outcome.standing = PeerStanding::Failed(failure),
        }
        report.peers.push(outcome);
    }
    let asked = record.unrevoked_keys();
    if record.held.is_some() {
        let (mut found, mut rejected) = (Vec::new(), Vec::new());
        for batch in asked.chunks(REVOKE_BATCH) {
            verify_served(
                &bundle.revoked,
                batch,
                BUNDLE_PEER,
                &mut found,
                &mut rejected,
            );
        }
        for revoke in found {
            if let std::collections::btree_map::Entry::Vacant(slot) =
                record.dead.entry(revoke.tmb.to_b64())
            {
                slot.insert((record.clock)());
                report.revoked.push(revoke);
            }
        }
        if let Some(outcome) = report.peers.first_mut() {
            outcome.rejected_revokes.extend(rejected);
        }
    }
    report
}

/// The name an exchange file's outcome carries in a [`PullReport`].
pub const BUNDLE_PEER: &str = "bundle";
