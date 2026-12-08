//! The verifier's own record of one principal: the chain it has replayed, the keys it has seen
//! revoked, and the anchor everything replays from.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use coz::Thumbprint;
use cyphr::eml::MemoryStorage;
use cyphr::fork::{Held as HeldCommit, Judged, SignerAt};
use cyphr::principal::{Clock, system_clock};
use cyphr::replay::{WireBundle, replay_held};
use cyphr::revoke::Cutoff;
use cyphr::state::TaggedDigest;
use cyphr::{Commit, Key, NoTips, Principal, PrincipalGenesis, StateDigest as _, TipSource};
use serde_json::Value;

use super::heads::*;
use super::verdict::*;
use super::{PinError, VerifierStore};
use crate::embedded::follow_kt;
use crate::evidence::pg_names;
use crate::extension::{ExtensionOffer, confirm_extension};
use crate::patch::{ActionBundle, PatchEntry, Step, replay_order};
use crate::peer::{EntryRefusal, PeerFailure, decode_entry, entry_failure};

/// Most patch entries one pull replays from one peer; the same bound
/// [`PeerLimits`](crate::PeerLimits) defaults to.
pub const DEFAULT_PATCH_CAP: usize = 10_000;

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
    /// A Principal Root the principal held, as `ALG:digest`: how an
    /// embedder's Key Tree names an embedded principal. The opener key is
    /// read from the served genesis commit, and the chain must have held
    /// this root: a root includes the commit root, so it names one chain,
    /// which the PG of a key set another opener also derives does not.
    HeldPr(String),
}

/// The verifier's own record of one principal: the chain it has replayed,
/// and the keys it has seen revoked. Built only from [`Record::new`],
/// [`Record::from_entries`], [`Record::resume`] and what [`pull`](super::pull::pull) verifies;
/// it never regresses.
pub struct Record {
    pub(super) id: PrincipalGenesis,
    pub(super) anchor: Anchor,
    pub(super) clock: Clock,
    /// The visits one follow of an embedded principal may spend while a
    /// commit of this record is replayed.
    pub(super) follow_budget: usize,
    pub(super) held: Option<Held>,
    /// Where the commits a [`resume`](Record::resume)d record holds only as
    /// verified state are stored.
    pub(super) source: Option<Arc<dyn ChainSource>>,
    /// Naked-revoked keys, by thumbprint, each with its cutoff: the record's
    /// clock when it accepted the first revoke of the key.
    pub(super) dead: BTreeMap<String, i64>,
    /// Commits this record has run through the core, whether the chain they
    /// built was kept or compared and dropped: what a pull cost in protocol
    /// checks, for a test or a metric to hold to "only what is new".
    pub(super) replayed: AtomicU64,
}

pub(super) struct Held {
    pub(super) principal: Principal<MemoryStorage>,
    /// How many commits were verified before this record opened (its
    /// [`resume`](Record::resume) state): their entries are not held here,
    /// the record's [`ChainSource`] has them. 0 for a record built by
    /// replay.
    pub(super) base: usize,
    /// The entries of the commits replayed since `base`, in chain order.
    pub(super) entries: Vec<PatchEntry>,
    /// Every bundle replayed since the record opened, commits and
    /// action-only bundles, in replay order: what a holder that keeps the
    /// chain must store to catch up.
    pub(super) log: Vec<WireBundle>,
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
            follow_budget: cyphr::DEFAULT_BUDGET,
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
        Self::from_entries_with(
            principal_id,
            anchor,
            clock,
            entries,
            actions,
            cyphr::DEFAULT_BUDGET,
            &mut NoTips,
        )
        .await
    }

    /// [`from_entries`](Self::from_entries) judging the signers of embedded
    /// principals (SPEC 10.3) by the tips `tips` holds.
    ///
    /// # Errors
    ///
    /// As [`from_entries`](Self::from_entries).
    pub async fn from_entries_with<T: TipSource>(
        principal_id: &PrincipalGenesis,
        anchor: Anchor,
        clock: Clock,
        entries: &[PatchEntry],
        actions: &[ActionBundle],
        budget: usize,
        tips: &mut T,
    ) -> Result<Self, PeerFailure> {
        let mut record = Self::new(principal_id, anchor)
            .with_clock(clock)
            .with_follow_budget(budget);
        if !entries.is_empty() {
            record.held = Some(record.replay_full(entries, actions, tips).await?);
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

    /// Spend at most `budget` visits following the embedded principals a
    /// signer of a replayed commit may belong to; a service's policy.
    #[must_use]
    pub fn with_follow_budget(mut self, budget: usize) -> Self {
        self.follow_budget = budget;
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
    /// answer (`Principal::authorize`) and no verified naked revoke
    /// whose cutoff stops `now` ([`Cutoff::stops`]). A relying party asks at its
    /// own clock, never at a date the signer chose.
    #[must_use]
    pub fn authorizes(&self, tmb: &Thumbprint, now: i64) -> bool {
        self.authorized_key(tmb, now).is_some()
    }

    /// The key `tmb` signs with for the principal at `now`, if
    /// [`authorizes`](Self::authorizes): the chain's own key, or the key of
    /// an embedded principal the record followed (SPEC 10.3). How a relying
    /// party reads the public half it verifies a login against.
    #[must_use]
    pub fn authorized_key(&self, tmb: &Thumbprint, now: i64) -> Option<&Key> {
        if self.stopped(tmb, Some(now)) {
            return None;
        }
        self.held.as_ref()?.principal.authorize(tmb, now).ok()
    }

    /// Whether a verified naked revoke of `tmb` stops a statement dated
    /// `now` (`None`: undated).
    pub(super) fn stopped(&self, tmb: &Thumbprint, now: Option<i64>) -> bool {
        self.dead
            .get(&tmb.to_b64())
            .is_some_and(|cutoff| Cutoff(*cutoff).stops(now))
    }

    /// The thumbprints of the keys a naked revoke could still change:
    /// every key the chain ever held, active or not (the owner removing a
    /// key does not make its revoke any less news to a holder that never
    /// heard it), less the keys with a verified revoke already. What
    /// [`pull`](super::pull::pull) asks each peer about, and what a holder that skips a pull
    /// must ask about instead.
    #[must_use]
    pub fn unrevoked_keys(&self) -> Vec<TaggedDigest> {
        self.held.as_ref().map_or_else(Vec::new, |h| {
            h.principal
                .ever_held_tagged()
                .into_iter()
                .filter(|t| {
                    !self
                        .dead
                        .contains_key(&Thumbprint::from_bytes(t.as_bytes().to_vec()).to_b64())
                })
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

    /// Load the cutoffs the store holds for the keys of the record's chain
    /// into the record's read cache, keeping the earliest, so a verdict on
    /// a key's activity reflects every revoke the node has noted, whichever
    /// process noted it. The store is the source; the record only caches.
    ///
    /// # Errors
    ///
    /// [`PinError`] when the store cannot be read: a fault is not "no
    /// cutoff".
    pub async fn load_cutoffs(&mut self, store: &impl VerifierStore) -> Result<(), PinError> {
        let keys = self
            .held
            .as_ref()
            .map_or_else(Vec::new, |h| h.principal.ever_held_keys());
        for tmb in keys {
            if let Some(cutoff) = store.cutoff(&tmb).await? {
                self.dead
                    .entry(tmb.to_b64())
                    .and_modify(|held| *held = (*held).min(cutoff.0))
                    .or_insert(cutoff.0);
            }
        }
        Ok(())
    }

    /// Judge the resync proofs in `pops` (SPEC 15.8 item 2) against the
    /// record's chain and the commits `known`: the chain's window and the
    /// kept branches, as [`cyphr::fork::assessment`] reads them.
    ///
    /// Each proof is judged once by [`cyphr::fork::judge_pop`], and the
    /// record supplies only the key its signer held at the root: read off
    /// the chain's key history, or replayed on one of `lines` (a rival
    /// branch and its extensions, each verified on the chain below
    /// `height`). A proof that speaks is returned by `(root, signer)`; one
    /// that cannot speak, or is refuted, or names nothing held, is dropped.
    /// A proof naming a commit of `known` this record cannot read keys
    /// from (its line is not at hand) is *unplaced*: it may be the proof
    /// that makes the fork Error for good, which the servers read, so the
    /// caller fails closed on it. A record resumed from verified state
    /// holds no entries to replay and judges nothing.
    ///
    /// A proof first received after a revoke of its signer is noted (in the
    /// record, or in `store`) is refused whatever its date; one accepted
    /// before stands. Acceptance is kept in `store`.
    ///
    /// # Errors
    ///
    /// [`PinError`] when the store cannot be read or written: a fault is
    /// not an empty answer.
    pub async fn asserted(
        &self,
        pops: &[Value],
        lines: &[BranchLine],
        known: &[HeldCommit],
        store: &impl VerifierStore,
    ) -> Result<Asserted, PinError> {
        let mut out = Asserted::default();
        let Some(held) = self.held.as_ref().filter(|h| h.base == 0) else {
            return Ok(out);
        };
        // What the node accepted before is read from its store, never from
        // this process's memory, so a restart changes no verdict.
        let mut accepted = store.accepted(&self.id).await?;
        let pr_at = |principal: &Principal<MemoryStorage>, index: usize| {
            principal
                .commit_at(index)
                .and_then(|c| c.pr().as_multihash().tagged_first().ok())
                .map(|d| d.to_string())
        };
        // Where each root sits: on the chain, or on a replayed line (each
        // replayed once, over the chain below its fork), so a proof is
        // placed by lookup and a flood of them costs a lookup each.
        let on_chain: HashMap<String, usize> = (0..held.principal.commit_count())
            .filter_map(|i| Some((pr_at(&held.principal, i)?, i)))
            .collect();
        let mut replayed: Vec<Vec<PatchEntry>> = Vec::new();
        let mut on_line: HashMap<String, (usize, usize)> = HashMap::new();
        for line in lines {
            let Some(below) = held.entries.get(..line.height) else {
                continue;
            };
            let mut entries = below.to_vec();
            entries.extend(line.bundles.iter().enumerate().map(|(i, b)| PatchEntry {
                sequence: (line.height + i) as u64,
                bundle: Ok(b.clone()),
            }));
            if let Ok(h) = self.replay_full(&entries, &[], &mut NoTips).await {
                for at in line.height..h.principal.commit_count() {
                    if let Some(pr) = pr_at(&h.principal, at) {
                        on_line.entry(pr).or_insert((replayed.len(), at));
                    }
                }
                replayed.push(entries);
            }
        }
        // The state a line root is read in: the entries up to it, replayed.
        let mut states: HashMap<String, Option<Held>> = HashMap::new();
        // Pairs already judged to speak or to be silent in this call: both
        // follow from the pair alone, so a repeat is not judged again.
        let mut settled: std::collections::HashSet<cyphr::fork::Asserted> = Default::default();
        for pop in pops {
            let Ok(resync) = cyphr::resync::parse_resync(pop) else {
                continue;
            };
            let pair = (resync.id.clone(), resync.tmb.to_b64());
            if settled.contains(&pair) {
                continue;
            }
            // A proof confirms current possession (SPEC 13) and is not
            // authentication after the fact: one first received after this
            // record noted a revoke of its signer is refused whatever date
            // the signer wrote on it, and one accepted earlier stands.
            let before = accepted.contains(&resync);
            if !before
                && (self.dead.contains_key(&pair.1) || store.cutoff(&resync.tmb).await?.is_some())
            {
                continue;
            }
            // The key the signer held in the state the proof names, never
            // read by the proof's own date, which its signer controls (SPEC
            // 15.9).
            let at = if let Some(&at) = on_chain.get(&resync.id) {
                held.principal
                    .key_at_position(&resync.tmb, at as u64)
                    .map_or(SignerAt::NotAKey, |key| SignerAt::Key(key.clone()))
            } else if let Some(&(line, at)) = on_line.get(&resync.id) {
                if !states.contains_key(&resync.id) {
                    let prefix = replayed
                        .get(line)
                        .and_then(|entries| entries.get(..=at))
                        .unwrap_or(&[]);
                    let state = self.replay_full(prefix, &[], &mut NoTips).await.ok();
                    states.insert(resync.id.clone(), state);
                }
                match states.get(&resync.id).and_then(Option::as_ref) {
                    Some(state) => state
                        .principal
                        .key_at_position(&resync.tmb, at as u64)
                        .map_or(SignerAt::NotAKey, |key| SignerAt::Key(key.clone())),
                    None => SignerAt::Unplaced,
                }
            } else if known.iter().any(|h| h.pr == resync.id) {
                SignerAt::Unplaced
            } else {
                SignerAt::NotHeld
            };
            let key = match &at {
                SignerAt::Key(key) => Some(key.clone()),
                _ => None,
            };
            match cyphr::fork::judge_pop(pop, known, |_, _| at) {
                Judged::Speaks(proof) => {
                    if let (false, Some(key)) = (before, &key) {
                        let envelope = serde_json::to_vec(pop).map_err(|e| {
                            PinError::Store(format!("the proof is not serializable: {e}"))
                        })?;
                        store.accept(&self.id, &resync, &envelope, key).await?;
                        accepted.push(resync);
                    }
                    settled.insert(proof.clone());
                    out.proofs.push((proof, pop.clone()));
                },
                Judged::Silent => {
                    settled.insert(pair);
                },
                Judged::Unplaced => {
                    if !out.unplaced.contains(pop) {
                        out.unplaced.push(pop.clone());
                    }
                },
                Judged::Refuted => {},
            }
        }
        Ok(out)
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
    pub(super) async fn chain_entries(
        &self,
        count: usize,
    ) -> Result<Vec<PatchEntry>, &'static str> {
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
    pub(super) async fn extend<T: TipSource>(
        &mut self,
        entries: &[PatchEntry],
        actions: &[ActionBundle],
        claim: Option<&ExtensionOffer>,
        tips: &mut T,
    ) -> Result<(), PeerFailure> {
        let Some(held) = &mut self.held else {
            self.held = Some(self.replay_full(entries, actions, tips).await?);
            return Ok(());
        };
        held.extend(
            entries,
            actions,
            claim,
            self.clock,
            (&self.replayed, self.follow_budget),
            tips,
        )
        .await
    }

    /// The chain `entries` form from the anchor, replayed from scratch.
    pub(super) async fn replay_full<T: TipSource>(
        &self,
        entries: &[PatchEntry],
        actions: &[ActionBundle],
        tips: &mut T,
    ) -> Result<Held, PeerFailure> {
        let root = match &self.anchor {
            Anchor::GenesisKey(key) => key.clone(),
            Anchor::GenesisCommit(_) | Anchor::HeldPr(_) => opener_key(entries)?,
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
        held.replay(entries, actions, (&self.replayed, self.follow_budget), tips)
            .await?;
        if let Anchor::GenesisCommit(want) = &self.anchor
            && held.commit_id_at(0).as_ref() != Some(want)
        {
            return Err(PeerFailure::AnchorMismatch);
        }
        if let Anchor::HeldPr(member) = &self.anchor
            && !held.principal.has_held_tagged(member)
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
    pub(super) async fn replay<T: TipSource>(
        &mut self,
        entries: &[PatchEntry],
        actions: &[ActionBundle],
        (tally, budget): (&AtomicU64, usize),
        tips: &mut T,
    ) -> Result<(), PeerFailure> {
        for step in replay_order(self.principal.commit_count(), entries, actions) {
            match step {
                Step::Commit(index, entry) => {
                    let bundle = entry.bundle.as_ref().map_err(|defect| PeerFailure::Entry {
                        index,
                        defect: *defect,
                    })?;
                    let id = replay_following(&mut self.principal, bundle, budget, tips)
                        .await
                        .map_err(|refusal| entry_failure(index, refusal))?;
                    tally.fetch_add(1, Ordering::Relaxed);
                    // Only a bundle that formed a commit is that commit's
                    // entry: `entries` is read by commit position, so an
                    // action-only entry served among the commits must not
                    // take a slot and shift every later commit's bundle.
                    if id.tr.is_some() {
                        self.entries.push(entry.clone());
                    }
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
                    replay_following(&mut self.principal, &only, budget, tips)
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
    pub(super) fn commits_from(&self, from: usize) -> Vec<HeldCommit> {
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
                let bundle = index
                    .checked_sub(self.base)
                    .and_then(|i| self.entries.get(i))
                    .and_then(|e| e.bundle.as_ref().ok());
                let signed = bundle.map_or_else(Vec::new, signers);
                let introduced = bundle.map_or_else(Vec::new, introduced);
                let via_embedded = bundle.and_then(|b| b.decode().ok()).is_some_and(|b| {
                    let state = self.principal.state();
                    let direct =
                        |tmb: &coz::Thumbprint| cyphr::fork::key_before(state, index as u64, tmb);
                    cyphr::replay::via_embedded(state, &b, direct)
                });
                out.push(HeldCommit {
                    sequence: index as u64,
                    id,
                    pre: if index == 0 { None } else { below.clone() },
                    pr,
                    signed,
                    introduced,
                    via_embedded,
                });
            }
            below = pr;
        }
        out
    }

    /// Whether every head is a commit this chain holds.
    pub(super) fn holds_all(&self, heads: &[Head]) -> bool {
        heads
            .iter()
            .all(|h| self.commit_id_at(h.sequence).as_deref() == Some(h.tip.as_str()))
    }

    /// The tagged id of the commit at `index`.
    pub(super) fn commit_id_at(&self, index: usize) -> Option<String> {
        self.principal.commit_at(index).and_then(commit_id_of)
    }

    /// Whether every action of `only` is one the principal already holds.
    pub(super) fn holds_actions(&self, only: &WireBundle) -> bool {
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
    pub(super) fn links(&self) -> Vec<Link> {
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
    pub(super) async fn extend<T: TipSource>(
        &mut self,
        entries: &[PatchEntry],
        actions: &[ActionBundle],
        claim: Option<&ExtensionOffer>,
        clock: Clock,
        (tally, budget): (&AtomicU64, usize),
        tips: &mut T,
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
        let replayed = match self.replay(entries, actions, (tally, budget), tips).await {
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

/// Decode and replay one entry's bundle, after following the embedded
/// principals a signer of it outside the principal's own keys may belong
/// to (SPEC 10.7: a reference triggers tip retrieval when authentication
/// needs it), so the core judges that signer by the tip `tips` retrieved
/// (SPEC 10.5). With every signer an own key there is nothing to retrieve.
async fn replay_following<T: TipSource>(
    principal: &mut Principal<MemoryStorage>,
    bundle: &WireBundle,
    budget: usize,
    tips: &mut T,
) -> Result<cyphr::replay::BundleId, EntryRefusal> {
    let decoded = decode_entry(bundle)?;
    if decoded
        .cozies()
        .any(|coz| principal.state().get_key(&coz.header().tmb).is_none())
    {
        follow_kt(principal, tips, budget).await;
    }
    replay_held(principal, &decoded)
        .await
        .map_err(|e| EntryRefusal::Replay(e.source))
}

/// The key a genesis commit opens with, read from the commit a peer
/// served. It only picks the replay root: the anchor's commit id, checked
/// after replay, is what authenticates it.
pub(super) fn opener_key(entries: &[PatchEntry]) -> Result<Key, PeerFailure> {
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

pub(super) fn commit_id_of(commit: &Commit) -> Option<String> {
    commit.tr().0.tagged_first().ok().map(|d| d.to_string())
}

/// What names a commit for comparing two chains: its TR and the PR it
/// leads to. The actions a commit carries inline are recorded data, and a
/// peer that holds them as bundles of their own holds the same commit.
#[derive(PartialEq, Eq)]
pub(super) struct Link {
    pub(super) tr: cyphr::TransactionRoot,
    pub(super) pr: cyphr::PrincipalRoot,
}

/// The thumbprints of the keys the bundle's transactions introduce: the
/// core's own extraction, as the storage engine fills it.
pub(super) fn introduced(bundle: &WireBundle) -> Vec<String> {
    bundle.decode().map_or_else(
        |_| Vec::new(),
        |b| b.introduced_keys().map(|k| k.tmb().to_b64()).collect(),
    )
}

/// The signers of the bundle's transactions, in signed order. Actions
/// riding the bundle are not the commit's: a peer attaches them freely, so
/// counting them would let it name the key that settled the commit.
pub(super) fn signers(bundle: &WireBundle) -> Vec<String> {
    bundle.decode().map_or_else(
        |_| Vec::new(),
        |b| {
            b.txs()
                .iter()
                .flatten()
                .map(|c| c.header().tmb.to_b64())
                .collect()
        },
    )
}
