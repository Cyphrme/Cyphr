//! Principal (identity) types.
//!
//! A Principal is a self-sovereign identity in the Cyphr protocol.
//!
//! The type, its shared state ([`PrincipalCore`]) and the one place that
//! state is assembled live here; behaviour is split by concern:
//! `genesis` (construction and genesis finalization), `accessors`
//! (read-only views and configuration), `proofs` (inclusion and
//! consistency proofs), `data` (Level 4 action recording) and `apply`
//! (transaction application and commit finalization).

mod accessors;
mod apply;
mod data;
pub(crate) use data::Arrival;
pub use projection::StateProjection;
mod embedded;
mod genesis;
mod projection;
mod proofs;
#[cfg(test)]
mod tests;
mod timeline;
mod trees;

use std::collections::{BTreeMap, BTreeSet};

use coz::Thumbprint;
use indexmap::IndexMap;

use crate::action::Action;
use crate::commit::Commit;
use crate::embedded::Mode;
use crate::error::{Error, Result};
use crate::grown::Grown;
use crate::key::Key;
use crate::multihash::MultihashDigest;
use crate::nonce::{NonceLevel, NonceSets};
use crate::state::{
    AuthRoot, DataRoot, HashAlg, KeyRoot, PrincipalGenesis, PrincipalRoot, StateRoot,
};
use crate::state_trees::{Change, StateTrees};

/// The verifier's clock: Unix seconds, injected so the core never reads
/// ambient time on a platform that has none (wasm32-unknown-unknown).
pub type Clock = fn() -> i64;

/// Default tolerance for a `now` ahead of the verifier clock: the +-360 s of
/// SPEC 15.9. A `now` past `clock() + DEFAULT_MAX_CLOCK_SKEW` is `TimestampFuture`.
pub const DEFAULT_MAX_CLOCK_SKEW: u64 = 360;

/// Largest valid `now`, 2^53 - 1 (SPEC 6.4: an integer in `1..2^53-1`, the
/// range every JSON consumer reads exactly). Spec 4.1 states no range for a
/// coz `now`; applying the 6.4 range to every coz is the implementation's
/// reading, pending the spec author's answer.
pub const MAX_NOW: i64 = (1 << 53) - 1;

/// Wall-clock Unix seconds. A clock before the epoch reads 0, which refuses
/// every `now` as future, so a broken clock fails closed. Without ambient
/// time (wasm32-unknown-unknown, where `SystemTime::now` panics) it also
/// reads 0 until the host installs a clock with `Principal::set_clock`.
pub fn system_clock() -> i64 {
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(0)
    }
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    {
        0
    }
}

// ============================================================================
// AuthLedger
// ============================================================================

/// Auth ledger holding keys and commits.
#[derive(Debug, Clone, Default)]
pub struct AuthLedger {
    /// Active keys (tmb b64 string → Key).
    pub keys: IndexMap<String, Key>,
    /// Revoked keys for historical verification.
    pub revoked: IndexMap<String, Key>,
    /// Every key this chain has revoked, kept after `key/delete` removes the
    /// key from `revoked` (SPEC 6.4: never trusted again). Derived from the
    /// revokes alone, so it is in no root.
    pub(crate) ever_revoked: BTreeSet<String>,
    /// Finalized commits (atomic coz bundles).
    pub commits: Grown<Vec<Commit>>,
}

/// Data ledger holding actions (Level 4+): the Data Tree (DT).
///
/// A data action is recorded in DT and nowhere else: DT is a point-in-time
/// snapshot with no chain (SPEC 2.3.3), and DR enters the Principal Tree
/// only as the `id` a `ds/create` signs (SPEC 4.8.2).
///
/// The ledger is a grow-only set of the actions this principal holds, with
/// no verdict stored beside them: whether one counts is read from the key
/// timeline when DT is read ([`PrincipalState::actions`]), so the ledger is
/// the same whatever order commits and actions arrived in.
#[derive(Debug, Clone, Default)]
pub struct DataLedger {
    /// Every held action, in the order SPEC 4.8.1 gives DT: by `now`, then
    /// by `czd`.
    pub(crate) actions: Grown<BTreeMap<(i64, Vec<u8>), Action>>,
    /// The latest `now` any held action of a key carries, by thumbprint:
    /// `last_used` of a key follows it however the key came to be held, so
    /// a key removed and added again reads as the history says.
    pub(crate) last_signed: BTreeMap<String, i64>,
}

// ============================================================================
// Feature Levels
// ============================================================================

/// Feature level of a principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
#[non_exhaustive]
pub enum Level {
    /// Single static key.
    L1 = 1,
    /// Key replacement.
    L2 = 2,
    /// Multi-key.
    L3 = 3,
    /// Data layer (AAA).
    L4 = 4,
}

// ============================================================================
// Principal — Enum-based type safety for PR (Approach C)
// ============================================================================

/// The tree changes recorded and not yet handed to the tip's trees. It is
/// the trees' bookkeeping and no part of the state, so it prints nothing: two
/// states of one record are equal whether or not either has been drained.
#[derive(Default, Clone)]
pub(crate) struct Queued(Vec<Change>);

impl std::ops::Deref for Queued {
    type Target = Vec<Change>;

    fn deref(&self) -> &Vec<Change> {
        &self.0
    }
}

impl std::ops::DerefMut for Queued {
    fn deref_mut(&mut self) -> &mut Vec<Change> {
        &mut self.0
    }
}

impl std::fmt::Debug for Queued {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Queued")
    }
}

/// Shared internal state for all Principal variants: everything but the
/// commit log, which [`Principal`] owns beside it.
///
/// Every field *except* PR lives here. PR is structurally absent for Nascent
/// principals and structurally present for Established ones — invalid states
/// are unrepresentable.
///
/// # Visibility
///
/// `pub` to satisfy `Deref<Target = PrincipalCore>` on [`PrincipalState`].
/// All fields are `pub(crate)` — external code cannot access them.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct PrincipalCore {
    /// Current Principal State.
    pub(crate) pr: PrincipalRoot,
    /// Every PR this principal has held, oldest first: the PR it was born
    /// with, then the PR after each commit. A PR
    /// is a point-in-time snapshot (SPEC 3.7.1), so merge matching
    /// (SPEC 11.5.1) needs the history, not only the current PR. Rebuilt
    /// by replaying history.
    pub(crate) held_prs: Grown<Vec<PrincipalRoot>>,
    /// Current Key Root; `None` once no key remains (SPEC 3.7: an empty
    /// component is omitted, so a Dead principal has no KT).
    pub(crate) kr: Option<KeyRoot>,
    /// Current Commit ID (Merkle root of last commit's cozies).
    pub(crate) tr: Option<crate::transaction_root::TransactionRoot>,
    /// What changed the state trees since they last held this state, in
    /// order: recorded as the cozies apply, for the tip's stored trees.
    pub(crate) pending: Queued,
    /// Current Commit Root (CR).
    pub(crate) cr: Option<crate::commit_root::CommitRoot>,
    /// Current State Root: SR = MR(AR, DR?, embedding?).
    pub(crate) sr: Option<StateRoot>,
    /// Current Auth Root; `None` once no key remains (see `kr`).
    pub(crate) ar: Option<AuthRoot>,
    /// Current Data State (Level 4+).
    pub(crate) dr: Option<DataRoot>,
    /// Auth ledger.
    pub(crate) auth: AuthLedger,
    /// Which key was active when (SPEC 6.5), the authority for a data
    /// action. Rebuilt by replaying history.
    pub(crate) key_timeline: timeline::KeyTimeline,
    /// Data ledger (Level 4+).
    pub(crate) data: DataLedger,
    /// Full czd bytes of every transaction coz and data action this
    /// principal has included (SPEC §7.6). Keyed on the whole digest, not a
    /// prefix: czd width follows the signing algorithm (ES384 = 48 bytes).
    /// Rebuilt by replaying history; there is no checkpoint restore.
    /// Ordered, so two states that hold the same czds print the same.
    pub(crate) included_czds: Grown<BTreeSet<Vec<u8>>>,
    /// Nonces held at the PR, AT and KT levels (SPEC §10.1).
    pub(crate) nonces: NonceSets,
    /// Latest timestamp of the chain (SPEC §14.1): its commits' cozies.
    pub(crate) latest_timestamp: i64,
    /// Verifier time source for the future-timestamp bound.
    pub(crate) clock: Clock,
    /// Base64 thumbprint of the genesis key, the key the principal was
    /// constructed from.
    pub(crate) genesis_key: String,
    /// Whether the genesis key's own `key/create` has been applied. Every
    /// key enters through a `key/create`, the genesis key included (SPEC
    /// 5.1 step 1, 7.7 Example 1); the genesis key sits in the KT from
    /// construction so a principal that never commits (Levels 1 and 2)
    /// still has one, and this tells the two apart.
    pub(crate) genesis_created: bool,
    /// `principal/delete` has been signed (SPEC.md §11.1 `Deleted`). Set
    /// when the `principal/delete` cozy is applied; read by the derivation
    /// in [`crate::lifecycle`].
    pub(crate) deleted: bool,
    /// `true` from the moment a `principal/delete` cozy is applied until
    /// the commit carrying it is successfully finalized (cleared when the
    /// commit is staged, on the projected state the commit adopts). Scopes
    /// the `CommitCreate` exemption from [no-transactions-on-deleted] to
    /// same-commit finalization only: a commit/create finalizing a delete
    /// applied earlier in this same, still-open commit is exempt; a
    /// commit/create in a later, separately-finalized commit against an
    /// already-deleted principal is not.
    pub(crate) deleted_pending: bool,
    /// `true` from an applied `principal/create` until the genesis commit
    /// carrying it is finalized. The PG is the state at the
    /// `principal/create`, so only the `commit/create` may follow it in
    /// that commit (SPEC 5.1 steps 3-4).
    pub(crate) genesis_pending: bool,
    /// `freeze/create` is active and `freeze/delete` has not yet been signed
    /// (SPEC.md §11.1 `Frozen`). Set and cleared by the `freeze/create` and
    /// `freeze/delete` cozies, as `deleted` is by `principal/delete`.
    pub(crate) frozen: bool,
    /// The KT digests the verifier revealed as embedded principals, with
    /// the tip each is judged against (SPEC §10.3). Verifier knowledge:
    /// never hashed into a root.
    pub(crate) embedded: crate::embedded::Members,
}

/// The state of a principal: everything but its commit log.
///
/// A [`CommitScope`](crate::commit::CommitScope) applies a commit's cozies
/// to a copy of this state (the projected state) and the commit adopts it
/// whole, so a refused commit leaves the principal as it was. Copying it
/// never copies or aliases the log, which only [`Principal`] holds.
///
/// All shared fields are reached via `Deref<Target = PrincipalCore>`.
///
/// # Nascent and Established
///
/// A principal is Nascent (Levels 1 and 2) until its `principal/create`
/// applies, then Established (Level 3+): `pg` is `None`, then frozen at
/// `Some`. `establish_pg` is the only writer and its one caller refuses a second
/// call (`DuplicatePrincipal`), so
/// a PG can be neither fabricated for a Nascent principal nor removed from
/// an Established one. This is a struct with an `Option`, not a two-variant
/// enum, because both states carry the same core and the transition runs
/// through `&mut self`: an enum would have to move the core out by value,
/// which needs a placeholder core or a `None` state to swap in.
#[derive(Debug, Clone)]
pub struct PrincipalState {
    core: PrincipalCore,
    pg: Option<PrincipalGenesis>,
    /// A cache of DT's view of the held actions; see [`data::Hidden`].
    hidden: data::Hidden,
}

impl PrincipalState {
    /// The core, for a change that can alter a verdict of [`Self::judge`]:
    /// the cache of verdicts is dropped. A held action is added through
    /// `insert_action`, which keeps it.
    fn core_mut(&mut self) -> &mut PrincipalCore {
        self.hidden.clear();
        &mut self.core
    }

    /// Reveal every Key Tree digest as an embedded principal to follow
    /// (SPEC 10.7), whatever it was revealed as: the digests no one has told
    /// from nonces stay harmless, as an unfollowed digest authorizes nothing.
    pub fn follow_every_kt_digest(&mut self) {
        let digests = self.kt_digests();
        self.embedded_mut().reveal_followed(&digests);
    }

    /// The embedded members of this state, mutable: a followed tip's own
    /// members are refreshed in place. The cache of verdicts is dropped.
    pub(crate) fn embedded_mut(&mut self) -> &mut crate::embedded::Members {
        &mut self.core_mut().embedded
    }

    /// The core, for a change no verdict of [`Self::judge`] on held history
    /// reads: the cache of verdicts stays. `judge` reads the key timeline
    /// (changed only where [`data::Hidden::invalidate_from`] is called),
    /// the revoked keys, the Key Tree nonces, the embedded principals and
    /// the genesis; every site that changes one of those takes
    /// [`Self::core_mut`].
    fn core_unjudged_mut(&mut self) -> &mut PrincipalCore {
        &mut self.core
    }

    /// Fold what a write added into what the state shares. Called by the
    /// holder of the state once the write is adopted, when nothing else
    /// shares it; until then the additions are held beside the shared part,
    /// and reads see both.
    fn settle(&mut self) {
        self.core.auth.commits.settle();
        self.core.held_prs.settle();
        self.core.included_czds.settle();
        self.core.data.actions.settle();
    }
}

impl std::ops::Deref for PrincipalState {
    type Target = PrincipalCore;

    fn deref(&self) -> &PrincipalCore {
        &self.core
    }
}

/// A Cyphr Principal (self-sovereign identity): its state and the commit
/// log it owns, generic over the storage backend `S` of that log (defaults
/// to [`eml::MemoryStorage`]).
///
/// The principal is the one writer of its log. Every read accessor is on
/// [`PrincipalState`], reached through `Deref`; mutation goes through the
/// principal's own methods, so state and log cannot be separated or swapped.
///
/// # Async and `Send`
///
/// Everything that reads or writes the log is `async`. The storage bound
/// `eml::Storage: Send + Sync` makes those futures `Send` whenever `S` is,
/// so a multi-threaded runtime can drive them. A [`crate::signer::Signer`]'s
/// `sign` future is deliberately not `Send`; the prepare, sign, finish
/// split keeps it out of every core future except the generic
/// conveniences that await it.
///
/// # No `Clone`
///
/// A principal is copied only by [`Self::fork`], where its storage copies
/// into an independent store ([`crate::commit_root::ForkStorage`]). Cloning
/// a handle to a shared durable store would make two writers of one log.
pub struct Principal<S: eml::Storage = eml::MemoryStorage> {
    state: PrincipalState,
    log: crate::commit_root::CommitTrees<S>,
    /// The stored state trees, while this is the tip they hold; `None` for
    /// a principal replaying a history its store already holds.
    trees: Option<StateTrees>,
}

impl<S: eml::Storage> std::fmt::Debug for Principal<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Principal")
            .field("state", &self.state)
            .field("log", &self.log)
            .finish()
    }
}

impl<S: eml::Storage> std::ops::Deref for Principal<S> {
    type Target = PrincipalState;

    fn deref(&self) -> &PrincipalState {
        &self.state
    }
}

impl<S: crate::commit_root::ForkStorage> Principal<S> {
    /// An independent copy of this principal over a forked store: two
    /// principals from one ancestor can each commit without perturbing the
    /// other (SPEC 15.8: witnesses hold both branches of a fork).
    ///
    /// # Errors
    ///
    /// `Storage` if the store cannot be copied or the copy does not reopen.
    pub async fn fork(&self) -> Result<Self> {
        let log = self
            .log
            .fork()
            .await
            .map_err(|e| Error::Storage(e.to_string()))?;
        let mut state = self.state.clone();
        state.discard_changes();
        Ok(Self {
            state,
            log,
            trees: None,
        })
    }
}

/// Open the Commit Tree over a caller-supplied storage backend.
async fn open_commit_trees<S: eml::Storage>(
    storage: S,
) -> Result<crate::commit_root::CommitTrees<S>> {
    crate::commit_root::CommitTrees::open(storage)
        .await
        .map_err(|e| Error::Storage(e.to_string()))
}

impl PrincipalCore {
    /// Whether this chain ever revoked `tmb`, even if `key/delete` has since
    /// removed it (SPEC 6.4: never trusted again). The one rule behind every
    /// refusal of a revoked key.
    pub(crate) fn ever_revoked(&self, tmb: &Thumbprint) -> bool {
        self.auth.ever_revoked.contains(&tmb.to_b64())
    }

    /// Assemble a principal's state from its genesis key and the root every
    /// component of a one-key principal is (SPEC 3.2: the thumbprint). The caller has refused a
    /// revoked key, so the active set never holds one. Every construction ends here, so a
    /// field added to `PrincipalCore` or a change to how a fresh principal
    /// is filled is made once.
    fn new(key: Key, roots: MultihashDigest) -> Self {
        let genesis_key = key.tmb().to_b64();
        let mut key_map = IndexMap::new();
        key_map.insert(genesis_key.clone(), key);
        let pr = PrincipalRoot(roots.clone());
        PrincipalCore {
            held_prs: Grown::from_vec(vec![pr.clone()]),
            pr,
            kr: Some(KeyRoot(roots.clone())),
            tr: None,
            pending: Queued::default(),
            cr: None,
            sr: Some(StateRoot(roots.clone())),
            ar: Some(AuthRoot(roots)),
            dr: None,
            auth: AuthLedger {
                keys: key_map,
                ..Default::default()
            },
            key_timeline: timeline::KeyTimeline::default(),
            data: DataLedger::default(),
            included_czds: Grown::default(),
            nonces: NonceSets::default(),
            latest_timestamp: 0,
            clock: system_clock,
            genesis_key,
            genesis_created: false,
            deleted: false,
            deleted_pending: false,
            genesis_pending: false,
            frozen: false,
            embedded: crate::embedded::Members::default(),
        }
    }

    /// Resolve `tmb` to the active key that may sign for this principal.
    ///
    /// The single signer lookup every verification path uses, so a key is
    /// classified the same way wherever it signs: an active key resolves,
    /// a revoked key (SPEC §6.4, never trusted again) is `KeyRevoked`, a
    /// key of an embedded principal in KT is judged by that principal's tip
    /// ([`crate::embedded`]), at any depth, and anything else is `UnknownKey`.
    ///
    /// # Errors
    ///
    /// `KeyRevoked` or `UnknownKey` as above; `EmbeddedErrored` for a key
    /// of an embedded principal in `Error`.
    pub(crate) fn active_signer(&self, tmb: &Thumbprint, mode: Mode) -> Result<&Key> {
        let tmb_b64 = tmb.to_b64();
        if let Some(key) = self.auth.keys.get(&tmb_b64) {
            return Ok(key);
        }
        if self.ever_revoked(tmb) {
            return Err(Error::KeyRevoked);
        }
        self.embedded_signer(tmb, mode)
    }

    /// The key of an embedded principal, at any depth, that signs for
    /// `tmb`, judged per `mode`: the one walk of the members this state
    /// holds, for a commit's signer and a data action's alike.
    pub(super) fn embedded_signer(&self, tmb: &Thumbprint, mode: Mode) -> Result<&Key> {
        self.embedded_walk(tmb, mode, &mut Vec::new())
    }

    /// [`Self::embedded_signer`], leaving in `via` the members it found the
    /// key through, from the one this state's Key Tree holds down.
    fn embedded_walk<'a>(
        &'a self,
        tmb: &Thumbprint,
        mode: Mode,
        via: &mut Vec<&'a crate::state::TaggedDigest>,
    ) -> Result<&'a Key> {
        // The principal itself is on the walk from the start.
        let mut walk: Vec<&PrincipalRoot> = self.held_prs.iter().next().into_iter().collect();
        self.embedded
            .signer(
                tmb,
                mode,
                &|d| self.nonces.holds(NonceLevel::Kt, d),
                &mut walk,
                via,
            )
            .unwrap_or(Err(Error::UnknownKey))
    }

    /// The embedded principals `tmb` signing a commit dated `now` is
    /// authorized through, judged as a new submission is (at the tips this
    /// state holds and at `now`), tagged `ALG:digest`, from the one this principal's Key
    /// Tree holds down to the one whose key it is; `None` if it is no key
    /// of an embedded principal here. A storage engine records this path
    /// with a commit so a replay judges each hop as it stood.
    #[must_use]
    pub fn authorizing_path(&self, tmb: &Thumbprint, now: i64) -> Option<Vec<String>> {
        if self.auth.keys.contains_key(&tmb.to_b64()) || self.ever_revoked(tmb) {
            return None;
        }
        let mut via = Vec::new();
        self.embedded_walk(tmb, Mode::Both(now), &mut via).ok()?;
        Some(via.into_iter().map(ToString::to_string).collect())
    }

    /// The algorithm set the principal's roots hash under: that of its
    /// active keys. A principal with no key has none, so the set stays the
    /// one its PR was last hashed under (SPEC 3.7: the dying commit hashes
    /// under the set in force before it). Read mid-commit, `pr` is still
    /// the pre-commit PR, so the same rule gives the dying commit its set.
    /// The `pre` the arrow of the commit being formed binds (SPEC 4.2): the
    /// PR before it, except in the genesis commit, whose `pre` references
    /// the genesis key (SPEC 5.1 step 4): that key's own PR, its `tmb` by
    /// singleton promotion (3.1), whatever other keys the genesis commit
    /// creates.
    ///
    /// # Errors
    ///
    /// `UnknownKey` if the genesis key left the key set within the genesis
    /// commit; a root derivation error otherwise.
    pub(crate) fn arrow_pre(&self) -> Result<PrincipalRoot> {
        if !self.genesis_pending {
            return Ok(self.pr.clone());
        }
        let genesis = self
            .auth
            .keys
            .get(&self.genesis_key)
            .ok_or(Error::UnknownKey)?;
        // One key is every root above it, promoted: its thumbprint in each
        // family.
        let tmb = genesis.tmb().as_bytes();
        let variants = self
            .active_algs()
            .into_iter()
            .map(|alg| {
                let digest = crate::state_trees::leaf_digest(tmb, genesis.hash_alg(), alg);
                (alg, digest.into_boxed_slice())
            })
            .collect();
        Ok(PrincipalRoot(MultihashDigest::new(variants)?))
    }

    /// The PR the principal would have if its genesis committed now: the
    /// Principal Tree over the current SR (keys, nonces, data) and the PR
    /// nonces, with no CR. This is the PG a `principal/create` establishes
    /// (SPEC 5.1 step 3: `id` is the future SR; 3.3: with no CR, SR is
    /// promoted to PR, which is PG), folded from the state's entries.
    ///
    /// # Errors
    ///
    /// `NoActiveKeys` for a state that holds nothing.
    pub(crate) fn genesis_pr(&self) -> Result<PrincipalRoot> {
        self.fold_roots_before_commit()?
            .multihash(
                crate::state_trees::Component::Principal,
                &self.active_algs(),
            )
            .map(PrincipalRoot)
            .ok_or(Error::NoActiveKeys)
    }

    pub(crate) fn active_algs(&self) -> Vec<HashAlg> {
        let key_refs: Vec<&crate::key::Key> = self.auth.keys.values().collect();
        let algs = crate::state::derive_hash_algs(&key_refs);
        if algs.is_empty() {
            return self.pr.0.algorithms().collect();
        }
        algs
    }
}

impl<S: eml::Storage> Principal<S> {
    /// The principal's state, without its log: the other half of
    /// [`Principal::resume`], for a caller that keeps the state between
    /// writes.
    pub fn into_state(self) -> PrincipalState {
        self.state
    }

    /// This principal over an in-memory commit log, as a holder that
    /// checks what arrives without writing to the original's store: the
    /// state moves unchanged and the log is seeded from its frontier, so
    /// it costs the state's unshared part plus O(log n) log nodes, never
    /// the history. Every root it derives is the one the original derives
    /// from the same commits.
    ///
    /// # Errors
    ///
    /// `Storage` if the frontier cannot be read or reopened.
    pub async fn detach(self) -> Result<Principal<crate::eml::MemoryStorage>> {
        let log = self.log.detach().await?;
        let mut state = self.state;
        // The trees stay in the store being left.
        state.discard_changes();
        Ok(Principal {
            state,
            log,
            trees: None,
        })
    }

    #[cfg(any(test, feature = "test-utils"))]
    fn core_mut(&mut self) -> &mut PrincipalCore {
        self.state.core_mut()
    }

    /// The principal's state, without its log: what [`Principal::resume`]
    /// takes, for a caller that keeps a copy while it goes on using the
    /// principal.
    pub fn state(&self) -> &PrincipalState {
        &self.state
    }

    /// The principal's state, mutable, for unit tests that drive the
    /// state's internal transitions directly.
    #[cfg(test)]
    pub(crate) fn state_mut(&mut self) -> &mut PrincipalState {
        &mut self.state
    }

    /// Drop what a scope staged on the tip's trees and did not write.
    pub(crate) fn discard_staged(&mut self) {
        if let Some(trees) = self.trees.as_mut() {
            trees.discard_staged();
        }
    }

    /// Write to the tip's trees what the state recorded since they last
    /// held it, apart from any commit: the Data Tree's changes as actions
    /// are held or hidden, which have no log append to ride with. Nothing
    /// is written for a principal that holds no trees.
    ///
    /// # Errors
    ///
    /// `Storage` if a tree cannot be read or written; the changes stay
    /// recorded.
    pub(crate) async fn persist_view(&mut self) -> Result<()> {
        self.state.collect_view_changes();
        let Some(trees) = self.trees.as_mut() else {
            self.state.discard_changes();
            return Ok(());
        };
        trees.discard_staged();
        let changes = self.state.take_changes();
        let store = self.log.storage_mut();
        for change in &changes {
            if let Err(e) = trees.stage(store, change.clone()).await {
                trees.discard_staged();
                self.state.restore_changes(changes);
                return Err(e);
            }
        }
        if let Err(e) = trees.persist(store).await {
            self.state.restore_changes(changes);
            return Err(e);
        }
        Ok(())
    }

    /// The tip's trees, when this principal holds them.
    pub(crate) fn tip_trees(&self) -> Option<&StateTrees> {
        self.trees.as_ref()
    }

    /// The tip's trees and the store they live in, for a read.
    ///
    /// # Errors
    ///
    /// `Storage` if the principal holds no trees: a read of another state's
    /// trees would need one built, and none is.
    pub(crate) fn tip_trees_and_store(&mut self) -> Result<(&mut StateTrees, &mut S)> {
        let trees = self.trees.as_mut().ok_or_else(|| {
            Error::Storage("this principal is not the tip of its store: it holds no trees".into())
        })?;
        Ok((trees, self.log.storage_mut()))
    }

    /// Stage on the tip's trees the changes `state` recorded from index
    /// `from` on; the index to continue from. A principal that holds no
    /// trees stages nothing.
    ///
    /// # Errors
    ///
    /// `Storage` if a tree cannot be read; what was staged so far stays,
    /// and the caller discards it.
    pub(crate) async fn stage_changes(
        &mut self,
        state: &PrincipalState,
        from: usize,
    ) -> Result<usize> {
        let Some(trees) = self.trees.as_mut() else {
            return Ok(from);
        };
        let store = self.log.storage_mut();
        for change in state.changes_from(from) {
            trees.stage(store, change).await?;
        }
        Ok(state.change_count())
    }

    /// Stage `projected`'s commit on this principal's log, reading its
    /// roots from the tip's trees, which already hold every change of
    /// `projected` ([`Self::stage_changes`]).
    pub(crate) async fn stage_projected(
        &mut self,
        projected: &mut PrincipalState,
        pending: crate::commit::PendingCommit,
    ) -> Result<Option<polydigest::Staged<S>>> {
        projected
            .stage_commit(pending, &mut self.log, self.trees.as_mut())
            .await
    }

    /// Make a staged commit durable and adopt its state: the second phase
    /// of [`crate::commit::StagedCommit::commit`]. The log's append and, if
    /// the principal is attached to its trees, every change to them are one
    /// `Storage::apply`: both land or neither does. The state is adopted in
    /// the same poll the write returns in, with no `.await` between, so a
    /// dropped future either wrote nothing or has adopted. A failed write
    /// leaves both unchanged.
    ///
    /// The trees are cleared of anything staged first, and every change is
    /// staged again from the state's record, so a dropped future cannot
    /// leave half of a staging for the next commit to write.
    pub(crate) async fn adopt(
        &mut self,
        mut state: PrincipalState,
        staged: Option<polydigest::Staged<S>>,
    ) -> Result<&Commit> {
        state.collect_view_changes();
        match (staged, self.trees.as_mut()) {
            (Some(staged), Some(trees)) => {
                trees.discard_staged();
                let store = self.log.storage_mut();
                for change in state.drain_changes() {
                    if let Err(e) = trees.stage(store, change).await {
                        trees.discard_staged();
                        return Err(e);
                    }
                }
                let batches = trees.staged();
                let written = self.log.commit_with(staged, &batches).await;
                if let Err(e) = written {
                    trees.discard_staged();
                    return Err(Error::Storage(e.to_string()));
                }
                trees.applied();
            },
            (Some(staged), None) => {
                state.discard_changes();
                self.log
                    .commit(staged)
                    .await
                    .map_err(|e| Error::Storage(e.to_string()))?;
            },
            // The log already holds this commit: the trees, if attached,
            // do not follow the state any further.
            (None, _) => {
                state.discard_changes();
                self.discard_staged();
                self.trees = None;
            },
        }
        self.state = state;
        self.state.settle();
        self.state.auth.commits.last().ok_or(Error::EmptyCommit)
    }
}
