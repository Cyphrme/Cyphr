//! Commit types for atomic coz bundles.
//!
//! Per SPEC §4, a Commit is an atomic bundle of cozies.
//! The Commit ID is the Merkle root of only the cozies in a
//! single commit, not cumulatively.

use crate::parsed_coz::VerifiedCoz;
use crate::signer::{Signer, SoftwareSigner};
use crate::state::{AuthRoot, PrincipalRoot, StateRoot};

// ============================================================================
// Commit
// ============================================================================

/// A finalized, atomic bundle of cozies.
///
/// Per SPEC §4:
/// - `TR = MR(TX₀, TX₁, ...)` over this commit's transactions "in order as given by the principal",
///   the commit transaction last (§3.7.5)
/// - `CS = MR(AS, Commit ID)` binds the auth state to the commit
/// - `arrow = MR(pre, fwd, TMR)` on the closing `commit/create` cz references the previous commit's
///   CS (or promoted AS for genesis)
///
/// A Commit is immutable once finalized.
#[derive(Debug)]
#[cfg_attr(not(any(test, feature = "test-utils")), derive(Clone))]
pub struct Commit {
    /// The mutation transactions, in signed order.
    mutations: Vec<crate::transaction::Transaction>,
    /// The commit transaction, the last of the bundle.
    commit_tx: crate::transaction::Transaction,
    /// Transaction Root: Merkle root of coz czds.
    tr: crate::transaction_root::TransactionRoot,
    /// Auth Root at the end of this commit; `None` when the commit left no
    /// key (SPEC 3.7: an empty component is omitted).
    ar: Option<AuthRoot>,
    /// State Root at the end of this commit; `None` when the commit left no
    /// key and the principal holds no data.
    sr: Option<StateRoot>,
    /// Principal Root at the end of this commit.
    pr: PrincipalRoot,
    /// The Principal Tree root's child digests at the end of this commit,
    /// per family active then, in fold order (SR when there is one, CR,
    /// then the PR-level nonces): what `pr` folds (SPEC 3.7.1), kept so a
    /// proof opens `pr` by reading them, not by rebuilding the tree.
    pt_children: crate::state_trees::Children,
}

#[cfg(any(test, feature = "test-utils"))]
impl Clone for Commit {
    fn clone(&self) -> Self {
        crate::probe::commit_cloned();
        Self {
            mutations: self.mutations.clone(),
            commit_tx: self.commit_tx.clone(),
            tr: self.tr.clone(),
            ar: self.ar.clone(),
            sr: self.sr.clone(),
            pr: self.pr.clone(),
            pt_children: self.pt_children.clone(),
        }
    }
}

impl Commit {
    /// Create a new finalized commit from cozies and computed states. The
    /// last transaction is the commit transaction: the caller has checked
    /// the shape of `transactions` ([`crate::replay::check_transactions`]).
    ///
    /// # Errors
    ///
    /// Returns `EmptyCommit` if `transactions` is empty.
    pub(crate) fn new(
        transactions: Vec<crate::transaction::Transaction>,
        tr: crate::transaction_root::TransactionRoot,
        ar: Option<AuthRoot>,
        sr: Option<StateRoot>,
        pr: PrincipalRoot,
        pt_children: crate::state_trees::Children,
    ) -> crate::error::Result<Self> {
        let mut mutations = transactions;
        let commit_tx = mutations.pop().ok_or(crate::error::Error::EmptyCommit)?;
        Ok(Self {
            mutations,
            commit_tx,
            tr,
            ar,
            sr,
            pr,
            pt_children,
        })
    }

    /// The Principal Tree root's children at the end of this commit.
    pub(crate) fn pt_children(&self) -> &crate::state_trees::Children {
        &self.pt_children
    }

    /// The mutation transactions, in signed order, without the commit
    /// transaction.
    pub fn mutations(&self) -> &[crate::transaction::Transaction] {
        &self.mutations
    }

    /// Every transaction of the bundle in signed order: the mutations,
    /// then the commit transaction.
    pub fn transactions(
        &self,
    ) -> impl DoubleEndedIterator<Item = &crate::transaction::Transaction> {
        self.mutations
            .iter()
            .chain(std::iter::once(&self.commit_tx))
    }

    /// Returns the commit transaction, which is the final logical transaction of the atomic bundle.
    pub fn commit_tx(&self) -> &crate::transaction::Transaction {
        &self.commit_tx
    }

    /// Returns a flat vector of all cozies (mutations + commit).
    pub fn all_cozies(&self) -> Vec<VerifiedCoz> {
        self.iter_all_cozies().cloned().collect()
    }

    /// Iterates over all cozies in this commit bundle (mutations followed by the commit/create
    /// synthetic coz).
    pub fn iter_all_cozies(&self) -> impl Iterator<Item = &VerifiedCoz> {
        self.transactions().flat_map(|tx| tx.0.iter())
    }

    /// Get the Commit ID (Merkle root of this commit's czds).
    pub fn tr(&self) -> &crate::transaction_root::TransactionRoot {
        &self.tr
    }

    /// Get the State Root at the end of this commit; `None` when the commit
    /// left a principal with no keys and no data.
    pub fn sr(&self) -> Option<&StateRoot> {
        self.sr.as_ref()
    }

    /// Get the Auth Root at the end of this commit; `None` when the commit
    /// left a principal with no keys.
    pub fn auth_root(&self) -> Option<&AuthRoot> {
        self.ar.as_ref()
    }

    /// Get the Principal Root at the end of this commit.
    pub fn pr(&self) -> &PrincipalRoot {
        &self.pr
    }

    /// Get the number of cozies in this commit.
    pub fn len(&self) -> usize {
        self.iter_all_cozies().count()
    }

    /// Check if the commit is empty (should never be true for valid commits).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ============================================================================
// PendingCommit
// ============================================================================

/// A commit that is being built but not yet finalized.
/// A commit being built.
/// Accumulates cozies before finalization.
#[derive(Debug, Clone, Default)]
pub struct PendingCommit {
    pub(crate) transactions: Vec<crate::transaction::Transaction>,
}

impl PendingCommit {
    /// Create a new empty pending commit.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a grouped transaction to the pending commit.
    pub fn push_tx(&mut self, tx: crate::transaction::Transaction) {
        if tx.0.is_empty() {
            return;
        }
        self.transactions.push(tx);
    }

    /// Get the current list of pending cozies.
    pub fn transactions(&self) -> &[crate::transaction::Transaction] {
        &self.transactions
    }

    /// Returns a flat vector of all cozies (mutations + commit).
    pub fn all_cozies(&self) -> Vec<VerifiedCoz> {
        self.iter_all_cozies().cloned().collect()
    }

    /// Iterates over all current cozies within the pending commit.
    pub fn iter_all_cozies(&self) -> impl Iterator<Item = &VerifiedCoz> {
        self.transactions.iter().flat_map(|tx| tx.0.iter())
    }

    /// Check if the pending commit is empty (contains zero cozies).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Get the number of pending cozies.
    pub fn len(&self) -> usize {
        self.iter_all_cozies().count()
    }

    /// Compute the Transaction Roots (TMR, TCR, TR) for the current pending cozies.
    pub fn compute_roots(
        &self,
        algs: &[coz::HashAlg],
    ) -> (
        Option<crate::transaction_root::TransactionMutationRoot>,
        Option<crate::transaction_root::TransactionCommitRoot>,
        Option<crate::transaction_root::TransactionRoot>,
    ) {
        if self.is_empty() {
            return (None, None, None);
        }

        let (mutations, commit_tx) = if let Some(last_tx) = self.transactions.last() {
            if last_tx.is_commit() {
                let len = self.transactions.len();
                (&self.transactions[..len - 1], Some(last_tx))
            } else {
                (&self.transactions[..], None)
            }
        } else {
            (&[][..], None)
        };

        let tx_roots: Vec<_> = mutations.iter().filter_map(|tx| tx.id(algs)).collect();
        let tx_refs: Vec<&crate::multihash::MultihashDigest> = tx_roots.iter().collect();

        let tmr = if tx_refs.is_empty() {
            None
        } else {
            crate::transaction_root::compute_tmr(&tx_refs, algs)
        };

        if let Some(ctx) = commit_tx
            && let Some(tcr) = ctx
                .id(algs)
                .map(crate::transaction_root::TransactionCommitRoot)
        {
            let tr = crate::transaction_root::compute_tr(&tx_refs, &tcr, algs);
            return (tmr, Some(tcr), tr);
        }

        (tmr, None, None)
    }

    /// Compute the Transaction Root (TR) for the current pending cozies.
    pub fn compute_tr(
        &self,
        algs: &[coz::HashAlg],
    ) -> Option<crate::transaction_root::TransactionRoot> {
        self.compute_roots(algs).2
    }

    /// Finalize the pending commit into an immutable `Commit`.
    ///
    /// # Arguments
    ///
    /// * `ar` - The computed Auth Root after all cozies (`None` if no key remains)
    /// * `sr` - The computed State Root: MR(AR?, DR?, embedding?) (`None` if neither exists)
    /// * `pr` - The computed Principal Root after all cozies
    /// * `pt_children` - The Principal Tree root's children `pr` was folded from, which the commit
    ///   keeps
    /// * `tx_algs` - Explicit transaction algorithm set footprint (extracted from Arrow)
    ///
    /// # Errors
    ///
    /// The refusals of [`crate::replay::check_transactions`]: `EmptyCommit`
    /// if no mutation transaction exists, and the arrow's misplacement.
    pub(crate) fn finalize(
        self,
        ar: Option<AuthRoot>,
        sr: Option<StateRoot>,
        pr: PrincipalRoot,
        pt_children: crate::state_trees::Children,
        tx_algs: &[coz::HashAlg],
    ) -> crate::error::Result<Commit> {
        crate::replay::check_transactions(&self.transactions)?;

        let tr = self
            .compute_tr(tx_algs)
            .ok_or(crate::error::Error::EmptyCommit)?;

        Commit::new(self.transactions, tr, ar, sr, pr, pt_children)
    }
}

// ============================================================================
// Arrow
// ============================================================================

/// Compute the Arrow digest `MR(pre, fwd, TMR)` (SPEC §4.2) at `alg`.
///
/// The components are hashed in that order, not sorted. SPEC §3.7 sorts
/// an MR's children "unless sort order is otherwise defined"; §4.2
/// defines the order by naming the three roles `pre`, `fwd` and TMR.
/// Sorting would leave the roles unbound: `pre` and `fwd` could swap and
/// still recompute the signed arrow. An absent `fwd` is omitted (§3.7),
/// leaving `(pre, TMR)`.
///
/// The single definition shared by the write path
/// ([`CommitScope::prepare_commit`]), the pre-finalize check
/// ([`CommitScope::matches_arrow`]) and the verifier
/// (`PrincipalState::stage_commit`), so the Arrow a commit signs and the one
/// it is checked against cannot drift apart. Each component is resolved
/// through [`MultihashDigest::arrow_component_bytes`], which covers a
/// component that does not carry `alg` (e.g. a `pre` predating the
/// signer's algorithm).
///
/// [`MultihashDigest::arrow_component_bytes`]: crate::multihash::MultihashDigest::arrow_component_bytes
///
/// # Errors
///
/// `EmptyMultihash` if a component has no variants.
pub(crate) fn arrow_digest(
    alg: crate::state::HashAlg,
    pre: &PrincipalRoot,
    sr: Option<&StateRoot>,
    tmr: &crate::transaction_root::TransactionMutationRoot,
) -> crate::error::Result<Vec<u8>> {
    let pre_bytes = pre.0.arrow_component_bytes(alg)?;
    let tmr_bytes = tmr.0.arrow_component_bytes(alg)?;
    // The forward SR is absent when the commit leaves no key and no data;
    // an empty component is omitted from the root (SPEC 3.7).
    let sr_bytes = sr.map(|sr| sr.0.arrow_component_bytes(alg)).transpose()?;
    let mut components = vec![pre_bytes.as_ref()];
    if let Some(sr_bytes) = sr_bytes.as_ref() {
        components.push(sr_bytes.as_ref());
    }
    components.push(tmr_bytes.as_ref());
    Ok(crate::state::hash_concat_bytes(alg, &components))
}

// ============================================================================
// CommitScope
// ============================================================================

/// A scoped commit builder that holds an exclusive borrow of a `Principal`.
///
/// Created via [`Principal::begin_commit()`]. Transactions are applied with
/// [`apply()`](Self::apply), and the commit is finalized by calling
/// [`finalize()`](Self::finalize) which consumes the scope and returns a
/// reference to the new [`Commit`].
///
/// # Typestate Enforcement
///
/// The borrow checker ensures that while a `CommitScope` exists:
/// - No external code can read or mutate the `Principal`
/// - Intermediate state (after apply but before finalize) is unobservable
///
/// This structurally prevents the "pending commit trap" where consumers
/// forget to finalize after applying cozies.
///
/// # Single-ParsedCoz Convenience
///
/// For the common case of applying a single coz as an atomic commit,
/// use [`Principal::apply_transaction()`] instead of creating a scope manually.
///
/// # Example
///
/// ```ignore
/// // Multi-coz commit:
/// let mut scope = principal.begin_commit();
/// scope.apply(vtx1)?;
/// scope.apply(vtx2)?;
/// let commit = scope.finalize().await?;
///
/// // Single-coz commit (convenience):
/// let commit = principal.apply_transaction(vtx).await?;
/// ```
#[must_use = "a CommitScope must be finalized via .finalize() to produce a Commit"]
pub struct CommitScope<'a, S: eml::Storage = eml::MemoryStorage> {
    principal: &'a mut crate::principal::Principal<S>,
    pending: PendingCommit,
    /// A copy of the principal's state the cozies are applied to. It holds
    /// no log, so applying never writes; the commit adopts it whole.
    ///
    /// What grows with the length of the history (held actions, commits,
    /// included czds, held PRs) is shared, not copied ([`crate::grown`]),
    /// so the copy costs what the write adds. What it still copies is the
    /// active and revoked keys, the key timeline, the Principal Tree, the
    /// nonce sets and the per-key latest-signed map. Each is bounded by key
    /// churn or by what the principal chooses to hold live (nonces, which
    /// are deleted when spent), none by the number of commits or actions:
    /// the timeline gains a period per key added and a span per freeze, the
    /// revoked set a key per revoke, the latest-signed map a thumbprint per
    /// distinct signer.
    projected: crate::principal::PrincipalState,
    /// How many of the projected state's recorded tree changes are staged
    /// on the tip's trees, which this scope reads its roots from.
    synced: usize,
    /// How the commit reached this principal: a new submission, or history
    /// already admitted elsewhere, whose embedded signers are judged at the
    /// commit's own `now` (SPEC 6.5, 10.7).
    arrival: crate::principal::Arrival,
}

impl<'a, S: eml::Storage> CommitScope<'a, S> {
    /// Create a new commit scope for the given principal. Whatever an
    /// earlier scope left staged on the tip's trees is dropped.
    pub(crate) fn new(principal: &'a mut crate::principal::Principal<S>) -> Self {
        principal.discard_staged();
        let projected = principal.state().clone();
        Self {
            principal,
            pending: PendingCommit::new(),
            projected,
            synced: 0,
            arrival: crate::principal::Arrival::Submitted,
        }
    }

    /// The scope of a commit that is history already admitted elsewhere.
    pub(crate) fn held(mut self) -> Self {
        self.arrival = crate::principal::Arrival::Held;
        self
    }

    /// Stage the changes the applied cozies recorded on the tip's trees, so
    /// their roots are the projected state's. A principal that is not the
    /// tip has no trees to stage on and is read by folding its entries.
    async fn sync_trees(&mut self) -> crate::error::Result<()> {
        self.projected.collect_view_changes();
        match self
            .principal
            .stage_changes(&self.projected, self.synced)
            .await
        {
            Ok(n) => {
                self.synced = n;
                Ok(())
            },
            Err(e) => {
                self.principal.discard_staged();
                self.synced = 0;
                Err(e)
            },
        }
    }

    /// The projected state's `component` root: the tip's staged tree, or
    /// for a principal that is not the tip a fold of the state's entries.
    async fn projected_root(
        &mut self,
        component: crate::state_trees::Component,
    ) -> crate::error::Result<Option<crate::multihash::MultihashDigest>> {
        let algs = self.projected.active_algs();
        self.sync_trees().await?;
        match self.principal.tip_trees() {
            Some(trees) => Ok(trees.multihash(component, &algs)),
            None => Ok(self
                .projected
                .fold_roots_before_commit()?
                .multihash(component, &algs)),
        }
    }

    /// The projected state's State Root.
    async fn projected_sr(&mut self) -> crate::error::Result<Option<crate::state::StateRoot>> {
        Ok(self
            .projected_root(crate::state_trees::Component::State)
            .await?
            .map(crate::state::StateRoot))
    }

    /// Hold the data actions a bundle carries on the projected state,
    /// before its transactions, so a refused commit holds none of them.
    pub(crate) fn hold_action(
        &mut self,
        pay_json: &[u8],
        sig: &[u8],
        czd: coz::Czd,
        arrival: crate::principal::Arrival,
    ) -> crate::error::Result<()> {
        if let Some(action) = self.projected.prepare_action(pay_json, sig, czd, arrival)? {
            self.projected.insert_action(action);
        }
        Ok(())
    }

    /// Apply a verified coz within this commit scope.
    ///
    /// The coz is applied to the projected principal state.
    ///
    /// The coz is accumulated in the pending commit for finalization.
    ///
    /// # Errors
    ///
    /// - `TimestampPast`: ParsedCoz timestamp is older than latest seen
    /// - `TimestampFuture`: ParsedCoz timestamp is too far in the future
    /// - `DuplicateKey`: Adding key already in KS
    pub fn apply(&mut self, vtx: VerifiedCoz) -> crate::error::Result<()> {
        self.projected
            .apply_verified_internal(vtx.clone(), self.arrival)?;
        self.pending
            .push_tx(crate::transaction::Transaction(vec![vtx]));
        Ok(())
    }

    /// Apply a grouped transaction (multiple cozies) within this commit scope.
    ///
    /// State mutations are applied sequentially to the projected state,
    /// but the cozies are grouped in the Merkle tree.
    ///
    /// # Errors
    ///
    /// `MixedTransactionTyp` if the cozies do not all carry one identical
    /// `typ` (SPEC §4.1); nothing is applied in that case.
    pub fn apply_tx(&mut self, vts: Vec<VerifiedCoz>) -> crate::error::Result<()> {
        let shapes: Vec<_> = vts
            .iter()
            .map(crate::replay::ShapeCoz::of_verified)
            .collect();
        crate::replay::one_typ(&shapes)?;
        let mut tx = Vec::with_capacity(vts.len());
        for vt in vts {
            self.projected
                .apply_verified_internal(vt.clone(), self.arrival)?;
            tx.push(vt);
        }
        self.pending.push_tx(crate::transaction::Transaction(tx));
        Ok(())
    }

    /// Phase one of the two-phase commit: verify the commit and compute
    /// every root, the commit-log append included, with nothing written.
    ///
    /// The returned [`StagedCommit`] exposes the finalized [`Commit`] and
    /// the roots it produces, so a caller can make the commit durable
    /// elsewhere first (the storage engine records it in the blob store,
    /// its source of truth) and only then write the log with
    /// [`StagedCommit::commit`]. Dropping it instead aborts: the live
    /// principal and its log are as they were.
    ///
    /// # Errors
    ///
    /// Any refusal of the commit (`EmptyCommit`, `MissingCommit`,
    /// `CommitMismatch`, ...); the scope is consumed and nothing changes.
    pub async fn stage(mut self) -> crate::error::Result<StagedCommit<'a, S>> {
        self.sync_trees().await?;
        let Self {
            principal,
            pending,
            mut projected,
            ..
        } = self;
        let staged = principal.stage_projected(&mut projected, pending).await?;
        Ok(StagedCommit {
            principal,
            projected,
            staged,
        })
    }

    /// Finalize the commit scope, producing an immutable `Commit`: both
    /// phases, [`stage`](Self::stage) then [`StagedCommit::commit`].
    ///
    /// A refusal or a failed log write leaves the live principal and its
    /// log exactly as they were.
    ///
    /// # Errors
    ///
    /// As [`stage`](Self::stage), or `Storage` if the log write fails.
    pub async fn finalize(self) -> crate::error::Result<&'a Commit> {
        self.stage().await?.commit().await
    }

    /// Verify a coz signature against this scope's state, applying
    /// nothing: the coz's signer must be active in the principal or in the
    /// state the cozies applied so far reach. Pass the result to
    /// [`apply`](Self::apply) or, with the other cozies of its transaction,
    /// to [`apply_tx`](Self::apply_tx).
    ///
    /// # Arguments
    ///
    /// * `pay_json` - Raw JSON bytes of the Pay object
    /// * `sig` - Signature bytes
    /// * `czd` - Coz digest for this coz
    /// * `new_key` - New key to add (required for KeyCreate/KeyReplace)
    ///
    /// # Errors
    ///
    /// `MalformedPayload` for an unreadable pay or one with no `tmb`;
    /// `CozReuse` for a coz this principal already included (checked before
    /// the signer, which that coz may have retired); `UnknownKey` for an
    /// inactive signer; as
    /// [`verify_coz`](crate::parsed_coz::verify_coz) otherwise.
    pub fn verify(
        &self,
        pay_json: &[u8],
        sig: &[u8],
        czd: coz::Czd,
        new_key: Option<crate::key::Key>,
    ) -> crate::error::Result<VerifiedCoz> {
        let pay: coz::Pay =
            serde_json::from_slice(pay_json).map_err(|_| crate::error::Error::MalformedPayload)?;
        let signer_tmb = pay
            .tmb
            .as_ref()
            .ok_or(crate::error::Error::MalformedPayload)?;
        // SPEC 7.6: a coz already included is `COZ_REUSE`. Decided before the
        // signer is resolved, since the coz may have retired its own signer
        // (key/replace, revoke, delete), and from the coz's own bytes, never
        // the caller's `czd`. A pay naming no usable `alg` has no digest to
        // match and falls through to the ordinary refusals.
        if let Some(own) = pay
            .alg
            .as_deref()
            .and_then(|alg| crate::parsed_coz::compute_czd(pay_json, sig, alg))
            && self.projected.included_czds.contains(own.as_bytes())
        {
            return Err(crate::error::Error::CozReuse);
        }
        let now = pay.now.ok_or(crate::error::Error::MalformedPayload)?;
        let signer_key = self.resolve_signer(signer_tmb, self.arrival.commit_mode(now))?;
        crate::parsed_coz::verify_coz(pay_json, sig, signer_key, czd, new_key)
    }

    /// Verify a coz signature and apply it within this commit scope as a
    /// transaction of its own: [`verify`](Self::verify), then
    /// [`apply`](Self::apply).
    ///
    /// # Errors
    ///
    /// As [`verify`](Self::verify) and [`apply`](Self::apply).
    pub fn verify_and_apply(
        &mut self,
        pay_json: &[u8],
        sig: &[u8],
        czd: coz::Czd,
        new_key: Option<crate::key::Key>,
    ) -> crate::error::Result<()> {
        let vtx = self.verify(pay_json, sig, czd, new_key)?;
        self.apply(vtx)
    }

    /// Get the principal's primary hash algorithm.
    pub fn principal_hash_alg(&self) -> crate::state::HashAlg {
        self.principal.hash_alg()
    }

    /// Check whether `tmb` is an active key in this scope's projected
    /// (post-mutation, pre-finalize) state.
    ///
    /// Lets a caller choosing which key should sign the terminal
    /// `commit/create` coz confirm its intended signer actually survives
    /// the mutations already applied in this commit — e.g. a `key/replace`
    /// or self-revoke earlier in the same commit can retire the very key
    /// (and, if it was the sole key of its algorithm, the hash algorithm)
    /// that would otherwise be used to sign and tag the arrow.
    #[must_use]
    pub fn is_key_active(&self, tmb: &coz::Thumbprint) -> bool {
        self.projected.is_key_active(tmb)
    }

    /// Get the number of cozies applied so far.
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// Check if no cozies have been applied yet.
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Check if a claimed arrow matches the expected arrow for this commit scope.
    pub async fn matches_arrow(
        &mut self,
        claimed_arrow: &crate::multihash::MultihashDigest,
    ) -> bool {
        if self.is_empty() {
            return false;
        }

        // 1. The projected state's SR, staged on the tip's trees
        let Ok(sr) = self.projected_sr().await else {
            return false;
        };

        // 2. Compute TMR
        let signer_hash_alg = claimed_arrow
            .algorithms()
            .next()
            .unwrap_or_else(|| self.principal.hash_alg());
        let (tmr, ..) = self.pending.compute_roots(&[signer_hash_alg]);
        let Some(tmr) = tmr else {
            return false;
        };

        // 3. Compute Arrow = MR(pre, sr, tmr)
        let Ok(pre) = self.projected.arrow_pre() else {
            return false;
        };
        let Ok(computed_digest) = arrow_digest(signer_hash_alg, &pre, sr.as_ref(), &tmr) else {
            return false;
        };

        let Some(claimed_digest) = claimed_arrow.get(signer_hash_alg) else {
            return false;
        };

        claimed_digest == computed_digest.as_slice()
    }

    /// Resolve `tmb` to the key authorized to sign the next coz of this scope.
    ///
    /// [pre-mutation-key-rule]: authorization is judged against the
    /// projected state, which holds every earlier transaction of this commit
    /// (SPEC 6.2, 6.4): a key a coz of this commit retired signs nothing
    /// after it, though it signed that coz itself. The terminal
    /// `commit/create` is a coz like any other, so it resolves here too:
    /// there is no pre-commit snapshot to fall back on, and a key this
    /// commit added is accepted because the projected state holds it.
    ///
    /// # Errors
    ///
    /// `KeyRevoked` for a revoked key, `UnknownKey` for one not in KT
    /// (deleted, replaced or never held); see
    /// [`PrincipalState::active_signer`](crate::principal::PrincipalState).
    fn resolve_signer(
        &self,
        tmb: &coz::Thumbprint,
        mode: crate::embedded::Mode,
    ) -> crate::error::Result<&crate::key::Key> {
        self.projected.active_signer(tmb, mode)
    }

    /// Step 1 of the three-step finalize: compute the Arrow and the
    /// `commit/create` payload for `signer`'s key, without signing and
    /// without touching the scope. Pass [`PreparedCommit::cad`] to
    /// [`Signer::sign`] on the caller's own executor, then hand the result to
    /// [`finish_commit`](Self::finish_commit).
    ///
    /// # Errors
    ///
    /// - `EmptyCommit`: if no mutations exist.
    pub async fn prepare_commit<K: Signer + ?Sized>(
        &mut self,
        signer: &K,
        now: i64,
        authority: &str,
    ) -> crate::error::Result<PreparedCommit> {
        use coz::base64ct::{Base64UrlUnpadded, Encoding};
        use serde_json::json;

        if self.is_empty() {
            return Err(crate::error::Error::EmptyCommit);
        }

        // The signer is only a claim: bind it to the principal. The stored
        // key (never the signer's own copy) supplies alg and public key.
        let stored = self
            .resolve_signer(signer.tmb(), crate::embedded::Mode::Both(now))?
            .clone();
        if signer.alg() != stored.alg() {
            return Err(crate::error::Error::InvalidSignature);
        }
        let alg = stored.alg();
        let signer_hash_alg = stored.hash_alg();

        // 1. The post-mutation SR for Arrow construction, read from the tip's staged trees.
        let sr = self.projected_sr().await?;

        // For TMR we just use compute_roots early
        let (tmr, ..) = self.pending.compute_roots(&[signer_hash_alg]);
        let tmr = tmr.ok_or(crate::error::Error::EmptyCommit)?;

        // 2. Compute Arrow = MR(pre, sr, tmr); pre is the previous state's principal root.
        let pre = self.projected.arrow_pre()?;
        let arrow = arrow_digest(signer_hash_alg, &pre, sr.as_ref(), &tmr)?;
        let arrow_tagged = format!(
            "{}:{}",
            signer_hash_alg,
            Base64UrlUnpadded::encode_string(&arrow)
        );

        // 3. Construct commit/create payload
        // Full typ = "{authority}/{suffix}" per SPEC §7.2.
        let commit_typ = format!("{authority}/{}", crate::parsed_coz::typ::COMMIT_CREATE);
        let mut pay = serde_json::Map::new();
        pay.insert("alg".to_string(), json!(alg));
        pay.insert("arrow".to_string(), json!(arrow_tagged));
        pay.insert("now".to_string(), json!(now));
        pay.insert("tmb".to_string(), json!(stored.tmb().to_b64()));
        pay.insert("typ".to_string(), json!(commit_typ));

        let mut pay_obj = serde_json::Value::Object(pay);
        let pay_vec = crate::replay::canonical_pay(&mut pay_obj)?;
        let cad = crate::parsed_coz::compute_cad(&pay_vec, alg)
            .ok_or(crate::error::Error::MalformedPayload)?;

        Ok(PreparedCommit {
            key: stored.clone(),
            pay_obj,
            pay_vec,
            cad,
        })
    }

    /// Step 3 of the three-step finalize: verify `sig` over the prepared pay
    /// and commit. A signature that does not verify under the principal's
    /// stored key for the signer (resolved in `prepare_commit`, not the
    /// signer's own copy) (empty, malformed, wrong message, high-S) is
    /// `InvalidSignature` before anything is staged or written; the core
    /// never normalizes S (see [`crate::signer`]).
    ///
    /// # Errors
    ///
    /// - `InvalidSignature`: `sig` does not verify.
    /// - As [`finalize`](Self::finalize).
    pub async fn finish_commit(
        mut self,
        prepared: PreparedCommit,
        sig: Vec<u8>,
    ) -> crate::error::Result<&'a Commit> {
        let PreparedCommit {
            key,
            pay_obj: _,
            pay_vec,
            cad,
        } = prepared;

        // The czd is derived from the commit's own canonical hash and the
        // signature; `verify_coz` checks it again against the signed bytes.
        let czd =
            coz::czd_for_alg(&cad, &sig, key.alg()).ok_or(crate::error::Error::MalformedPayload)?;
        let arrow_vtx = crate::parsed_coz::verify_coz(&pay_vec, &sig, &key, czd, None)?;

        // Push commit marker and finalize
        self.pending
            .push_tx(crate::transaction::Transaction(vec![arrow_vtx]));
        self.finalize().await
    }

    /// Async convenience over prepare, sign, finish. The future is `Send`
    /// only when `signer`'s `sign` future is (see [`crate::signer`]).
    ///
    /// # Errors
    ///
    /// - `Signer`: the backend failed.
    /// - `InvalidSignature`: see [`finish_commit`](Self::finish_commit).
    /// - `EmptyCommit`: if no mutations exist.
    pub async fn finalize_with_signer<K: Signer + ?Sized>(
        mut self,
        signer: &K,
        now: i64,
        authority: &str,
    ) -> crate::error::Result<&'a Commit> {
        let prepared = self.prepare_commit(signer, now, authority).await?;
        let sig = signer.sign(prepared.cad()).await?;
        self.finish_commit(prepared, sig).await
    }

    /// [`finalize_with_signer`](Self::finalize_with_signer) for an
    /// in-memory [`SoftwareSigner`], which never suspends. Its future is
    /// `Send` whenever the storage is, which the generic form cannot
    /// promise for an arbitrary signer.
    ///
    /// # Errors
    ///
    /// As [`finalize_with_signer`](Self::finalize_with_signer).
    pub async fn finalize_with_software(
        mut self,
        signer: &SoftwareSigner,
        now: i64,
        authority: &str,
    ) -> crate::error::Result<&'a Commit> {
        let prepared = self.prepare_commit(signer, now, authority).await?;
        let sig = signer.sign_now(prepared.cad())?;
        self.finish_commit(prepared, sig).await
    }

    /// Prepare, for `signer` (the genesis key) to sign, the `key/create` of
    /// the genesis key, then of each of `others` in order: the genesis key
    /// adds itself, then each further key (SPEC 5.1 steps 1-2, 5.2, 5.3,
    /// 7.7 Example 1). A genesis commit carries these before its
    /// `principal/create`. Sign each [`PreparedCoz::cad`] and apply it, in
    /// order, with [`finish_coz`](Self::finish_coz).
    ///
    /// # Errors
    ///
    /// `UnknownKey` when the genesis key is already created.
    pub fn prepare_genesis_keys<K: Signer + ?Sized>(
        &self,
        signer: &K,
        others: &[crate::key::Key],
        now: i64,
        authority: &str,
    ) -> crate::error::Result<Vec<PreparedCoz>> {
        use serde_json::json;

        let typ = format!("{authority}/{}", crate::parsed_coz::typ::KEY_CREATE);
        let genesis = self
            .projected
            .auth
            .keys
            .get(self.projected.genesis_key())
            .filter(|_| !self.projected.genesis_created)
            .cloned()
            .ok_or(crate::error::Error::UnknownKey)?;
        std::iter::once(genesis)
            .chain(others.iter().cloned())
            .map(|key| {
                let pay = json!({
                    "alg": signer.alg(),
                    "id": key.tmb().to_b64(),
                    "now": now,
                    "tmb": signer.tmb().to_b64(),
                    "typ": typ,
                });
                PreparedCoz::new(pay, signer.alg(), Some(key))
            })
            .collect()
    }

    /// The `id` a `principal/create` applied next in this scope must carry:
    /// the future SR, the state the scope has reached promoted to PR with no
    /// CR (SPEC 5.1 step 3, 5.2 TX1 "ID == PG == SR"), as a tagged digest
    /// in the principal's first active algorithm.
    ///
    /// # Errors
    ///
    /// `NoActiveKeys` if the scope holds no key; a root derivation error
    /// otherwise.
    pub async fn genesis_id(&mut self) -> crate::error::Result<crate::state::PrincipalGenesis> {
        // The Principal Tree with no CR: SR alone, promoted (SPEC 3.3), so
        // the tip's staged State Tree gives it. PR nonces would join SR in
        // that tree, and the tip does not stage them apart from CR, so a
        // state holding any folds its entries.
        let pg = if self
            .projected
            .nonces
            .at_level(crate::nonce::NonceLevel::Pr)
            .is_empty()
        {
            self.projected_root(crate::state_trees::Component::State)
                .await?
                .map(PrincipalRoot)
                .ok_or(crate::error::Error::NoActiveKeys)?
        } else {
            self.projected.genesis_pr()?
        };
        let alg = self
            .projected
            .active_algs()
            .first()
            .copied()
            .unwrap_or_else(|| self.projected.hash_alg());
        let bytes = pg.0.get_or_err(alg)?;
        crate::state::PrincipalGenesis::from_digest(alg, bytes.to_vec())
    }

    /// The `id` a signer gives a `ds/create` applied now (SPEC 4.8.2): MR
    /// over every action this principal holds, tagged
    /// `alg:digest` like [`genesis_id`](Self::genesis_id). `None` while DT
    /// is empty.
    ///
    /// # Errors
    ///
    /// `Storage` if the actions cannot be folded.
    pub async fn data_tree_id(&mut self) -> crate::error::Result<Option<String>> {
        use coz::base64ct::{Base64UrlUnpadded, Encoding};

        let algs = self.projected.active_algs();
        self.sync_trees().await?;
        let dt = match self.principal.tip_trees() {
            Some(trees) => trees.multihash(crate::state_trees::Component::Data, &algs),
            None => self.projected.data_root_of_view(&algs)?.map(|d| d.0),
        };
        let Some(dt) = dt else {
            return Ok(None);
        };
        let alg = algs
            .first()
            .copied()
            .unwrap_or_else(|| self.projected.hash_alg());
        let bytes = dt.get_or_err(alg)?;
        Ok(Some(format!(
            "{alg}:{}",
            Base64UrlUnpadded::encode_string(bytes)
        )))
    }

    /// Prepare, for `signer` to sign, the `principal/create` that closes a
    /// genesis (SPEC 5.1 step 3): its `id` is
    /// [`genesis_id`](Self::genesis_id), the PG-to-be, so prepare it after
    /// the genesis key/creates are applied. Apply it with
    /// [`finish_coz`](Self::finish_coz).
    ///
    /// # Errors
    ///
    /// As [`genesis_id`](Self::genesis_id).
    pub async fn prepare_create_principal<K: Signer + ?Sized>(
        &mut self,
        signer: &K,
        now: i64,
        authority: &str,
    ) -> crate::error::Result<PreparedCoz> {
        let id = self.genesis_id().await?;
        let pay = serde_json::json!({
            "alg": signer.alg(),
            "id": id,
            "now": now,
            "tmb": signer.tmb().to_b64(),
            "typ": format!("{authority}/{}", crate::parsed_coz::typ::PRINCIPAL_CREATE),
        });
        PreparedCoz::new(pay, signer.alg(), None)
    }

    /// Sign with `signer` (the genesis key) and apply the `key/create` of the
    /// genesis key, then of each of `others` in order: the async convenience
    /// over [`prepare_genesis_keys`](Self::prepare_genesis_keys), `sign` and
    /// [`finish_coz`](Self::finish_coz). Returns each as a wire coz.
    ///
    /// # Errors
    ///
    /// `Signer` if signing fails; otherwise as the two steps.
    pub async fn create_genesis_keys<K: Signer + ?Sized>(
        &mut self,
        signer: &K,
        others: &[crate::key::Key],
        now: i64,
        authority: &str,
    ) -> crate::error::Result<Vec<crate::replay::RawCoz>> {
        let mut cozies = Vec::with_capacity(others.len() + 1);
        for prepared in self.prepare_genesis_keys(signer, others, now, authority)? {
            let sig = signer.sign(prepared.cad()).await?;
            cozies.push(self.finish_coz(prepared, sig)?);
        }
        Ok(cozies)
    }

    /// Sign with `signer` and apply the `principal/create` that closes a
    /// genesis: the async convenience over
    /// [`prepare_create_principal`](Self::prepare_create_principal), `sign`
    /// and [`finish_coz`](Self::finish_coz). Returns it as a wire coz.
    ///
    /// # Errors
    ///
    /// `Signer` if signing fails; otherwise as the two steps.
    pub async fn create_principal<K: Signer + ?Sized>(
        &mut self,
        signer: &K,
        now: i64,
        authority: &str,
    ) -> crate::error::Result<crate::replay::RawCoz> {
        let prepared = self
            .prepare_create_principal(signer, now, authority)
            .await?;
        let sig = signer.sign(prepared.cad()).await?;
        self.finish_coz(prepared, sig)
    }

    /// Apply a prepared coz with its signature `sig` (the finish step after
    /// [`prepare_genesis_keys`](Self::prepare_genesis_keys) or
    /// [`prepare_create_principal`](Self::prepare_create_principal)), and
    /// return it as a wire coz, `{pay, sig}`, the pay as signed. The key a `key/create`
    /// discloses travels in its bundle's `keys` (SPEC 4.6.2), never on the
    /// coz.
    ///
    /// # Errors
    ///
    /// As [`verify_and_apply`](Self::verify_and_apply), e.g.
    /// `InvalidSignature` when `sig` does not verify, `UnknownKey` when the
    /// signer is not the genesis key, `DuplicateKey` when a key repeats.
    pub fn finish_coz(
        &mut self,
        prepared: PreparedCoz,
        sig: Vec<u8>,
    ) -> crate::error::Result<crate::replay::RawCoz> {
        let PreparedCoz {
            pay: _,
            pay_vec,
            alg,
            cad,
            key,
        } = prepared;
        let czd =
            coz::czd_for_alg(&cad, &sig, &alg).ok_or(crate::error::Error::MalformedPayload)?;
        self.verify_and_apply(&pay_vec, &sig, czd, key)?;
        Ok(crate::parsed_coz::SignedCoz::new(&pay_vec, &sig)?
            .wire()
            .to_owned())
    }
}

/// A transaction coz prepared for signing by a scope's prepare step: its
/// canonical pay and the `cad` to sign, and the key it discloses, if any.
/// Applied with [`CommitScope::finish_coz`].
#[derive(Debug)]
pub struct PreparedCoz {
    pay: serde_json::Value,
    pay_vec: Vec<u8>,
    alg: String,
    cad: coz::Cad,
    key: Option<crate::key::Key>,
}

impl PreparedCoz {
    /// Canonicalize `pay` (keys sorted, the form the signature covers) and
    /// hash it under `alg`.
    fn new(
        mut pay: serde_json::Value,
        alg: &str,
        key: Option<crate::key::Key>,
    ) -> crate::error::Result<Self> {
        let pay_vec = crate::replay::canonical_pay(&mut pay)?;
        let cad = crate::parsed_coz::compute_cad(&pay_vec, alg)
            .ok_or(crate::error::Error::MalformedPayload)?;
        Ok(Self {
            pay,
            pay_vec,
            alg: alg.to_string(),
            cad,
            key,
        })
    }

    /// The canonical hash of the pay: the message to sign.
    pub fn cad(&self) -> &coz::Cad {
        &self.cad
    }

    /// The pay the signature covers.
    pub fn pay(&self) -> &serde_json::Value {
        &self.pay
    }
}

/// Output of [`CommitScope::prepare_commit`]: the unsigned `commit/create`
/// payload awaiting a signature over [`cad`](Self::cad).
#[derive(Debug)]
pub struct PreparedCommit {
    key: crate::key::Key,
    pay_obj: serde_json::Value,
    pay_vec: Vec<u8>,
    cad: coz::Cad,
}

impl PreparedCommit {
    /// The canonical hash of the commit pay: the message to sign.
    pub fn cad(&self) -> &coz::Cad {
        &self.cad
    }

    /// The `commit/create` pay the signature covers, for a signer that
    /// carries the coz itself (the wire form is this pay and its `sig`).
    pub fn pay(&self) -> &serde_json::Value {
        &self.pay_obj
    }
}

// Compile-time proof that the commit path's futures are `Send` for every
// storage: `eml::Storage: Send + Sync` and its futures are `Send`, so a
// multi-threaded runtime can drive a commit over any backend, the durable
// one included. A regression (a `!Send` value held across an await) fails
// the build here rather than at a distant server route.
const _: () = {
    fn assert_send<T: Send>(_: &T) {}
    #[allow(dead_code)]
    fn commit_path_is_send<S: eml::Storage>(
        scope: CommitScope<'_, S>,
        principal: &mut crate::principal::Principal<S>,
        signer: &SoftwareSigner,
        bundle: &crate::replay::Bundle,
    ) {
        assert_send(&scope.finalize_with_software(signer, 0, ""));
        assert_send(&crate::replay::replay_bundle(principal, bundle));
    }
};

// ============================================================================
// StagedCommit
// ============================================================================

/// A commit verified and computed, with nothing written: phase one of the
/// two-phase commit ([`CommitScope::stage`]).
///
/// It holds the principal's state as the commit leaves it and the one log
/// write that makes the commit durable. [`Self::commit`] performs that
/// write and adopts the state; dropping it aborts with the principal and
/// its log unchanged. Holding the principal by `&mut` between the two
/// phases is what keeps the staged write valid: nothing else can mutate
/// the log in between.
#[must_use = "a StagedCommit writes nothing until .commit() is awaited"]
pub struct StagedCommit<'a, S: eml::Storage = eml::MemoryStorage> {
    principal: &'a mut crate::principal::Principal<S>,
    projected: crate::principal::PrincipalState,
    /// `None` when the log already holds this commit's leaf (replay over a
    /// durable log): committing then only adopts the state.
    staged: Option<polydigest::Staged<S>>,
}

impl<'a, S: eml::Storage> StagedCommit<'a, S> {
    /// The principal's state once this commit is committed: its roots
    /// (`pr`, `sr`, `cr`, `auth_root`, `pg`) and its last commit, the one
    /// staged here.
    pub fn state(&self) -> &crate::principal::PrincipalState {
        &self.projected
    }

    /// Phase two: write the staged log append in one atomic
    /// `Storage::apply`, then adopt the staged state with no `.await`
    /// between, so a dropped future either wrote nothing or has adopted.
    ///
    /// # Errors
    ///
    /// `Storage` if the write fails; the principal and its log are then
    /// unchanged.
    pub async fn commit(self) -> crate::error::Result<&'a Commit> {
        self.principal.adopt(self.projected, self.staged).await
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use coz::{Czd, PayBuilder, Thumbprint};
    use serde_json::json;

    use super::*;
    use crate::multihash::MultihashDigest;
    use crate::parsed_coz::{ParsedCoz, VerifiedCoz};
    use crate::state::HashAlg;

    const TEST_ID: &str = "xrYMu87EXes58PnEACcDW1t0jF2ez4FCN-njTF0MHNo";

    /// Create a test coz. When `is_commit` is true, creates a commit/create
    /// coz with an arrow field (routes to commit_tx via push). When false,
    /// creates a mutation coz (routes to transactions).
    fn make_test_tx(is_commit: bool, czd_byte: u8) -> VerifiedCoz {
        let typ = if is_commit {
            "cyphr.me/cyphr/commit/create"
        } else {
            "cyphr.me/cyphr/key/create"
        };
        let mut pay = PayBuilder::new()
            .typ(typ)
            .alg("ES256")
            .now(1000)
            .tmb(Thumbprint::from_bytes(vec![0xAA; 32]))
            .build();
        if !is_commit {
            pay.extra.insert("id".into(), json!(TEST_ID));
        }
        if is_commit {
            pay.extra.insert(
                "arrow".into(),
                json!("SHA-256:U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg"),
            );
        }

        let czd = Czd::from_bytes(vec![czd_byte; 32]);
        let raw = crate::parsed_coz::SignedCoz::new(&serde_json::to_vec(&pay).unwrap(), &[0; 64])
            .unwrap();
        let cz = ParsedCoz::from_pay(&pay, czd, HashAlg::Sha256, raw).unwrap();
        VerifiedCoz::from_transaction_unsafe(cz, None)
    }

    // ========================================================================
    // PendingCommit Tests
    // ========================================================================

    /// Backs SPEC 4.6: a commit with no `commit/create` finalizer is rejected as `MissingCommit`.
    // Why a unit test: the signed path always appends the finalizer, so only a
    // hand-built `PendingCommit` of unsigned cozies can reach the refusal.
    #[test]
    fn pending_commit_finalize_fails_without_finalizer_marker() {
        // Finalizer must be present to distinguish the commit transaction
        let mut pending = PendingCommit::new();
        let cz = make_test_tx(false, 0x01); // No finalizer marker
        pending.push_tx(crate::transaction::Transaction(vec![cz]));

        let auth_root =
            AuthRoot(MultihashDigest::from_single(HashAlg::Sha256, vec![0xAA; 32]).unwrap());
        let sr = StateRoot(MultihashDigest::from_single(HashAlg::Sha256, vec![0xCC; 32]).unwrap());
        let pr =
            PrincipalRoot(MultihashDigest::from_single(HashAlg::Sha256, vec![0xBB; 32]).unwrap());

        let result = pending.finalize(
            Some(auth_root),
            Some(sr),
            pr,
            Default::default(),
            &[coz::HashAlg::Sha256],
        );
        assert!(
            matches!(result, Err(crate::error::Error::MissingCommit)),
            "finalize should fail without finalizer marker"
        );
    }

    /// Empty components are omitted (SPEC 3.7 step 1), so an arrow of two
    /// components is `(pre, fwd)` or `(pre, TMR)`; both hash `pre` first.
    /// `arrow_digest` always takes a TMR (a commit with no mutation is
    /// `EmptyCommit`), so the shape it builds when `fwd` is absent is
    /// `(pre, TMR)`; the verifier recomputes the TMR it checks against, so
    /// the one digest cannot be read as the other shape.
    // Why a unit test: `arrow_digest` is private, and its output is pinned
    // against a hand-computed hash that no public signed path exposes
    // component by component.
    #[test]
    fn a_two_component_arrow_is_not_misread() {
        let alg = HashAlg::Sha256;
        let root = |b: u8| MultihashDigest::from_single(alg, vec![b; 32]).expect("digest");
        let (pre, fwd, tmr) = (root(0x30), root(0x20), root(0x10));
        let h = |parts: &[&[u8]]| alg.hash_bytes(&parts.concat());
        let pre_b = pre.get(alg).expect("pre").to_vec();
        let fwd_b = fwd.get(alg).expect("fwd").to_vec();
        let tmr_b = tmr.get(alg).expect("tmr").to_vec();

        let pr = PrincipalRoot(pre);
        let sr = StateRoot(fwd);
        let tmr = crate::transaction_root::TransactionMutationRoot(tmr);

        // No forward SR: (pre, TMR), in that order though TMR sorts first.
        assert_eq!(
            arrow_digest(alg, &pr, None, &tmr).expect("arrow"),
            h(&[&pre_b, &tmr_b]),
        );
        // With fwd present: (pre, fwd, TMR), though sorting would reorder.
        let full = arrow_digest(alg, &pr, Some(&sr), &tmr).expect("arrow");
        assert_eq!(full, h(&[&pre_b, &fwd_b, &tmr_b]));
        // The shapes differ, and so does (pre, fwd) from (pre, TMR).
        assert_ne!(full, h(&[&pre_b, &tmr_b]));
        assert_ne!(h(&[&pre_b, &fwd_b]), h(&[&pre_b, &tmr_b]));
    }
}
