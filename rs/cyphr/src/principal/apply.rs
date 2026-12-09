//! Transaction application and commit finalization.
//!
//! No function here runs past 80 lines (`cyphr/clippy.toml`): a coz kind or
//! a commit phase that grows past it is split, not allowed.
#![deny(clippy::too_many_lines)]

use coz::Thumbprint;

use super::{Arrival, GenesisProgress, Principal, PrincipalCore, PrincipalState, Standing};
use crate::commit::{Commit, CommitScope, PendingCommit};
use crate::commit_root::CommitTrees;
use crate::error::{Error, Result};
use crate::key::Key;
use crate::merge::MergeClaim;
use crate::nonce::{Nonce, NonceLevel, NonceSets};
use crate::parsed_coz::{CozKind, ParsedCoz, VerifiedCoz};
use crate::state::{
    AuthRoot, DataRoot, HashAlg, KeyRoot, PrincipalGenesis, PrincipalRoot, StateRoot,
};
use crate::state_trees::{Built, Change, Children, Component, StateTrees};
use crate::transaction_root::TransactionRoot;
use crate::commit_root::CommitRoot;

impl<S: eml::Storage> Principal<S> {
    /// Begin a new commit scope.
    ///
    /// Returns a `CommitScope` that holds an exclusive borrow of this principal.
    /// Transactions are applied via `CommitScope::apply()`, and the commit is
    /// finalized by calling `CommitScope::finalize()` which consumes the scope.
    ///
    /// The borrow checker ensures no external code can observe the principal's
    /// intermediate state during the commit.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let mut scope = principal.begin_commit();
    /// scope.apply(vtx1)?;
    /// scope.apply(vtx2)?;
    /// let commit = scope.finalize().await?;
    /// ```
    pub fn begin_commit(&mut self) -> CommitScope<'_, S> {
        CommitScope::new(self)
    }

    /// Apply a single verified coz as an atomic commit.
    ///
    /// This is the convenience method for the common single-coz case.
    /// It internally creates a commit scope, applies the coz, and
    /// finalizes the commit in one call.
    ///
    /// For multi-coz commits, use `begin_commit()` instead.
    ///
    /// # Errors
    ///
    /// - `TimestampPast`: ParsedCoz timestamp is older than latest seen
    /// - `TimestampFuture`: ParsedCoz timestamp is too far in the future
    /// - `DuplicateKey`: Adding key already in KS
    /// - `CozReuse`: This principal already included this coz (SPEC §7.6)
    pub async fn apply_transaction(
        &mut self,
        vtx: crate::parsed_coz::VerifiedCoz,
    ) -> Result<&Commit> {
        let mut scope = self.begin_commit();
        scope.apply(vtx)?;
        scope.finalize().await
    }

    /// Commit this principal's genesis (SPEC 5.1-5.3), signed by `signer`,
    /// the genesis key: its `key/create` of itself and of each of `others`
    /// in order, the `principal/create` and the `commit/create`. A
    /// single-key genesis passes no `others`.
    ///
    /// The async convenience over the scope's prepare, sign, finish steps
    /// ([`CommitScope::create_genesis_keys`],
    /// [`CommitScope::create_principal`] and
    /// [`CommitScope::finalize_with_signer`]): every signature goes through
    /// [`Signer::sign`](crate::signer::Signer::sign). The future is `Send`
    /// only when the signer's is.
    ///
    /// Returns the commit's wire cozies in order; each `key/create`
    /// discloses its key, so the genesis reads from the cozies alone.
    ///
    /// # Errors
    ///
    /// `Signer` if signing fails; otherwise as the steps above, e.g.
    /// `UnknownKey` when `signer` is not the genesis key or the genesis is
    /// already committed.
    pub async fn commit_genesis<K: crate::signer::Signer + ?Sized>(
        &mut self,
        signer: &K,
        others: &[Key],
        dates: impl Into<crate::commit::GenesisDates>,
        authority: &str,
    ) -> Result<Vec<crate::replay::RawCoz>> {
        let dates = dates.into();
        let mut scope = self.begin_commit();
        let mut cozies = scope
            .create_genesis_keys(signer, others, dates.txs, authority)
            .await?;
        cozies.push(scope.create_principal(signer, dates.txs, authority).await?);
        let commit = scope
            .finalize_with_signer(signer, dates.commit, authority)
            .await?;
        let closing = commit.commit_tx().0.first().ok_or(Error::MissingCommit)?;
        cozies.push(closing.raw().wire().to_owned());
        Ok(cozies)
    }

    /// Apply a coz without prior signature verification (test-only).
    ///
    /// Pushes the mutation coz to `transactions` (without arrow), then
    /// creates a separate synthetic `commit/create` coz with the correctly
    /// computed arrow and pushes it to `commit_tx`. This mirrors the
    /// protocol structure per SPEC §4.4.
    #[cfg(test)]
    pub(crate) async fn apply_transaction_test(
        &mut self,
        cz: crate::parsed_coz::ParsedCoz,
        new_key: Option<Key>,
    ) -> Result<&Commit> {
        self.commit_test(vec![(cz, new_key)]).await
    }

    /// Commit the genesis without signatures (test-only): the genesis key
    /// creates itself and each of `others`, then signs the
    /// `principal/create` (SPEC 5.1). Unit tests build principals from
    /// dummy keys that cannot sign, so they reach an established principal
    /// through this rather than through a signed genesis commit.
    #[cfg(test)]
    pub(crate) async fn genesis_test(&mut self, others: Vec<Key>) -> Result<&Commit> {
        use crate::parsed_coz::{CozKind, ParsedCoz};
        use crate::state::AuthRoot;

        // The earliest `now` every later coz may still use (SPEC 14.1: `now`
        // is at least 1 and never earlier than the latest seen).
        let now = self.latest_timestamp.max(1);
        let genesis = self
            .auth
            .keys
            .get(&self.genesis_key)
            .ok_or(Error::UnknownKey)?
            .clone();
        let signer = genesis.tmb().clone();
        let coz = |kind, byte: u8| ParsedCoz {
            kind,
            signer: signer.clone(),
            now,
            czd: coz::Czd::from_bytes(vec![byte; 32]),
            hash_alg: HashAlg::Sha256,
            arrow: None,
            raw: crate::parsed_coz::SignedCoz::new(
                serde_json::json!({ "typ": "cyphr.me/test", "alg": "ES256", "now": now })
                    .to_string()
                    .as_bytes(),
                &[0; 64],
            )
            .expect("signed coz"),
        };
        let mut cozies = Vec::new();
        for (i, key) in std::iter::once(genesis).chain(others).enumerate() {
            let kind = CozKind::KeyCreate {
                id: key.tmb().clone(),
            };
            cozies.push((coz(kind, 0xF0 - i as u8), Some(key)));
        }
        // `id` is the future SR the creates leave (SPEC 5.1 step 3).
        let mut projected = self.state.clone();
        for (cz, key) in &cozies {
            projected.apply_verified_internal(
                crate::parsed_coz::VerifiedCoz::from_transaction_unsafe(cz.clone(), key.clone()),
                Arrival::Submitted,
            )?;
        }
        let id = AuthRoot(projected.genesis_pr()?.0);
        cozies.push((coz(CozKind::PrincipalCreate { id }, 0xF1), None));
        self.commit_test(cozies).await
    }

    /// Apply `cozies` without signature verification and close them with
    /// a synthetic `commit/create` (test-only).
    #[cfg(test)]
    async fn commit_test(
        &mut self,
        cozies: Vec<(crate::parsed_coz::ParsedCoz, Option<Key>)>,
    ) -> Result<&Commit> {
        use crate::commit::PendingCommit;
        use crate::multihash::MultihashDigest;
        use crate::parsed_coz::{CozKind, ParsedCoz, VerifiedCoz};

        let mut pending = PendingCommit::new();
        let mut last = None;
        for (cz, new_key) in cozies {
            // Apply mutation eagerly (same as apply_verified_internal)
            let mutation_vtx = VerifiedCoz::from_transaction_unsafe(cz.clone(), new_key);
            self.state
                .apply_verified_internal(mutation_vtx, Arrival::Submitted)?;
            // Push mutation coz to transactions (no arrow)
            pending.push_tx(crate::transaction::Transaction(vec![
                VerifiedCoz::from_transaction_unsafe(cz.clone(), None),
            ]));
            last = Some(cz);
        }
        let cz = last.ok_or(Error::EmptyCommit)?;

        // The post-mutation state's roots, from a settled copy.
        let active_algs = self.active_algs();
        let sr = self
            .state
            .fold_roots()?
            .multihash(Component::State, &active_algs)
            .map(crate::state::StateRoot);

        // Prefer the signer's own algorithm for the arrow, but a self-revoke
        // of the last key of that algorithm retires it from active_algs —
        // `sr` (rebuilt just above from the post-mutation key set) then has
        // no variant for it. Fall back to a surviving algorithm so the
        // arrow's three components (pre, sr, tmr) always share one that
        // `sr` actually has, rather than hitting `get_or_err`'s
        // `MissingVariant` on an algorithm this commit just retired.
        let tx_alg = if active_algs.contains(&cz.hash_alg) {
            cz.hash_alg
        } else {
            active_algs.first().copied().unwrap_or(cz.hash_alg)
        };

        // Compute TMR from pending transactions
        let (tmr_opt, _tcr, _tr) = pending.compute_roots(&[tx_alg]);
        let tmr = tmr_opt.ok_or(Error::EmptyCommit)?;

        let pre = self.arrow_pre()?;
        let arrow_digest = crate::commit::arrow_digest(tx_alg, &pre, sr.as_ref(), &tmr)?;
        let arrow_md = MultihashDigest::from_single(tx_alg, arrow_digest)?;
        // Create synthetic commit/create coz with arrow
        let commit_coz = ParsedCoz {
            kind: CozKind::CommitCreate {
                arrow: arrow_md.clone(),
            },
            signer: cz.signer.clone(),
            now: cz.now,
            czd: cz.czd.clone(),
            hash_alg: cz.hash_alg,
            arrow: Some(arrow_md),
            raw: cz.raw.clone(),
        };
        let commit_vtx = VerifiedCoz::from_transaction_unsafe(commit_coz, None);
        pending.push_tx(crate::transaction::Transaction(vec![commit_vtx]));

        self.finalize_test(pending).await
    }

    /// Stage `pending` on this principal's own state (its cozies already
    /// applied there) and commit it (test-only): the unit tests' way to
    /// finalize a commit assembled by hand.
    #[cfg(test)]
    pub(crate) async fn finalize_test(&mut self, pending: PendingCommit) -> Result<&Commit> {
        let mut state = self.state.clone();
        let staged = state.stage_commit(pending, &mut self.log, None).await?;
        self.adopt(state, staged).await
    }

    /// Verify signature and apply a coz as an atomic commit.
    ///
    /// This is the primary method for processing incoming single-coz
    /// commits. It verifies the signature, parses the coz, applies
    /// the mutation, and finalizes the commit in one call.
    ///
    /// For multi-coz commits, use `begin_commit()` with manual
    /// scope control.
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
    /// - `InvalidSignature`: Signature doesn't verify
    /// - `CozReuse`: This principal already included this coz (checked before the signer, which
    ///   that coz may have retired)
    /// - `UnknownKey`: Signer not in active key set
    /// - `MalformedPayload`: Missing required fields
    #[must_use = "coz application may fail; handle the Result"]
    pub async fn verify_and_apply_transaction(
        &mut self,
        pay_json: &[u8],
        sig: &[u8],
        czd: coz::Czd,
        new_key: Option<Key>,
    ) -> Result<&Commit> {
        // Through the commit scope so the SPEC 7.6 COZ_REUSE check precedes
        // signer resolution, exactly as on every other verify path.
        let mut scope = self.begin_commit();
        scope.verify_and_apply(pay_json, sig, czd, new_key)?;
        scope.finalize().await
    }
}

impl PrincipalState {
    // ========================================================================
    // ParsedCoz application (internal)
    // ========================================================================

    /// Apply a verified coz to mutate principal state (internal).
    ///
    /// Called by `CommitScope::apply()`. This mutates the principal eagerly;
    /// the commit scope holds `&mut self` preventing external observation
    /// of intermediate state.
    ///
    /// # Errors
    ///
    /// - `TimestampPast`: ParsedCoz timestamp is older than latest seen
    /// - `TimestampFuture`: ParsedCoz timestamp is too far in the future
    /// - `DuplicateKey`: Adding key already in KS
    /// - `CozReuse`: This principal already included this coz (SPEC §7.6)
    ///
    /// A coz that arrives as held history judges an embedded signer at its
    /// own `now`, a new submission at the tip and at `now`.
    pub(crate) fn apply_verified_internal(
        &mut self,
        vtx: crate::parsed_coz::VerifiedCoz,
        arrival: Arrival,
    ) -> Result<()> {
        self.apply_transaction_internal(vtx, arrival)?;
        Ok(())
    }

    /// The genesis signer rule. Before the genesis commit has created a
    /// key, KR is empty, so a transaction can only verify as the genesis
    /// key's own `key/create` (SPEC 5.1 steps 1-2, 5.3 "a genesis key
    /// constructs AT by adding itself", 13.2 step 3 "`tmb` belongs to a
    /// key in current KR"). After it, any key in KR may sign, and a key
    /// so created may create another (SPEC 3.3).
    ///
    /// The genesis key sits in the KT from construction, so a principal
    /// that never commits (Levels 1 and 2) has one; [`GenesisProgress`]
    /// is what tells that seeded key apart from a key in KR. Such a
    /// principal signs data actions with its key uncreated; this rule
    /// binds transactions only.
    fn check_genesis_signer(&self, cz: &ParsedCoz) -> Result<()> {
        if self.genesis.keys_created() {
            return Ok(());
        }
        let signer = cz.signer.to_b64();
        let opens = matches!(&cz.kind, CozKind::KeyCreate { id } if id.to_b64() == signer)
            && self.genesis_key == signer;
        if opens {
            Ok(())
        } else {
            Err(Error::UnknownKey)
        }
    }

    /// Internal coz application logic: admit the coz, apply its kind,
    /// record it as included.
    fn apply_transaction_internal(&mut self, vtx: VerifiedCoz, arrival: Arrival) -> Result<()> {
        self.admit(&vtx, arrival)?;
        self.apply_kind(&vtx)?;
        self.record_included(&vtx);
        Ok(())
    }

    /// The rules every coz meets before its kind is looked at, in
    /// precedence order.
    fn admit(&self, cz: &ParsedCoz, arrival: Arrival) -> Result<()> {
        // SPEC §7.6: a transaction coz this principal already included is
        // rejected; the first inclusion is authoritative. Checked ahead of the
        // timestamp and signer rules below, but not ahead of signer
        // resolution: `CommitScope::verify` resolves the signer before this
        // runs and so performs the same check itself, first.
        if self.included_czds.contains(cz.czd.as_bytes()) {
            return Err(Error::CozReuse);
        }

        // Validate timestamp is not in the past (SPEC §14.1). Data actions
        // are no part of the chain and bound nothing.
        if cz.now < self.latest_timestamp {
            return Err(Error::TimestampPast);
        }

        self.check_now(cz.now)?;

        // Verify signer is an active key. This state is the commit's
        // projected one, so the check is the same for every coz kind: a key
        // that an earlier transaction of the commit retired signs nothing
        // after it, the closing `commit/create` included. The one exception
        // is a self-revoke, which `revoke_key` judges itself.
        if !matches!(&cz.kind, CozKind::SelfRevoke { .. }) {
            self.active_signer(&cz.signer, arrival.commit_mode(cz.now))?;
        }
        self.check_genesis_signer(cz)?;
        // The PG is the state at the `principal/create`, so nothing but
        // the commit/create may follow it in the genesis commit.
        if self.genesis.principal_pending() && !matches!(cz.kind, CozKind::CommitCreate { .. }) {
            return Err(Error::GenesisIncomplete);
        }

        // SPEC §11.4, §2.3.2: a closed account takes no transaction, a
        // frozen one only those that manage the lifecycle (see
        // `CozKind::gate`). The commit/create exemption on a delete lasts
        // only for the commit that applied it: `CommitScope` applies a
        // commit's cozies in sequence to a projected principal, so that
        // commit's finalizer meets a principal already Deleted and must
        // pass, or no principal could ever be closed.
        self.standing.admit(cz.kind.gate())
    }

    /// Apply the coz's kind: one function per kind.
    fn apply_kind(&mut self, vtx: &VerifiedCoz) -> Result<()> {
        let cz: &ParsedCoz = vtx;
        match &cz.kind {
            CozKind::KeyCreate { id } => self.apply_key_create(vtx, id),
            CozKind::KeyDelete { id } => self.remove_key(id),
            CozKind::KeyReplace { id } => self.apply_key_replace(vtx, id),
            CozKind::SelfRevoke { rvk } => self.revoke_key(&cz.signer, *rvk, None),
            CozKind::NonceCreate { level, nonce } => self.apply_nonce_create(*level, nonce),
            CozKind::NonceDelete { level, nonce } => self.apply_nonce_delete(*level, nonce),
            CozKind::PrincipalCreate { id } => self.apply_principal_create(cz, id),
            CozKind::Merge(claim) => self.apply_merge(claim),
            CozKind::MergeAck(claim) => self.apply_merge_ack(claim),
            // The finalize marker mutates nothing: its arrow is verified
            // when the commit is staged.
            CozKind::CommitCreate { .. } => Ok(()),
            CozKind::PrincipalDelete { id } => self.apply_principal_delete(id),
            CozKind::FreezeCreate { id } => self.apply_freeze_create(id),
            CozKind::FreezeDelete { id } => self.apply_freeze_delete(id),
            CozKind::DataRootCreate { id } => self.apply_data_root_create(id),
        }
    }

    /// The key a `key/create` or `key/replace` introduces, from the
    /// sidecar the verifier was given.
    ///
    /// The signed pay binds only `tmb`; the sidecar `pub` is unsigned, so
    /// it must be the key `id` names (SPEC 6.4: a revoked key is never
    /// trusted again; only a deleted key may be re-added, 6.2). A key
    /// already marked revoked would enter the key set without being in
    /// `auth.revoked`, leave `active_algs`, and diverge the roots from a
    /// replay that never sees the mark.
    ///
    /// # Errors
    ///
    /// `MalformedPayload` for no key or one other than `id`; `KeyRevoked`
    /// for a key this chain ever revoked or one that carries a mark.
    fn admit_new_key(&self, vtx: &VerifiedCoz, id: &Thumbprint) -> Result<Key> {
        let key = vtx.new_key().cloned().ok_or(Error::MalformedPayload)?;
        if key.tmb().to_b64() != id.to_b64() {
            return Err(Error::MalformedPayload);
        }
        self.refuse_revoked(id)?;
        if key.revocation().is_some() {
            return Err(Error::KeyRevoked);
        }
        Ok(key)
    }

    fn apply_key_create(&mut self, vtx: &VerifiedCoz, id: &Thumbprint) -> Result<()> {
        let key = self.admit_new_key(vtx, id)?;
        let tmb = id.to_b64();
        if !self.genesis.keys_created() && tmb == self.genesis_key {
            // SPEC 5.1 step 1, 5.3, 7.7 Example 1: the genesis key
            // is in the KT from construction, and its `key/create`
            // is the explicit add the genesis carries; the key it
            // discloses must be the one held. Who may sign it is
            // `check_genesis_signer`'s rule.
            if self.auth.keys.get(&tmb).map(Key::pub_key) != Some(key.pub_key()) {
                return Err(Error::UnknownKey);
            }
            self.core_unjudged_mut().genesis = GenesisProgress::KeysCreated;
        } else if self.auth.keys.contains_key(&tmb) {
            return Err(Error::DuplicateKey);
        } else {
            self.add_key(key, vtx.now);
        }
        Ok(())
    }

    fn apply_key_replace(&mut self, vtx: &VerifiedCoz, id: &Thumbprint) -> Result<()> {
        // A replace swaps the signer's own key in this KT. A key of
        // an embedded principal is in that principal's KT, not
        // this one (SPEC 10.5), so it has nothing here to swap.
        let signer = vtx.signer.to_b64();
        if !self.auth.keys.contains_key(&signer) {
            return Err(Error::UnknownKey);
        }
        let key = self.admit_new_key(vtx, id)?;
        // SPEC 6.3: the swap "removes the signing key and adds a new
        // key", and 7.6 makes a create of an existing key DUPLICATE.
        // Naming the signer would add nothing and then remove it,
        // emptying the set; naming another held key would only
        // delete the signer.
        if self.auth.keys.contains_key(&id.to_b64()) {
            return Err(Error::DuplicateKey);
        }
        // Atomic swap: add new key first, then remove signer
        // This allows Level 2 single-key accounts to replace their key
        self.add_key(key, vtx.now);
        // The signer is removed outright: it is not a delete of a key
        // (a key was just added, so the set cannot empty)
        self.core_unjudged_mut().auth.keys.shift_remove(&signer);
        self.queue(Change::RemoveKey {
            tmb: vtx.signer.as_bytes().to_vec(),
        });
        Ok(())
    }

    // SPEC §10.1: nonces are accepted at every lifecycle stage a
    // mutation is, a nascent principal included (§5.1: a nonce
    // gives a reused authentication component its own PG). Roots
    // are recomputed at finalize from the nonce sets.
    fn apply_nonce_create(&mut self, level: NonceLevel, nonce: &Nonce) -> Result<()> {
        self.nonces_mut(level).insert(level, nonce)?;
        self.queue(Change::AddNonce {
            level,
            nonce: nonce.as_bytes().to_vec(),
            native: nonce.alg(),
        });
        Ok(())
    }

    fn apply_nonce_delete(&mut self, level: NonceLevel, nonce: &Nonce) -> Result<()> {
        self.nonces_mut(level).remove(level, nonce)?;
        self.queue(Change::RemoveNonce {
            level,
            nonce: nonce.as_bytes().to_vec(),
        });
        Ok(())
    }

    /// Genesis finalization (SPEC 5.1): signed by the genesis key
    /// (5.2 TX1, 5.3 TX2), so the rule reads the same whatever other keys
    /// the genesis creates. Its own `key/create` has already been applied:
    /// before it, `check_genesis_signer` refuses every other transaction.
    fn apply_principal_create(&mut self, cz: &ParsedCoz, id: &AuthRoot) -> Result<()> {
        if self.genesis_key != cz.signer.to_b64() {
            return Err(Error::UnknownKey);
        }
        // SPEC 5.1 step 3, 5.2 TX1 "ID == PG == SR": `id` is the
        // future SR, the state every genesis mutation before this
        // one reached (keys, nonces), promoted to PR with no CR.
        // SPEC 7.6: `create` of an item that exists is `DUPLICATE`.
        // Decided before the id is compared, which a repeat would
        // only fail as a state mismatch.
        if self.pg.is_some() {
            return Err(Error::DuplicatePrincipal);
        }
        let pg = self.genesis_pr()?;
        if !id.0.matches(&pg.0) {
            return Err(Error::StateMismatch);
        }
        // establish_pg() is the ONLY code path that transitions
        // Nascent → Established.
        self.establish_pg(PrincipalGenesis::from_initial(&pg)?);
        self.core_unjudged_mut().genesis = GenesisProgress::PrincipalPending;
        Ok(())
    }

    // SPEC 11.5.1: a merge and its ack are each the signer's own
    // statement, accepted into the signer's chain alone. Neither
    // touches keys, AT or the other principal; whether they make
    // a merge is `merge_status`, which needs both chains. Each
    // names a PR the signer must actually have held: the source
    // merges from PRs of its own, the target acks a PR of its own.
    fn apply_merge(&mut self, claim: &MergeClaim) -> Result<()> {
        if claim.from.iter().all(|pr| self.has_held(pr)) {
            Ok(())
        } else {
            Err(Error::StateMismatch)
        }
    }

    fn apply_merge_ack(&mut self, claim: &MergeClaim) -> Result<()> {
        if self.has_held(&claim.to_pr) {
            Ok(())
        } else {
            Err(Error::StateMismatch)
        }
    }

    /// Close (SPEC §11.4): permitted from Active or Frozen, rejected if
    /// already Deleted ([no-transactions-on-deleted] applied to itself).
    fn apply_principal_delete(&mut self, id: &PrincipalRoot) -> Result<()> {
        if self.standing.is_deleted() {
            return Err(Error::AlreadyDeleted);
        }
        if !id.0.matches(&self.pr.0) {
            return Err(Error::StateMismatch);
        }
        // Deleted subsumes Frozen (SPEC §11.2 mutual exclusivity).
        self.core_unjudged_mut().standing = Standing::Deleted {
            pending_finalize: true,
        };
        Ok(())
    }

    /// Self-freeze (SPEC §14.9.1): rejected if already Deleted or already
    /// Frozen.
    fn apply_freeze_create(&mut self, id: &PrincipalRoot) -> Result<()> {
        match self.standing {
            Standing::Deleted { .. } => return Err(Error::AlreadyDeleted),
            Standing::Frozen => return Err(Error::AlreadyFrozen),
            Standing::Active => {},
        }
        if !id.0.matches(&self.pr.0) {
            return Err(Error::StateMismatch);
        }
        self.core_unjudged_mut().standing = Standing::Frozen;
        Ok(())
    }

    /// Thaw (SPEC §14.9.3): requires currently Frozen.
    fn apply_freeze_delete(&mut self, id: &PrincipalRoot) -> Result<()> {
        if !self.standing.is_frozen() {
            return Err(Error::NotFrozen);
        }
        if !id.0.matches(&self.pr.0) {
            return Err(Error::StateMismatch);
        }
        self.core_unjudged_mut().standing = Standing::Active;
        Ok(())
    }

    // SPEC 4.8.2: the DR transaction updates DR to its `id`.
    // DT is a point-in-time snapshot (2.3.3): the `id` is the
    // signer's commitment to DT as it saw it, never matched
    // against the actions held here.
    fn apply_data_root_create(&mut self, id: &DataRoot) -> Result<()> {
        self.core_unjudged_mut().dr = Some(id.clone());
        self.queue(Change::SetDataRoot(Some(id.clone())));
        Ok(())
    }

    /// An applied coz: its signer's `last_used`, its czd, the latest `now`.
    fn record_included(&mut self, cz: &ParsedCoz) {
        self.update_last_used(&cz.signer, cz.now);
        let core = self.core_unjudged_mut();
        core.included_czds.insert(cz.czd.as_bytes().to_vec());
        if cz.now > core.latest_timestamp {
            core.latest_timestamp = cz.now;
        }
    }

    /// Stage a commit: verify it and compute every state digest, the
    /// commit-log append among them, with nothing written.
    ///
    /// Called on a commit scope's projected state with the accumulated
    /// `PendingCommit` and the principal's live log. On success this state
    /// holds the finalized commit (pushed to the auth ledger, PR, SR, CR
    /// and the rest recomputed), and the returned [`polydigest::Staged`]
    /// carries the log write that makes it durable: the algorithm
    /// activations this commit needs and its leaf, applied together by one
    /// `Storage::apply` or not at all. `None` means the log already holds
    /// this commit's leaf (replay over a durable log), so there is nothing
    /// to write. The caller adopts this state only after that write.
    ///
    /// The tip passes its `trees`, with every change of this state already
    /// staged on them: KR, AR and SR are then read from the staged batches,
    /// and the Commit Root is staged on the Principal Tree to read the
    /// Principal Root and its children. A state that is not the tip passes
    /// `None` and folds its entries.
    ///
    /// Async for the replay path, which reads the stored leaf and the
    /// historical root, and for the tip's tree reads; root reads for a new
    /// leaf come from the staged frontier.
    pub(crate) async fn stage_commit<S: eml::Storage>(
        &mut self,
        pending: PendingCommit,
        log: &mut CommitTrees<S>,
        trees: Option<&mut StateTrees>,
    ) -> Result<Option<polydigest::Staged<S>>> {
        if self.pg().is_none() {
            return Err(Error::GenesisIncomplete);
        }
        check_commit_shape(&pending)?;
        let folded = match trees {
            Some(_) => None,
            None => Some(self.fold_roots_before_commit()?),
        };

        let algs = self.core.commit_algs(&pending);
        let tr = pending.compute_tr(&algs.tr).ok_or(Error::EmptyCommit)?;
        let (kr, ar, sr) = read_roots(&folded, trees.as_deref(), &algs.active);
        let core = &mut self.core;
        core.tr = Some(tr.clone());
        core.kr = kr;
        core.ar = ar;
        // core.sr and core.pr stay as they were until `adopt_commit`:
        // the arrow is judged against the pre-commit PR.
        core.check_arrow(&pending, &algs.tx, sr.as_ref())?;

        // This commit's 0-based position in the append-only commit
        // sequence. For a live commit this always equals the log's leaf
        // count (each commit appends exactly one leaf in lockstep with
        // `auth.commits`), so the leaf is not yet durable on that path;
        // replay over a durable log opened with `CommitTrees::open` is the
        // only path where the log can already carry it.
        let leaf_index = core.auth.commits.len() as u64;
        let (cr, staged) = stage_leaf(log, &algs.active, &tr, leaf_index).await?;
        let (pr, children) = principal_root(
            &core.nonces,
            folded.as_ref(),
            trees,
            log,
            &cr,
            sr.as_ref(),
            &algs.active,
        )
        .await?;
        self.adopt_commit(pending, &algs.tr, cr, sr, pr, children)?;
        Ok(staged)
    }

    /// Finalize the pending commit with its computed states and adopt it:
    /// the commit joins the ledger, the roots become current, and the
    /// verdicts it changes are dropped. A principal with no SR has no
    /// children a proof could read (CR is child 1 only after an SR), so the
    /// commit keeps none.
    fn adopt_commit(
        &mut self,
        pending: PendingCommit,
        tr_algs: &[HashAlg],
        cr: CommitRoot,
        sr: Option<StateRoot>,
        pr: PrincipalRoot,
        children: Children,
    ) -> Result<()> {
        let core = &mut self.core;
        core.pr = pr;
        core.sr = sr.clone();
        core.cr = Some(cr);
        core.held_prs.push(core.pr.clone());
        let commit = pending.finalize(core.ar.clone(), sr, core.pr.clone(), children, tr_algs)?;
        core.auth.commits.push(commit);

        // The key timeline is the one input to a verdict this changes.
        let now = core.latest_timestamp;
        let lifecycle = (core.standing.is_frozen(), core.standing.is_deleted());
        let made_known = core.key_timeline.record_commit(
            &core.auth.keys,
            &core.auth.revoked,
            lifecycle,
            now,
            core.auth.commits.len() as u64 - 1,
        );
        // What it records takes effect at `now`, a key's first period
        // aside: that changes every verdict of the key's own actions, and
        // only a held action of a key can be one (`last_signed`).
        self.hidden.invalidate_from(now);
        for tmb in made_known {
            if core.data.last_signed.contains_key(&tmb) {
                self.hidden.invalidate_signer(tmb);
            }
        }

        // This commit is finalized on this state: a delete or a genesis
        // it carried is no longer open to its own finalizer's exemption.
        core.standing = core.standing.finalized();
        core.genesis = core.genesis.finalized();
        Ok(())
    }

    /// The nonce sets, for a change to one level: only a Key Tree nonce
    /// feeds a verdict (the key of an embedded principal is judged by it).
    fn nonces_mut(&mut self, level: crate::nonce::NonceLevel) -> &mut crate::nonce::NonceSets {
        if level == crate::nonce::NonceLevel::Kt {
            self.hidden.clear();
        }
        &mut self.core.nonces
    }

    /// Add a key to the active key set.
    ///
    /// Sets `first_seen` to the given timestamp.
    ///
    /// The caller has admitted the key ([`Self::admit_new_key`]), so it
    /// carries no revocation mark.
    fn add_key(&mut self, mut key: Key, first_seen: i64) {
        key.set_first_seen(first_seen);
        let tmb_b64 = key.tmb().to_b64();
        // A key added after actions of its thumbprint are held reads the
        // same as one that was active when they arrived.
        if let Some(&signed) = self.data.last_signed.get(&tmb_b64) {
            key.set_last_used(signed);
        }
        let change = Change::AddKey {
            tmb: key.tmb().as_bytes().to_vec(),
            native: key.hash_alg(),
        };
        self.core_unjudged_mut().auth.keys.insert(tmb_b64, key);
        self.queue(change);
    }

    /// Refuse a key this chain has ever revoked (SPEC 6.4: "should never be
    /// trusted again"). `key/delete` removes the revoked key from the key
    /// set but not from this memory, so a delete cannot launder a revoke,
    /// within one commit or across commits, live or replayed.
    fn refuse_revoked(&self, tmb: &Thumbprint) -> Result<()> {
        if self.ever_revoked(tmb) {
            return Err(Error::KeyRevoked);
        }
        Ok(())
    }

    /// Remove a key from the key tree (delete, not revoke): the only coz
    /// that removes a leaf (SPEC 6.2). A revoked key is removed the same
    /// way (SPEC 6.4: "a subsequent `key/delete` to remove the key").
    /// Deleting the last key that may sign is accepted here and leaves the
    /// principal Dead (SPEC 11.2); a commit that did so cannot be closed,
    /// since its `commit/create` would have no signer.
    fn remove_key(&mut self, tmb: &Thumbprint) -> Result<()> {
        let tmb_b64 = tmb.to_b64();
        let core = self.core_unjudged_mut();
        if core.auth.keys.shift_remove(&tmb_b64).is_none()
            && core.auth.revoked.shift_remove(&tmb_b64).is_none()
        {
            return Err(Error::UnknownKey);
        }
        self.queue(Change::RemoveKey {
            tmb: tmb.as_bytes().to_vec(),
        });
        Ok(())
    }

    /// Revoke a key: mark it revoked and move it to the revoked set. It
    /// stays a leaf of the key tree (SPEC 6.4) but may sign nothing more.
    /// Revoking the last key is accepted here and leaves the principal Dead;
    /// a commit that did so cannot be closed.
    ///
    /// # Errors
    ///
    /// - `UnknownKey`: Key not found in active set
    fn revoke_key(&mut self, tmb: &Thumbprint, rvk: i64, by: Option<Thumbprint>) -> Result<()> {
        use crate::key::Revocation;

        let tmb_b64 = tmb.to_b64();
        let core = self.core_mut();

        // Check if key exists
        if !core.auth.keys.contains_key(&tmb_b64) {
            return Err(Error::UnknownKey);
        }

        // A commit that revokes its last key cannot be closed (nothing is
        // left to sign its `commit/create`), so that commit is refused
        // later; a last key ends with a naked revoke (SPEC 6.4).
        let mut key = core
            .auth
            .keys
            .shift_remove(&tmb_b64)
            .ok_or(Error::UnknownKey)?;
        key.set_revocation(Revocation { rvk, by });

        // Move to revoked set for historical verification
        core.auth.ever_revoked.insert(tmb_b64.clone());
        core.auth.revoked.insert(tmb_b64, key);

        Ok(())
    }

    /// Update a key's last_used timestamp.
    ///
    /// Called after successful coz or action signing.
    pub(super) fn update_last_used(&mut self, tmb: &Thumbprint, timestamp: i64) {
        let tmb_b64 = tmb.to_b64();
        if let Some(key) = self.core_unjudged_mut().auth.keys.get_mut(&tmb_b64) {
            key.set_last_used(timestamp);
        }
    }
}

/// The hash algorithms a commit is staged under.
struct CommitAlgs {
    /// Those the post-mutation key set supports: state digests for this
    /// commit use them, per [alg-set-evolution].
    active: Vec<HashAlg>,
    /// Those of the commit coz's signer, or its arrow (SPEC 4.4): what the
    /// arrow binds.
    tx: Vec<HashAlg>,
    /// The signer's and every active one: the leaf is this TR, and each
    /// algorithm's MALT hasher reads only its own variant, so a missing one
    /// hashes to a constant and freezes that algorithm's CR variant (SPEC
    /// §12.1: all variants name the same content).
    tr: Vec<HashAlg>,
}

impl PrincipalCore {
    /// The algorithm sets of the commit `pending` closes. Reads only the
    /// cozies and the key set, none of KR, AR or SR.
    fn commit_algs(&self, pending: &PendingCommit) -> CommitAlgs {
        // A commit that leaves no key hashes under the set in force before
        // it (`active_algs` falls back to the pre-commit PR's).
        let active = self.active_algs();
        let tx = match pending.all_cozies().last() {
            Some(last) => match last.arrow() {
                Some(arrow) => arrow.algorithms().collect(),
                None => vec![last.hash_alg()],
            },
            None => vec![active.first().copied().unwrap_or(HashAlg::Sha256)],
        };
        let mut tr = tx.clone();
        tr.extend(active.iter().copied().filter(|a| !tx.contains(a)));
        CommitAlgs { active, tx, tr }
    }

    /// The commit coz's arrow must be `MR(pre, fwd_SR, TMR)` as computed
    /// here, compared at the signer's algorithm, mirroring Go. `pre` is the
    /// PR before this commit (`self.pr` is updated only on adoption), or in
    /// the genesis commit the genesis key's own PR (`arrow_pre`).
    ///
    /// # Errors
    ///
    /// `EmptyCommit` for no cozies; `CommitMismatch` for a wrong arrow.
    fn check_arrow(
        &self,
        pending: &PendingCommit,
        tx_algs: &[HashAlg],
        sr: Option<&StateRoot>,
    ) -> Result<()> {
        let cozies = pending.all_cozies();
        let last = cozies.last().ok_or(Error::EmptyCommit)?;
        let Some(claimed) = last.arrow() else {
            return Ok(());
        };
        let (tmr, _tcr, _tr) = pending.compute_roots(tx_algs);
        let tmr = tmr.ok_or(Error::EmptyCommit)?;
        let tx_alg = tx_algs[0];
        let pre = self.arrow_pre()?;
        let computed = crate::commit::arrow_digest(tx_alg, &pre, sr, &tmr)?;
        let claimed = claimed.get(tx_alg).ok_or(Error::CommitMismatch)?;
        if claimed != computed.as_slice() {
            return Err(Error::CommitMismatch);
        }
        Ok(())
    }
}

/// What a commit's transactions must look like before anything is derived.
///
/// One mutation transaction of k >= 2 cozies and k transactions of one coz
/// each share a TMR (singleton promotion) but not a TR, under one signed
/// arrow. Only the separate form is admitted so the arrow fixes the
/// commit's identity.
fn check_commit_shape(pending: &PendingCommit) -> Result<()> {
    let mut mutations = pending.transactions().iter().filter(|tx| !tx.is_commit());
    if let (Some(only), None) = (mutations.next(), mutations.next())
        && only.0.len() > 1
    {
        return Err(Error::LoneGroupedTransaction);
    }
    crate::replay::check_transactions(pending.transactions())?;
    Ok(())
}

/// KR, AR and SR of the post-mutation state (DR as its `ds/create` signed
/// it, SPEC 4.8.2): the tip's staged trees hold them; a state that is not
/// the tip folds its entries.
fn read_roots(
    folded: &Option<Built>,
    trees: Option<&StateTrees>,
    algs: &[HashAlg],
) -> (Option<KeyRoot>, Option<AuthRoot>, Option<StateRoot>) {
    let root_of = |component| match (folded, trees) {
        (Some(folded), _) => folded.multihash(component, algs),
        (None, Some(trees)) => trees.multihash(component, algs),
        (None, None) => None,
    };
    (
        root_of(Component::Key).map(KeyRoot),
        root_of(Component::Auth).map(AuthRoot),
        root_of(Component::State).map(StateRoot),
    )
}

/// The commit-log leaf for `tr` at `leaf_index`, and CR as of it: staged
/// as a fresh write, or confirmed against the leaf a durable log already
/// holds (`None`).
async fn stage_leaf<S: eml::Storage>(
    log: &mut CommitTrees<S>,
    algs: &[HashAlg],
    tr: &TransactionRoot,
    leaf_index: u64,
) -> Result<(CommitRoot, Option<polydigest::Staged<S>>)> {
    // Serialized once: it is staged as the new leaf, or is the value a
    // pre-existing leaf is byte-compared against.
    let serialized = crate::commit_root::commit_leaf(&tr.0, algs)?;
    if leaf_index < log.global_size() {
        let cr = confirm_durable_leaf(log, algs, &serialized, leaf_index).await?;
        Ok((cr, None))
    } else {
        let (cr, staged) = stage_fresh_leaf(log, algs, &serialized).await?;
        Ok((cr, Some(staged)))
    }
}

/// The log already holds a leaf at this position: re-appending would
/// duplicate it. The log is written only after the blob store records the
/// commit, in the same write as its algorithm activations, so a leaf here
/// is this commit's own TR with its algorithms registered. A different
/// leaf, or an active algorithm the log never registered, is
/// `DurableLeafMismatch`: reachable only for logs written before the
/// two-phase commit, when the EML could run ahead of the committed
/// principal. CR is the historical root as of this leaf's position.
async fn confirm_durable_leaf<S: eml::Storage>(
    log: &mut CommitTrees<S>,
    algs: &[HashAlg],
    serialized: &[u8],
    leaf_index: u64,
) -> Result<CommitRoot> {
    if algs
        .iter()
        .any(|&alg| !log.has_algorithm(crate::commit_root::hash_alg_to_u64(alg)))
    {
        return Err(Error::DurableLeafMismatch(leaf_index));
    }
    let stored = log
        .get_leaf(leaf_index)
        .await
        .map_err(|e| Error::Storage(e.to_string()))?;
    if stored != serialized {
        return Err(Error::DurableLeafMismatch(leaf_index));
    }
    crate::commit_root::commit_root_from_trees_at(log, algs, leaf_index + 1).await
}

/// Stage every algorithm activation and the leaf in one batch, so they
/// reach storage together or not at all, and read CR from the staged
/// frontier before anything is written.
async fn stage_fresh_leaf<S: eml::Storage>(
    log: &mut CommitTrees<S>,
    algs: &[HashAlg],
    serialized: &[u8],
) -> Result<(CommitRoot, polydigest::Staged<S>)> {
    let wanted: Vec<u64> = algs
        .iter()
        .map(|&alg| crate::commit_root::hash_alg_to_u64(alg))
        .collect();
    log.set_active_algorithms(&wanted)
        .await
        .map_err(|e| Error::Storage(e.to_string()))?;
    let mut staged = log.stage();
    for &alg in algs {
        let alg_id = crate::commit_root::hash_alg_to_u64(alg);
        if !log.has_algorithm(alg_id) {
            staged
                .add_algorithm(alg_id, Box::new(crate::commit_root::MaltHasher::new(alg)))
                .map_err(|e| Error::Storage(e.to_string()))?;
        }
    }
    log.stage_leaf(&mut staged, serialized)
        .map_err(|e| Error::Storage(e.to_string()))?;
    let cr = crate::commit_root::commit_root_from_staged(&staged, algs)?;
    Ok((cr, staged))
}

/// CR joins SR in the Principal Tree, which PR is the root of: PR and the
/// children a proof reads. The tip stages CR on its trees; any other state
/// folds its entries with it.
async fn principal_root<S: eml::Storage>(
    nonces: &NonceSets,
    folded: Option<&Built>,
    trees: Option<&mut StateTrees>,
    log: &mut CommitTrees<S>,
    cr: &CommitRoot,
    sr: Option<&StateRoot>,
    algs: &[HashAlg],
) -> Result<(PrincipalRoot, Children)> {
    let (pr, children) = match trees {
        Some(trees) => {
            trees
                .stage(log.storage_mut(), Change::SetCommitRoot(cr.clone()))
                .await?;
            let pr = trees.multihash(Component::Principal, algs);
            let children = match sr {
                Some(_) => trees.staged_pt_children(log.storage_mut(), algs).await?,
                None => Children::default(),
            };
            (pr, children)
        },
        None => {
            let folded = folded.ok_or(Error::EmptyMultihash)?;
            let pr_nonces = nonces.at_level(NonceLevel::Pr);
            let with_cr = crate::state_trees::principal_root(
                folded,
                cr,
                &pr_nonces,
                &crate::state::HASH_ALGS,
            )?;
            let children = match sr {
                Some(_) => with_cr.principal_children(algs)?,
                None => Children::default(),
            };
            (with_cr.multihash(Component::Principal, algs), children)
        },
    };
    Ok((
        pr.map(PrincipalRoot).ok_or(Error::EmptyMultihash)?,
        children,
    ))
}
