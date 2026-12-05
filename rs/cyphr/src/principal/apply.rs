//! Transaction application and commit finalization.

use coz::Thumbprint;

use super::{Arrival, Principal, PrincipalState};
use crate::commit::{Commit, CommitScope, PendingCommit};
use crate::error::{Error, Result};
use crate::key::Key;
use crate::state::{HashAlg, PrincipalGenesis};
use crate::state_trees::{Change, Component};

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
        now: i64,
        authority: &str,
    ) -> Result<Vec<crate::replay::RawCoz>> {
        let mut scope = self.begin_commit();
        let mut cozies = scope
            .create_genesis_keys(signer, others, now, authority)
            .await?;
        cozies.push(scope.create_principal(signer, now, authority).await?);
        let commit = scope.finalize_with_signer(signer, now, authority).await?;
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
            self.state.apply_verified_internal(mutation_vtx)?;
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

    /// Apply a verified coz to mutate principal state (internal), as a new
    /// submission.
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
    #[cfg(test)]
    pub(crate) fn apply_verified_internal(
        &mut self,
        vtx: crate::parsed_coz::VerifiedCoz,
    ) -> Result<()> {
        self.apply_transaction_internal(vtx, Arrival::Submitted)?;
        Ok(())
    }

    /// [`Self::apply_verified_internal`] for a coz that arrives as `arrival`:
    /// held history judges an embedded signer at the coz's own `now`.
    pub(crate) fn apply_verified_arriving(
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
    /// that never commits (Levels 1 and 2) has one; `genesis_created` is
    /// what tells that seeded key apart from a key in KR. Such a principal
    /// signs data actions with its key uncreated; this rule binds
    /// transactions only.
    fn check_genesis_signer(&self, cz: &crate::parsed_coz::ParsedCoz) -> Result<()> {
        use crate::parsed_coz::CozKind;

        if self.genesis_created {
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

    /// Internal coz application logic.
    fn apply_transaction_internal(
        &mut self,
        vtx: crate::parsed_coz::VerifiedCoz,
        arrival: Arrival,
    ) -> Result<()> {
        use crate::parsed_coz::CozKind;

        // Access the underlying ParsedCoz via Deref
        let cz = &*vtx;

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
        if self.genesis_pending && !matches!(cz.kind, CozKind::CommitCreate { .. }) {
            return Err(Error::GenesisIncomplete);
        }

        // [no-transactions-on-deleted]: SPEC §11.4 -- "no transactions or
        // actions are possible on a closed account". PrincipalDelete,
        // FreezeCreate, and FreezeDelete manage their own deleted/frozen PRE
        // checks in their match arms below (untouched by this gate).
        // CommitCreate is conditionally exempted (narrowed to the commit that applied the delete):
        // it is the mandatory finalizer every commit must carry (stage_commit
        // rejects a commit whose last cozy lacks the arrow) and its own arm
        // is a pure no-op that grants no mutation power (principal.rs, the
        // CommitCreate match arm below). CommitScope applies cozies
        // sequentially to a projected principal within one commit
        // (`commit.rs`), so a commit whose own earlier transaction is
        // principal/delete has already set `self.deleted` by the time its
        // own commit/create finalizer runs here -- rejecting it would make
        // a principal impossible to ever actually close. But that
        // necessity holds only for THIS SAME, still-open commit:
        // `deleted_pending` is true exactly while such a commit is open
        // (set by the PrincipalDelete arm, cleared at the end of a
        // successful `stage_commit`), so a commit/create in a LATER,
        // separately-finalized commit against an already-deleted principal
        // -- where `deleted` is true but `deleted_pending` is false -- is
        // not exempted. Every other variant has no such mandatory-
        // finalizer property, so is gated by default.
        //
        // Exhaustive by construction, not `matches!` over an allow-list: a
        // future 10th CozKind variant must be classified HERE explicitly
        // (compile error otherwise) rather than silently inheriting
        // "gated" from an unmatched wildcard on this security-critical
        // check.
        let skip_deleted_check = match &cz.kind {
            // `freeze/delete` is exempt only so a deleted principal answers
            // `NotFrozen` (Deleted clears Frozen), as its own arm does.
            CozKind::PrincipalDelete { .. } | CozKind::FreezeDelete { .. } => true,
            CozKind::CommitCreate { .. } => self.deleted_pending,
            CozKind::KeyCreate { .. }
            | CozKind::KeyDelete { .. }
            | CozKind::KeyReplace { .. }
            | CozKind::SelfRevoke { .. }
            | CozKind::FreezeCreate { .. }
            | CozKind::NonceCreate { .. }
            | CozKind::NonceDelete { .. }
            | CozKind::Merge(_)
            | CozKind::MergeAck(_)
            | CozKind::PrincipalCreate { .. }
            | CozKind::DataRootCreate { .. } => false,
        };
        if self.deleted && !skip_deleted_check {
            return Err(Error::AlreadyDeleted);
        }

        // SPEC §2.3.2, §11.2, §4.1: a frozen principal takes no mutation
        // until thawed, so every transaction is refused except the ones that
        // manage the lifecycle themselves: freeze/delete (the thaw) and
        // freeze/create (typed AlreadyFrozen in its arm), principal/delete
        // (close is permitted from Frozen, SPEC §11.4), and
        // CommitCreate, the finalizer of the commit that froze or thawed.
        // Exhaustive, so a new CozKind must be classified here.
        let frozen_exempt = match &cz.kind {
            CozKind::FreezeCreate { .. }
            | CozKind::FreezeDelete { .. }
            | CozKind::PrincipalDelete { .. }
            | CozKind::CommitCreate { .. } => true,
            CozKind::KeyCreate { .. }
            | CozKind::KeyDelete { .. }
            | CozKind::KeyReplace { .. }
            | CozKind::SelfRevoke { .. }
            | CozKind::NonceCreate { .. }
            | CozKind::NonceDelete { .. }
            | CozKind::Merge(_)
            | CozKind::MergeAck(_)
            | CozKind::PrincipalCreate { .. }
            | CozKind::DataRootCreate { .. } => false,
        };
        if self.frozen && !frozen_exempt {
            return Err(Error::Frozen);
        }

        match &cz.kind {
            CozKind::KeyCreate { id } => {
                let key = vtx.new_key().cloned().ok_or(Error::MalformedPayload)?;
                if key.tmb().to_b64() != id.to_b64() {
                    return Err(Error::MalformedPayload);
                }
                // The signed pay binds only `tmb`; the sidecar `pub` is unsigned.
                // SPEC §6.4: a revoked key is never trusted again. Only a
                // deleted key may be re-added (§6.2).
                self.refuse_revoked(id)?;
                // A key already marked revoked would enter the key set
                // without being in `auth.revoked`, leave `active_algs`, and
                // diverge the roots from a replay that never sees the mark.
                if key.revocation().is_some() {
                    return Err(Error::KeyRevoked);
                }
                let tmb = id.to_b64();
                if !self.genesis_created && tmb == self.genesis_key {
                    // SPEC 5.1 step 1, 5.3, 7.7 Example 1: the genesis key
                    // is in the KT from construction, and its `key/create`
                    // is the explicit add the genesis carries; the key it
                    // discloses must be the one held. Who may sign it is
                    // `check_genesis_signer`'s rule.
                    if self.auth.keys.get(&tmb).map(Key::pub_key) != Some(key.pub_key()) {
                        return Err(Error::UnknownKey);
                    }
                    self.core_unjudged_mut().genesis_created = true;
                } else if self.auth.keys.contains_key(&tmb) {
                    return Err(Error::DuplicateKey);
                } else {
                    self.add_key(key, cz.now)?;
                }
            },
            CozKind::KeyDelete { id } => {
                self.remove_key(id)?;
            },
            CozKind::KeyReplace { id } => {
                // A replace swaps the signer's own key in this KT. A key of
                // an embedded principal is in that principal's KT, not
                // this one (SPEC 10.5), so it has nothing here to swap.
                if !self.auth.keys.contains_key(&cz.signer.to_b64()) {
                    return Err(Error::UnknownKey);
                }
                let key = vtx.new_key().cloned().ok_or(Error::MalformedPayload)?;
                let tmb_of_new = key.tmb().to_b64();
                if tmb_of_new != id.to_b64() {
                    return Err(Error::MalformedPayload);
                }
                // The signed pay binds only `tmb`; the sidecar `pub` is unsigned.
                // SPEC §6.4: a revoked key is never trusted again.
                self.refuse_revoked(id)?;
                // SPEC 6.3: the swap "removes the signing key and adds a new
                // key", and 7.6 makes a create of an existing key DUPLICATE.
                // Naming the signer would add nothing and then remove it,
                // emptying the set; naming another held key would only
                // delete the signer.
                if self.auth.keys.contains_key(&tmb_of_new) {
                    return Err(Error::DuplicateKey);
                }
                // Atomic swap: add new key first, then remove signer
                // This allows Level 2 single-key accounts to replace their key
                self.add_key(key, cz.now)?;
                // The signer is removed outright: it is not a delete of a key
                // (a key was just added, so the set cannot empty)
                self.core_unjudged_mut()
                    .auth
                    .keys
                    .shift_remove(&cz.signer.to_b64());
                self.queue(Change::RemoveKey {
                    tmb: cz.signer.as_bytes().to_vec(),
                });
            },
            CozKind::SelfRevoke { rvk } => {
                self.revoke_key(&cz.signer, *rvk, None)?;
            },
            // SPEC §10.1: nonces are accepted at every lifecycle stage a
            // mutation is, a nascent principal included (§5.1: a nonce
            // gives a reused authentication component its own PG). Roots
            // are recomputed at finalize from the nonce sets.
            CozKind::NonceCreate { level, nonce } => {
                self.nonces_mut(*level).insert(*level, nonce)?;
                self.queue(Change::AddNonce {
                    level: *level,
                    nonce: nonce.as_bytes().to_vec(),
                    native: nonce.alg(),
                });
            },
            CozKind::NonceDelete { level, nonce } => {
                self.nonces_mut(*level).remove(*level, nonce)?;
                self.queue(Change::RemoveNonce {
                    level: *level,
                    nonce: nonce.as_bytes().to_vec(),
                });
            },
            CozKind::PrincipalCreate { id } => {
                // Genesis finalization (SPEC 5.1): signed by the genesis key
                // (5.2 TX1, 5.3 TX2), so the rule reads the
                // same whatever other keys the genesis creates. Its own
                // `key/create` has already been applied: before it,
                // `check_genesis_signer` refuses every other transaction.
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
                self.core_unjudged_mut().genesis_pending = true;
            },
            // SPEC 11.5.1: a merge and its ack are each the signer's own
            // statement, accepted into the signer's chain alone. Neither
            // touches keys, AT or the other principal; whether they make
            // a merge is `merge_status`, which needs both chains. Each
            // names a PR the signer must actually have held: the source
            // merges from PRs of its own, the target acks a PR of its own.
            CozKind::Merge(claim) => {
                if !claim.from.iter().all(|pr| self.has_held(pr)) {
                    return Err(Error::StateMismatch);
                }
            },
            CozKind::MergeAck(claim) => {
                if !self.has_held(&claim.to_pr) {
                    return Err(Error::StateMismatch);
                }
            },
            CozKind::CommitCreate { .. } => {
                // Finalize commit marker does not mutate state other than marking completion
                // State references are verified during commit finalization
            },
            CozKind::PrincipalDelete { id } => {
                // Close (SPEC §11.4): permitted from Active or
                // Frozen, rejected if already Deleted
                // ([no-transactions-on-deleted] applied to itself).
                if self.deleted {
                    return Err(Error::AlreadyDeleted);
                }
                if !id.0.matches(&self.pr.0) {
                    return Err(Error::StateMismatch);
                }
                let core = self.core_unjudged_mut();
                core.deleted = true;
                core.deleted_pending = true;
                // Deleted subsumes Frozen (SPEC §11.2 mutual
                // exclusivity): unconditionally clear frozen even if
                // it was set going in.
                core.frozen = false;
            },
            CozKind::FreezeCreate { id } => {
                // Self-freeze (SPEC §14.9.1): rejected if
                // already Deleted or already Frozen.
                if self.deleted {
                    return Err(Error::AlreadyDeleted);
                }
                if self.frozen {
                    return Err(Error::AlreadyFrozen);
                }
                if !id.0.matches(&self.pr.0) {
                    return Err(Error::StateMismatch);
                }
                self.core_unjudged_mut().frozen = true;
            },
            CozKind::FreezeDelete { id } => {
                // Thaw (SPEC §14.9.3): requires currently
                // Frozen.
                if !self.frozen {
                    return Err(Error::NotFrozen);
                }
                if !id.0.matches(&self.pr.0) {
                    return Err(Error::StateMismatch);
                }
                self.core_unjudged_mut().frozen = false;
            },
            CozKind::DataRootCreate { id } => {
                // SPEC 4.8.2: the DR transaction updates DR to its `id`.
                // DT is a point-in-time snapshot (2.3.3): the `id` is the
                // signer's commitment to DT as it saw it, never matched
                // against the actions held here.
                self.core_unjudged_mut().dr = Some(id.clone());
                self.queue(Change::SetDataRoot(Some(id.clone())));
            },
        }

        // Update signer's last_used timestamp
        self.update_last_used(&cz.signer, cz.now);

        // Update latest timestamp
        let core = self.core_unjudged_mut();
        core.included_czds.insert(cz.czd.as_bytes().to_vec());
        if cz.now > core.latest_timestamp {
            core.latest_timestamp = cz.now;
        }

        Ok(())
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
        log: &mut crate::commit_root::CommitTrees<S>,
        trees: Option<&mut crate::state_trees::StateTrees>,
    ) -> Result<Option<polydigest::Staged<S>>> {
        if self.pg().is_none() {
            return Err(Error::GenesisIncomplete);
        }

        // One mutation transaction of k >= 2 cozies and k transactions of
        // one coz each share a TMR (singleton promotion) but not a TR, under
        // one signed arrow. Admit only the separate form so the arrow fixes
        // the commit's identity.
        let mutation_txs: Vec<_> = pending
            .transactions()
            .iter()
            .filter(|tx| !tx.is_commit())
            .collect();
        if let [only] = mutation_txs.as_slice()
            && only.0.len() > 1
        {
            return Err(Error::LoneGroupedTransaction);
        }

        crate::replay::check_transactions(pending.transactions())?;
        let cozies = pending.all_cozies();

        // KR, AR and SR of the post-mutation state (DR as its `ds/create`
        // signed it, SPEC 4.8.2): the tip's staged trees hold them; a state
        // that is not the tip folds its entries.
        let folded = match trees {
            Some(_) => None,
            None => Some(self.fold_roots_before_commit()?),
        };

        // The key timeline is the one input to a verdict this changes, below.
        let core = &mut self.core;

        // Re-derive active algorithms from post-mutation key set.
        // Per [alg-set-evolution], state digests for this commit use the
        // algorithms supported by the post-mutation key set; a commit that
        // leaves no key hashes under the set in force before it
        // (`active_algs` falls back to the pre-commit PR's).
        let active_algs = core.active_algs();

        // Extract tx algorithm set from the commit coz (independent of state chain).
        // TX extraction reads only cozies/pending — no dependency on KR/AR/SR —
        // so it is hoisted here; its prior placement between KR+AR and SR was incidental.
        let tx_algs: Vec<coz::HashAlg> = if let Some(last_coz) = cozies.last() {
            if let Some(arrow) = last_coz.arrow() {
                arrow.algorithms().collect()
            } else {
                vec![last_coz.hash_alg()]
            }
        } else {
            vec![active_algs.first().copied().unwrap_or(HashAlg::Sha256)]
        };

        // TR carries a variant for the signer's algorithms AND every active
        // algorithm. The commit-log leaf is this TR, and each algorithm's
        // MALT hasher reads only its own variant: a missing one hashes to a
        // constant and freezes that algorithm's CR variant (SPEC §12.1: all
        // variants name the same content). The arrow still binds only
        // `tx_algs` (computed separately below).
        let mut tr_algs = tx_algs.clone();
        tr_algs.extend(active_algs.iter().copied().filter(|a| !tx_algs.contains(a)));
        let tr = pending.compute_tr(&tr_algs).ok_or(Error::EmptyCommit)?;
        core.tr = Some(tr.clone());

        // PR is read below, after Arrow validation and CR assembly.
        let root_of = |component| match (&folded, &trees) {
            (Some(folded), _) => folded.multihash(component, &active_algs),
            (None, Some(trees)) => trees.multihash(component, &active_algs),
            (None, None) => None,
        };
        let kr = root_of(Component::Key).map(crate::state::KeyRoot);
        let ar = root_of(Component::Auth).map(crate::state::AuthRoot);
        let sr = root_of(Component::State).map(crate::state::StateRoot);
        core.kr = kr;
        core.ar = ar;
        // core.sr and core.pr are NOT written yet — the arrow validation
        // below uses the local `sr`, and core.pr must still hold the
        // pre-commit value (see the comment there). Both are written with
        // CR below.

        // Validate arrow field matches independently computed Arrow.
        // Arrow = MR(pre, fwd_SR, TMR)
        // Compare at the signer's specific algorithm, mirroring Go.
        let last_coz = cozies.last().ok_or(Error::EmptyCommit)?;
        if let Some(claimed_arrow) = last_coz.arrow() {
            let (tmr, _tcr, _tr) = pending.compute_roots(&tx_algs);
            let tmr = tmr.ok_or(Error::EmptyCommit)?;

            // pre is the PR *before* this commit (core.pr is updated only at
            // the end of this function), or in the genesis commit the
            // genesis key's own PR (`arrow_pre`).
            let tx_alg = tx_algs[0];
            let pre = core.arrow_pre()?;
            let computed_digest = crate::commit::arrow_digest(tx_alg, &pre, sr.as_ref(), &tmr)?;

            let claimed_digest = claimed_arrow.get(tx_alg).ok_or(Error::CommitMismatch)?;
            if claimed_digest != computed_digest.as_slice() {
                return Err(Error::CommitMismatch);
            }
        }

        let algs = active_algs.clone();

        // This commit's 0-based position in the append-only commit
        // sequence. For a live commit this always equals the log's leaf
        // count (each commit appends exactly one leaf in lockstep with
        // `auth.commits`), so `already_durable` is false on that path;
        // replay over a durable log opened with `CommitTrees::open` is the
        // only path where the log can already carry this leaf.
        let leaf_index = core.auth.commits.len() as u64;
        let already_durable = leaf_index < log.global_size();

        // Serialize this commit's TR once — used both to stage a fresh
        // leaf and, on the already_durable path, as the value to
        // byte-compare a pre-existing leaf against.
        let serialized = crate::commit_root::commit_leaf(&tr.0, &active_algs)?;

        let (cr, staged) = if already_durable {
            // The log already holds a leaf at this position: re-appending
            // would duplicate it. The log is written only after the blob
            // store records the commit, in the same write as its algorithm
            // activations, so a leaf here is this commit's own TR with its
            // algorithms registered. A different leaf, or an active
            // algorithm the log never registered, is `DurableLeafMismatch`:
            // reachable only for logs written before the two-phase commit,
            // when the EML could run ahead of the committed principal.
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
            // Read the historical root as of this leaf's position.
            let cr =
                crate::commit_root::commit_root_from_trees_at(log, &algs, leaf_index + 1).await?;
            (cr, None)
        } else {
            // Stage every algorithm activation and the leaf in one batch,
            // so they reach storage together or not at all, and read CR
            // from the staged frontier before anything is written.
            let wanted: Vec<u64> = algs
                .iter()
                .map(|&alg| crate::commit_root::hash_alg_to_u64(alg))
                .collect();
            log.set_active_algorithms(&wanted)
                .await
                .map_err(|e| Error::Storage(e.to_string()))?;
            let mut staged = log.stage();
            for &alg in &algs {
                let alg_id = crate::commit_root::hash_alg_to_u64(alg);
                if !log.has_algorithm(alg_id) {
                    staged
                        .add_algorithm(alg_id, Box::new(crate::commit_root::MaltHasher::new(alg)))
                        .map_err(|e| Error::Storage(e.to_string()))?;
                }
            }
            log.stage_leaf(&mut staged, &serialized)
                .map_err(|e| Error::Storage(e.to_string()))?;
            let cr = crate::commit_root::commit_root_from_staged(&staged, &algs)?;
            (cr, Some(staged))
        };

        // CR joins SR in the Principal Tree, which PR is the root of.
        let (pr_root, children) = match trees {
            Some(trees) => {
                trees
                    .stage(
                        log.storage_mut(),
                        crate::state_trees::Change::SetCommitRoot(cr.clone()),
                    )
                    .await?;
                let pr = trees.multihash(Component::Principal, &active_algs);
                let children = match &sr {
                    Some(_) => {
                        trees
                            .staged_pt_children(log.storage_mut(), &active_algs)
                            .await?
                    },
                    None => Default::default(),
                };
                (pr, children)
            },
            None => {
                let folded = folded.as_ref().ok_or(Error::EmptyMultihash)?;
                let pr_nonces = core.nonces.at_level(crate::nonce::NonceLevel::Pr);
                let with_cr = crate::state_trees::principal_root(
                    folded,
                    &cr,
                    &pr_nonces,
                    &crate::state::HASH_ALGS,
                )?;
                let children = match &sr {
                    Some(_) => with_cr.principal_children(&active_algs)?,
                    None => Default::default(),
                };
                (
                    with_cr.multihash(Component::Principal, &active_algs),
                    children,
                )
            },
        };
        core.pr = pr_root
            .map(crate::state::PrincipalRoot)
            .ok_or(Error::EmptyMultihash)?;
        core.sr = sr.clone();
        core.cr = Some(cr.clone());
        core.held_prs.push(core.pr.clone());

        // Finalize the pending commit with computed states. A principal
        // with no SR has no children a proof could read (CR is child 1 only
        // after an SR), so the commit keeps none.
        let commit = pending.finalize(core.ar.clone(), sr, core.pr.clone(), children, &tr_algs)?;

        core.auth.commits.push(commit);
        let now = core.latest_timestamp;
        let lifecycle = (core.frozen, core.deleted);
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

        // This commit is finalized on this state: any principal/delete it
        // carried is no longer "this commit's own pending delete" for a
        // future commit's CommitCreate exemption (skip_deleted_check).
        core.deleted_pending = false;
        core.genesis_pending = false;

        Ok(staged)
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
    /// # Errors
    ///
    /// - `KeyRevoked`: the key already carries a revocation mark. Entering the key set without
    ///   being in `auth.revoked` would drop its algorithm from the active set and diverge the roots
    ///   from a replay that never sees the mark; every route into the set goes through here, so
    ///   `key/replace` is covered as `key/create` is.
    fn add_key(&mut self, mut key: Key, first_seen: i64) -> Result<()> {
        if key.revocation().is_some() {
            return Err(Error::KeyRevoked);
        }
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
        Ok(())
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
