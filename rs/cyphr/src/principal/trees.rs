//! The state trees of a principal's state: what changes them, and when a
//! store lets them settle.
//!
//! A coz applies to the state's content (keys, nonces, held actions) and
//! records the tree change that goes with it. The changes reach the trees
//! when there is a store to read them against ([`PrincipalState::settle_trees`]),
//! which every reader of a root that is still to be formed does first.

use eml::Storage;

use super::{Principal, PrincipalState};
use crate::action::Action;
use crate::error::{Error, Result};
use crate::nonce::NonceLevel;
use crate::state::{HASH_ALGS, PrincipalGenesis, PrincipalRoot};
use crate::state_trees::{Change, Component, StateTrees};

impl PrincipalState {
    /// Record, as changes, everything the trees hold, over trees that are
    /// bound to no store: how a one-key state starts, and how a state whose
    /// trees were left behind is given new ones.
    pub(crate) fn seed_trees(&mut self) {
        let core = &mut self.core;
        let mut changes: Vec<Change> = core
            .auth
            .keys
            .values()
            .chain(core.auth.revoked.values())
            .map(|key| Change::AddKey {
                tmb: key.tmb().as_bytes().to_vec(),
                native: key.hash_alg(),
            })
            .collect();
        for level in [NonceLevel::Pr, NonceLevel::At, NonceLevel::Kt] {
            changes.extend(
                core.nonces
                    .at_level(level)
                    .into_iter()
                    .map(|(nonce, native)| Change::AddNonce {
                        level,
                        nonce: nonce.to_vec(),
                        native,
                    }),
            );
        }
        if let Some(dr) = &core.dr {
            changes.push(Change::SetDataRoot(Some(dr.clone())));
        }
        if let Some(cr) = &core.cr {
            changes.push(Change::SetCommitRoot(cr.clone()));
        }
        core.trees = StateTrees::unopened(&HASH_ALGS);
        core.pending = changes;
        core.dt_new = core
            .data
            .actions
            .iter()
            .map(|(key, _)| key.clone())
            .collect();
        core.dt_hidden = Default::default();
    }

    /// The trees, for the operations that bind and adopt them.
    pub(crate) fn trees_mut(&mut self) -> &mut StateTrees {
        &mut self.core.trees
    }

    /// Record a tree change for the next settle.
    pub(crate) fn queue(&mut self, change: Change) {
        self.core.pending.push(change);
    }

    /// Apply every recorded change to the trees, read and staged against
    /// `store`; nothing is written. Afterwards the trees' roots are the
    /// state's. A failure leaves the state unusable: it is the projected
    /// copy of a commit that is being refused.
    ///
    /// # Errors
    ///
    /// `Storage` if a record cannot be read; `StateMismatch` if a
    /// `principal/create` applied here names a state other than the
    /// genesis one the trees now hold.
    pub(crate) async fn settle_trees<S: Storage>(&mut self, store: &mut S) -> Result<()> {
        let pending = std::mem::take(&mut self.core.pending);
        for change in pending {
            self.core.trees.stage(store, change).await?;
        }
        self.settle_data(store).await?;
        if let Some(id) = self.core.create_pending.take() {
            let pg = self.genesis_pr()?;
            if !id.0.matches(&pg.0) {
                return Err(Error::StateMismatch);
            }
            self.establish_pg(PrincipalGenesis::from_initial(&pg)?);
        }
        Ok(())
    }

    /// Bring DT to the actions it shows: those held since it was last
    /// settled, less the ones the key timeline hides, plus the ones it no
    /// longer does.
    pub(crate) async fn settle_data<S: Storage>(&mut self, store: &mut S) -> Result<()> {
        let hidden = self.hidden();
        let shown = |state: &Self, key: &(i64, Vec<u8>)| -> Option<Change> {
            let (_, action): (_, &Action) = state
                .core
                .data
                .actions
                .iter_from(key)
                .next()
                .filter(|(k, _)| *k == key)?;
            Some(Change::AddAction {
                now: action.now,
                czd: action.czd.as_bytes().to_vec(),
                native: action.hash_alg,
            })
        };
        let mut changes: Vec<Change> = std::mem::take(&mut self.core.dt_new)
            .iter()
            .filter_map(|key| shown(self, key))
            .collect();
        changes.extend(hidden.difference(&self.core.dt_hidden).map(|(now, czd)| {
            Change::RemoveAction {
                now: *now,
                czd: czd.clone(),
            }
        }));
        changes.extend(
            self.core
                .dt_hidden
                .difference(&hidden)
                .filter_map(|key| shown(self, key)),
        );
        self.core.dt_hidden = hidden;
        for change in changes {
            self.core.trees.stage(store, change).await?;
        }
        Ok(())
    }

    /// The PR this state would have if its genesis committed now: PT over
    /// SR and the PR nonces with no CR, which is the PG a `principal/create`
    /// names (SPEC 5.1 step 3, 3.7.1). Read from a copy of the trees with CR
    /// left out; nothing is written.
    ///
    /// # Errors
    ///
    /// `NoActiveKeys` for a state holding nothing; `Storage` if a record
    /// cannot be read.
    pub(crate) async fn genesis_pr_now<S: Storage>(&self, store: &mut S) -> Result<PrincipalRoot> {
        let mut trees = self.core.trees.clone();
        trees.stage(store, Change::RemoveCommitRoot).await?;
        trees
            .multihash(Component::Principal, &self.active_algs())
            .map(PrincipalRoot)
            .ok_or(Error::NoActiveKeys)
    }

    /// DT's root as the multihash a `ds/create` signed now would name, over
    /// `algs`; `None` while DT is empty. Read from the settled trees.
    pub(crate) fn data_root_of_view(
        &self,
        algs: &[crate::state::HashAlg],
    ) -> Option<crate::state::DataRoot> {
        self.core
            .trees
            .multihash(Component::Data, algs)
            .map(crate::state::DataRoot)
    }
}

impl<S: Storage> Principal<S> {
    /// Settle the state's trees against this principal's store.
    pub(crate) async fn settle_own_trees(&mut self) -> Result<()> {
        self.state.settle_trees(self.log.storage_mut()).await
    }

    /// Whether the store holds this principal's state trees, adopting them
    /// as the principal's own if it does.
    ///
    /// A principal replayed over a store that already holds a history
    /// computes every intermediate state in memory; the store holds only
    /// the last. `false` is a store whose trees are not the chain's (a
    /// fault between a commit's log append and its tree write, or a store
    /// from before the trees): the caller regenerates the store's log, the
    /// trees with it, from the chain.
    ///
    /// # Errors
    ///
    /// `Storage` if the store cannot be read.
    pub async fn attach_trees(&mut self) -> Result<bool> {
        self.state.trees_mut().attach(self.log.storage_mut()).await
    }
}
