//! A principal's state trees: what a state's roots are folded from, and how
//! the tip keeps them in its store.
//!
//! A state reads every root from the entries it holds ([`Content`]); only
//! the tip of a principal, attached to its store, also keeps the trees
//! there. A coz records the tree change that goes with it, and a commit
//! hands those changes to the trees it is attached to.

use eml::Storage;

use super::{Principal, PrincipalCore, PrincipalState};
use crate::error::Result;
use crate::nonce::NonceLevel;
use crate::state::HASH_ALGS;
use crate::state_trees::{Built, Change, Content, StateTrees, build};

impl PrincipalCore {
    /// What the five trees hold for this state, but for the actions DT
    /// shows (no root below PR reads them).
    fn content(&self, with_cr: bool) -> Content<'_> {
        let nonces = |level| self.nonces.at_level(level);
        Content {
            keys: self
                .auth
                .keys
                .values()
                .chain(self.auth.revoked.values())
                .map(|key| (key.tmb().as_bytes(), key.hash_alg()))
                .collect(),
            kt_nonces: nonces(NonceLevel::Kt),
            at_nonces: nonces(NonceLevel::At),
            pr_nonces: nonces(NonceLevel::Pr),
            dr: self.dr.as_ref(),
            actions: Vec::new(),
            cr: if with_cr { self.cr.as_ref() } else { None },
        }
    }

    /// The roots of the state as it is before any commit, folded from its
    /// entries: no CR, so PR is what a `principal/create` names (SPEC 5.1
    /// step 3). DT is not among them; see [`PrincipalState::fold_roots`].
    ///
    /// # Errors
    ///
    /// `Storage` if the entries cannot be folded.
    pub(crate) fn fold_roots_before_commit(&self) -> Result<Built> {
        build(&self.content(false), &HASH_ALGS)
    }
}

impl PrincipalState {
    /// The Data Root a `ds/create` signed now would name: the root of the
    /// actions DT shows, folded from them; `None` while DT is empty.
    ///
    /// # Errors
    ///
    /// `Storage` if the actions cannot be folded.
    pub(crate) fn data_root_of_view(
        &self,
        algs: &[crate::state::HashAlg],
    ) -> Result<Option<crate::state::DataRoot>> {
        let actions: Vec<&crate::action::Action> = self.actions().collect();
        crate::state_trees::data_root_of(&actions, algs)
    }

    /// Every root of the state, folded from its entries.
    ///
    /// # Errors
    ///
    /// As [`PrincipalCore::fold_roots_before_commit`].
    pub(crate) fn fold_roots(&self) -> Result<Built> {
        let mut content = self.core.content(true);
        content.actions = self
            .actions()
            .map(|a| (a.now, a.czd.as_bytes(), a.hash_alg))
            .collect();
        build(&content, &HASH_ALGS)
    }

    /// The changes recorded from index `from` on: what a scope has yet to
    /// stage on the tip's trees. The cursor is the count of changes seen.
    pub(crate) fn changes_from(&self, from: usize) -> Vec<Change> {
        self.core.pending.get(from..).unwrap_or_default().to_vec()
    }

    /// How many changes are recorded.
    pub(crate) fn change_count(&self) -> usize {
        self.core.pending.len()
    }

    /// Record, as Data Tree changes, the held actions DT started or
    /// stopped showing since they were last read: the one place a later
    /// commit's verdicts reach DT.
    pub(crate) fn collect_view_changes(&mut self) {
        let _ = self.hidden();
        for (shown, (now, czd)) in self.hidden.take_deltas() {
            let change = if shown {
                match self
                    .data
                    .actions
                    .iter_from(&(now, czd.clone()))
                    .next()
                    .filter(|(k, _)| **k == (now, czd.clone()))
                    .map(|(_, a)| a)
                {
                    Some(a) => Change::AddAction {
                        now,
                        czd,
                        native: a.hash_alg,
                    },
                    None => continue,
                }
            } else {
                Change::RemoveAction { now, czd }
            };
            self.queue(change);
        }
    }

    /// Record a tree change for the tip's trees.
    pub(crate) fn queue(&mut self, change: Change) {
        self.core.pending.push(change);
    }

    /// The changes since the trees last held this state: what a coz
    /// recorded, and the CR a commit ended with. The Data Tree's changes are in them too: DT shows
    /// held actions, which arrive between commits and are judged by later ones, so what DT starts
    /// or stops showing is recorded as it happens ([`Self::collect_view_changes`]) and reaches the
    /// trees with the rest.
    pub(crate) fn drain_changes(&mut self) -> Vec<Change> {
        let mut changes = std::mem::take(&mut self.core.pending).0;
        changes.extend(self.cr.clone().map(Change::SetCommitRoot));
        changes
    }

    /// Take the recorded changes, to hand them to the trees at once.
    pub(crate) fn take_changes(&mut self) -> Vec<Change> {
        std::mem::take(&mut self.core.pending).0
    }

    /// Put back changes [`Self::take_changes`] took that the trees did not
    /// take, ahead of any recorded since.
    pub(crate) fn restore_changes(&mut self, mut changes: Vec<Change>) {
        changes.extend(self.take_changes());
        self.core.pending.0 = changes;
    }

    /// Forget the recorded changes: no trees follow this state.
    pub(crate) fn discard_changes(&mut self) {
        self.core.pending.clear();
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl PrincipalState {
    /// Every root of every component and family, folded from the state's
    /// entries: the same values the accessors (`kr`, `ar`, `sr`, `pr`) read,
    /// and the Data Tree's, which they do not.
    #[must_use]
    pub fn trees(&self) -> crate::state_trees::TreeRoots {
        crate::state_trees::TreeRoots::new(self.fold_roots().ok())
    }
}

impl<S: Storage> Principal<S> {
    /// Attach the trees in the principal's store to this state, replacing
    /// each that is not the state's.
    ///
    /// A state reads its roots from its entries and keeps nothing between
    /// commits, so a replay over a store that holds a history passes through
    /// every earlier state without touching the trees. At the tip, the
    /// stored trees are compared with the state's roots (one read apiece):
    /// equal, they are attached as they are; otherwise each that differs is
    /// rebuilt from the state's entries, in one write per tree. Nothing
    /// intermediate is written.
    ///
    /// # Errors
    ///
    /// `Storage` if the store cannot be read or a rebuild is refused, which
    /// leaves the tree it was rebuilding as it was.
    pub async fn attach_trees(&mut self) -> Result<()> {
        let built = self.state.fold_roots()?;
        let store = self.log.storage_mut();
        let mut trees = StateTrees::open(store, &HASH_ALGS).await?;
        for component in trees.differing(&built) {
            trees.rebuild(store, component, &built).await?;
        }
        self.state.discard_changes();
        self.trees = Some(trees);
        Ok(())
    }

    /// Attach the trees of a store that holds no history: whatever it
    /// holds is made the state's own, so the first commit writes only its
    /// path. A store that holds a history is attached after replay
    /// ([`Self::attach_trees`]).
    pub(crate) async fn attach_fresh_trees(&mut self) -> Result<()> {
        let store = self.log.storage_mut();
        let fresh = store
            .append_count()
            .await
            .map_err(|e| crate::error::Error::Storage(e.to_string()))?
            == 0;
        if fresh {
            self.attach_trees().await
        } else {
            self.state.discard_changes();
            Ok(())
        }
    }
}
