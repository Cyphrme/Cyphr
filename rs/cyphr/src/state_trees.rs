//! The owner of every state-tree component, as eml keyed trees: the API
//! the ST acceptance tests are written against.
//!
//! This file declares signatures only; every body is `unimplemented!`
//! until the ST implementation replaces it. The implementer may change a
//! signature with a stated reason, and the tests change with it.
//!
//! One [`StateTrees`] holds the Key, Auth, State, Data and Principal
//! components. Their records live in the principal's own `eml::Storage`,
//! one namespace per component. Every change is staged in memory and
//! writes nothing; [`StateTrees::write`] persists the staged changes, and
//! a value dropped without it leaves the store as it was. Root readers
//! see staged changes, so a commit reads the roots of the state it is
//! forming before it is adopted.
//!
//! Each method is grounded in the call sites it replaces:
//!
//! | Method | Replaces |
//! | :-- | :-- |
//! | `open`, `PrincipalState::trees` | `PrincipalState::genesis`, `Principal::resume`, replay's rebuild |
//! | `root` | `Principal::{kr,ar,sr,pr}`, `genesis_pr`, `arrow_pre`, `proof/verify.rs:82` |
//! | `add_key`, `remove_key` | `derive_state_roots_with_nonces` over `kt_leaves` on `key/create` and `key/delete` |
//! | `add_nonce`, `remove_nonce` | the same call on `nonce/create` and `nonce/delete`, and `PrincipalTree::set_nonces` |
//! | `add_action` | `compute_dr` on `ds/create`, and `principal/data.rs`'s memoized view |
//! | `set_commit_root` | `PrincipalCore::write_pt_sr_cr` and `PrincipalTree::set_cr` |
//! | `write` | the commit's adoption in `Principal::adopt` |

use crate::commit_root::CommitRoot;
use crate::error::Result;
use crate::nonce::NonceLevel;
use crate::principal::PrincipalState;
use crate::state::HashAlg;

/// A state-tree component: each holds one eml keyed tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Component {
    /// KT: key thumbprints and KT nonces; its root is KR.
    Key,
    /// AT: KR and AT nonces; its root is AR.
    Auth,
    /// ST: AR and DR; its root is SR.
    State,
    /// DT: the held data actions; its root is DR.
    Data,
    /// PT: SR, CR and PR nonces; its root is PR.
    Principal,
}

impl Component {
    /// Every component, in the order a load opens them.
    pub const ALL: [Self; 5] = [
        Self::Key,
        Self::Auth,
        Self::State,
        Self::Data,
        Self::Principal,
    ];
}

/// Every state-tree component of one principal.
#[derive(Debug)]
pub struct StateTrees {
    _declared: (),
}

impl StateTrees {
    /// The trees held in `store`, hashed under the families `algs`. Reads
    /// one record per component and nothing else; a component with no
    /// record is empty.
    ///
    /// # Errors
    ///
    /// `Storage` if a record cannot be read or does not decode.
    pub async fn open<S: eml::Storage>(_store: &S, _algs: &[HashAlg]) -> Result<Self> {
        unimplemented!("ST: open the five component trees")
    }

    /// `component`'s root under `alg`; `None` when the component is empty
    /// (SPEC 3.7: an empty component is omitted) or `alg` is not a family
    /// of these trees.
    #[must_use]
    pub fn root(&self, _component: Component, _alg: HashAlg) -> Option<Vec<u8>> {
        unimplemented!("ST: read a component's root")
    }

    /// Stage a key thumbprint `tmb` under its key's hash algorithm
    /// `native`. A revoked key stays in KT, so only `key/create` and
    /// `key/delete` reach here.
    ///
    /// # Errors
    ///
    /// `Storage` if a record cannot be read.
    pub async fn add_key<S: eml::Storage>(
        &mut self,
        _store: &S,
        _tmb: &[u8],
        _native: HashAlg,
    ) -> Result<()> {
        unimplemented!("ST: stage a KT leaf")
    }

    /// Stage the removal of key thumbprint `tmb`.
    ///
    /// # Errors
    ///
    /// `Storage` if a record cannot be read.
    pub async fn remove_key<S: eml::Storage>(&mut self, _store: &S, _tmb: &[u8]) -> Result<()> {
        unimplemented!("ST: remove a KT leaf")
    }

    /// Stage a nonce at `level`, under its own hash algorithm `native`.
    ///
    /// # Errors
    ///
    /// `Storage` if a record cannot be read.
    pub async fn add_nonce<S: eml::Storage>(
        &mut self,
        _store: &S,
        _level: NonceLevel,
        _nonce: &[u8],
        _native: HashAlg,
    ) -> Result<()> {
        unimplemented!("ST: stage a nonce leaf")
    }

    /// Stage the removal of a nonce at `level`.
    ///
    /// # Errors
    ///
    /// `Storage` if a record cannot be read.
    pub async fn remove_nonce<S: eml::Storage>(
        &mut self,
        _store: &S,
        _level: NonceLevel,
        _nonce: &[u8],
    ) -> Result<()> {
        unimplemented!("ST: remove a nonce leaf")
    }

    /// Stage a data action: DT orders them by `now`, then `czd` (SPEC
    /// 3.7.7). `czd` is under the action's signing key's algorithm
    /// `native`.
    ///
    /// # Errors
    ///
    /// `Storage` if a record cannot be read.
    pub async fn add_action<S: eml::Storage>(
        &mut self,
        _store: &S,
        _now: i64,
        _czd: &[u8],
        _native: HashAlg,
    ) -> Result<()> {
        unimplemented!("ST: stage a DT leaf")
    }

    /// Stage the Commit Root: cell 1 of PT after the State Root.
    ///
    /// # Errors
    ///
    /// `Storage` if a record cannot be read.
    pub async fn set_commit_root<S: eml::Storage>(
        &mut self,
        _store: &S,
        _cr: &CommitRoot,
    ) -> Result<()> {
        unimplemented!("ST: stage the CR leaf")
    }

    /// Persist every staged change, one write per component, and adopt it.
    ///
    /// # Errors
    ///
    /// `Storage` if a write is refused, in which case the staged changes
    /// are kept and the store is as it was.
    pub async fn write<S: eml::Storage>(&mut self, _store: &mut S) -> Result<()> {
        unimplemented!("ST: write the staged batches")
    }
}

impl PrincipalState {
    /// The principal's state trees.
    #[must_use]
    pub fn trees(&self) -> &StateTrees {
        unimplemented!("ST: the principal holds its trees")
    }
}
