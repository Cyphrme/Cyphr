//! The owner of every state-tree component, as eml keyed trees.
//!
//! One [`StateTrees`] holds the Key, Auth, State, Data and Principal
//! components of a principal. Each is an `eml` keyed tree (`ckt`) whose
//! records live in the principal's own [`eml::Storage`], one namespace per
//! component. Cyphr decides only what the trees hold: which components
//! exist and how they nest, each component's keys and their order, what a
//! leaf is, and how a digest of one hash family becomes a leaf of another.
//! The tree shape, its records and its roots are `ckt`'s.
//!
//! A change is staged in memory and writes nothing; [`StateTrees::write`]
//! persists the staged changes, one write per component, and a value
//! dropped without it leaves the store as it was. Root readers see staged
//! changes, so a commit reads the roots of the state it is forming before
//! it is adopted. A copy of a [`StateTrees`] shares the store's tree
//! handles and owns only its staged changes: a copy that is not the tip
//! must not stage ([`Error::StaleTrees`] refuses it).
//!
//! # Keys (SPEC 3.7: sort lexicographically unless an order is defined)
//!
//! | Component | Key | Order |
//! | :-- | :-- | :-- |
//! | KT | the digest bytes, then `0x00` for a thumbprint or `0x01` for a KT nonce | by digest |
//! | AT | `0x00` KR; `0x02` then the nonce | roles first, then nonces lexical |
//! | ST | `0x00` AR; `0x01` DR | role order |
//! | DT | `now` as 8 big-endian bytes with the sign bit flipped, then the czd | `now`, then czd |
//! | PT | `0x00` SR; `0x01` CR; `0x02` then the nonce | roles first, then nonces lexical |
//!
//! `0x01` is AT's reserved Rule Root slot, never present. A component
//! holds one entry per member and omits an empty child, so a lone entry is
//! its root (SPEC 3.7 step 3) and a principal with no key has no KR. Up to
//! 256 entries a component's root is the flat fold of its leaves in key
//! order, which is what the positional trees gave; past 256 the shape is
//! `ckt`'s, a split by the next key byte.
//!
//! # Leaves
//!
//! Every entry's payload carries one digest per hash family; the hasher
//! each family's tree is given ([`MaltHasher`]) reads its own. A member's
//! digest in its own family is itself, and in any other family is that
//! family's hash of it (SPEC 14.2). A cell (KR in AT, SR in PT, ...) carries
//! the child component's root in every family. All of `HASH_ALGS` is
//! registered for a principal, so a key of a new algorithm joins no family
//! afterwards and a refused commit leaves none behind.
//!
//! The Data Tree holds the actions DT shows. ST's DR cell is the snapshot
//! a `ds/create` signed ([`StateTrees::set_data_root`]), not DT's live
//! root: SR moves only when a commit says so (SPEC 4.8.2).

use std::collections::BTreeMap;
use std::sync::Arc;

use ckt::{Batch, BatchSink, Config, Tree};
use eml::{MemoryStorage, Storage};
use futures::lock::Mutex;
use polydigest::Namespaced;

use crate::commit_root::{CommitRoot, MaltHasher, hash_alg_to_u64, variants_payload};
use crate::error::{Error, Result};
use crate::multihash::MultihashDigest;
use crate::nonce::NonceLevel;
use crate::principal::PrincipalState;
use crate::state::{DataRoot, HashAlg, hash_bytes};

/// A state-tree component: each holds one eml keyed tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Component {
    /// KT: key thumbprints and KT nonces; its root is KR.
    Key,
    /// AT: KR and AT nonces; its root is AR.
    Auth,
    /// ST: AR and DR; its root is SR.
    State,
    /// DT: the held data actions; its root is the DR a `ds/create` would
    /// sign now.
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

    const fn index(self) -> usize {
        match self {
            Self::Key => 0,
            Self::Auth => 1,
            Self::State => 2,
            Self::Data => 3,
            Self::Principal => 4,
        }
    }

    /// The component's records' namespace in the store.
    const fn namespace(self) -> &'static [u8] {
        match self {
            Self::Key => b"kt",
            Self::Auth => b"at",
            Self::State => b"st",
            Self::Data => b"dt",
            Self::Principal => b"pt",
        }
    }
}

/// The first role cell of AT, ST and PT: KR, AR and SR.
const FIRST_ROLE: [u8; 1] = [0x00];
/// The second role cell of ST and PT: DR and CR.
const SECOND_ROLE: [u8; 1] = [0x01];
/// The class byte of an AT or PT nonce, after the roles.
const NONCE_CLASS: u8 = 0x02;

/// The records one component's cache may hold. Bounded: a read cache only.
const CACHE_BYTES: usize = 512 << 10;

/// A cell above its child: AT holds KR, ST holds AR, PT holds SR.
const CHAIN: [(Component, Component); 3] = [
    (Component::Auth, Component::Key),
    (Component::State, Component::Auth),
    (Component::Principal, Component::State),
];

/// A KT member: its digest, then its class, so a thumbprint and a nonce of
/// equal bytes are two members. The class byte comes last, so members sort
/// by digest as SPEC 3.7 has it (equal digests aside).
fn kt_key(digest: &[u8], class: u8) -> Vec<u8> {
    let mut key = Vec::with_capacity(digest.len() + 1);
    key.extend_from_slice(digest);
    key.push(class);
    key
}

const KT_KEY: u8 = 0x00;
const KT_NONCE: u8 = 0x01;

fn nonce_key(nonce: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + nonce.len());
    key.push(NONCE_CLASS);
    key.extend_from_slice(nonce);
    key
}

fn action_key(now: i64, czd: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(8 + czd.len());
    key.extend_from_slice(&((now as u64) ^ (1 << 63)).to_be_bytes());
    key.extend_from_slice(czd);
    key
}

/// `raw`, a digest in `native`, as a leaf of family `alg` (SPEC 14.2): itself
/// in its own family, otherwise `alg`'s hash of it. The one conversion rule.
pub(crate) fn leaf_digest(raw: &[u8], native: HashAlg, alg: HashAlg) -> Vec<u8> {
    if alg == native {
        raw.to_vec()
    } else {
        hash_bytes(alg, raw)
    }
}

/// An entry's payload: `raw`, a digest in `native`, as a leaf of every
/// family of `algs`.
fn leaf_payload(raw: &[u8], native: HashAlg, algs: &[HashAlg]) -> Result<Vec<u8>> {
    let variants: BTreeMap<u64, Box<[u8]>> = algs
        .iter()
        .map(|&alg| {
            (
                hash_alg_to_u64(alg),
                leaf_digest(raw, native, alg).into_boxed_slice(),
            )
        })
        .collect();
    variants_payload(&variants)
}

/// A cell's payload: `md`'s variants in the families of `algs` that it has.
pub(crate) fn cell_payload(md: &MultihashDigest, algs: &[HashAlg]) -> Result<Vec<u8>> {
    let variants: BTreeMap<u64, Box<[u8]>> = algs
        .iter()
        .filter_map(|&alg| md.get(alg).map(|d| (hash_alg_to_u64(alg), d.into())))
        .collect();
    variants_payload(&variants)
}

/// The cells PR folds, as a proof must show them: SR (cell 0), CR (cell 1),
/// then the PR nonces, each carrying a variant for every family of `algs`
/// and no other. A principal with no SR has no cells a proof could read
/// (cell 1 is CR by position), so the caller gives none.
pub(crate) fn principal_cells(
    algs: &[HashAlg],
    sr: &MultihashDigest,
    cr: &MultihashDigest,
    nonces: &[(&[u8], HashAlg)],
) -> Result<Vec<Vec<u8>>> {
    let mut cells = vec![cell_payload(sr, algs)?, cell_payload(cr, algs)?];
    for &(nonce, native) in nonces {
        cells.push(leaf_payload(nonce, native, algs)?);
    }
    Ok(cells)
}

/// The Principal Root in family `alg` that `cells` fold to: how a verifier
/// holding only the cells a commit kept (SR, CR, then the PR nonces) reads
/// PR. Up to a node's capacity (SPEC 3.7: the flat fold) the cells are all
/// it needs. Past it the tree's shape depends on the nonces' keys, which a
/// cell carries as its native digest: the variant every other variant is
/// the hash of (or the only one), so the keyed tree is built over those.
///
/// # Errors
///
/// `EmptyMultihash` for no cell; `MalformedPayload` for a nonce cell no
/// native digest can be read from; `Storage` if the tree cannot be built.
pub(crate) fn fold_principal_cells(alg: HashAlg, cells: &[Vec<u8>]) -> Result<Vec<u8>> {
    use eml::Hasher as _;

    if cells.is_empty() {
        return Err(Error::EmptyMultihash);
    }
    let hasher = MaltHasher::new(alg);
    if cells.len() <= ckt::BUCKET_CAPACITY {
        let leaves: Vec<Vec<u8>> = cells.iter().map(|cell| hasher.leaf(cell)).collect();
        let refs: Vec<&[u8]> = leaves.iter().map(Vec::as_slice).collect();
        return Ok(eml::nary_mr(&hasher, &refs));
    }
    let mut keyed: Vec<(Vec<u8>, &Vec<u8>)> = Vec::with_capacity(cells.len());
    for (i, cell) in cells.iter().enumerate() {
        let key = match i {
            0 => FIRST_ROLE.to_vec(),
            1 => SECOND_ROLE.to_vec(),
            _ => nonce_key(&native_digest(cell)?),
        };
        keyed.push((key, cell));
    }
    futures::executor::block_on(async {
        // A store that never suspends, so this never waits.
        let mut store = MemoryStorage::new();
        let ns = Namespaced::new(&mut store, Component::Principal.namespace());
        let id = hash_alg_to_u64(alg);
        let mut tree = Tree::open(&ns, config(), hashers(&[alg]))
            .await
            .map_err(|e| tree_error(Component::Principal, e))?;
        let mut batch = tree.batch();
        for (key, cell) in keyed {
            tree.set(&ns, &mut batch, &key, cell)
                .await
                .map_err(|e| tree_error(Component::Principal, e))?;
        }
        batch.root(id).ok_or(Error::EmptyMultihash)
    })
}

/// The digest a nonce cell was made from, in the family it is native to:
/// the variant of which every other variant is the hash, or the only one.
fn native_digest(cell: &[u8]) -> Result<Vec<u8>> {
    let variants: BTreeMap<u64, Vec<u8>> =
        serde_json::from_slice(cell).map_err(|_| Error::MalformedPayload)?;
    variants
        .iter()
        .find(|&(&id, digest)| {
            let Ok(native) = crate::commit_root::u64_to_hash_alg(id) else {
                return false;
            };
            variants.iter().all(|(&other, d)| {
                crate::commit_root::u64_to_hash_alg(other)
                    .is_ok_and(|alg| *d == leaf_digest(digest, native, alg))
            })
        })
        .map(|(_, digest)| digest.clone())
        .ok_or(Error::MalformedPayload)
}

/// The hash family's hasher for every tree.
fn hashers(algs: &[HashAlg]) -> Vec<(u64, Box<dyn eml::Hasher>)> {
    algs.iter()
        .map(|&alg| {
            let hasher: Box<dyn eml::Hasher> = Box::new(MaltHasher::new(alg));
            (hash_alg_to_u64(alg), hasher)
        })
        .collect()
}

fn config() -> Config {
    Config {
        cache_bytes: CACHE_BYTES,
        ..Config::default()
    }
}

fn tree_error(component: Component, why: impl std::fmt::Display) -> Error {
    Error::Storage(format!("{component:?} tree: {why}"))
}

/// A change to the trees, as the state records it before there is a store
/// to apply it to.
#[derive(Debug, Clone)]
pub(crate) enum Change {
    AddKey {
        tmb: Vec<u8>,
        native: HashAlg,
    },
    RemoveKey {
        tmb: Vec<u8>,
    },
    AddNonce {
        level: NonceLevel,
        nonce: Vec<u8>,
        native: HashAlg,
    },
    RemoveNonce {
        level: NonceLevel,
        nonce: Vec<u8>,
    },
    AddAction {
        now: i64,
        czd: Vec<u8>,
        native: HashAlg,
    },
    RemoveAction {
        now: i64,
        czd: Vec<u8>,
    },
    SetDataRoot(Option<DataRoot>),
    SetCommitRoot(CommitRoot),
    /// PT as it is before any commit: the one place SR is read as PG.
    RemoveCommitRoot,
}

/// The five trees and, for a principal being replayed over a store that
/// already holds a history, the private memory they live in meanwhile.
#[derive(Debug)]
struct Open {
    trees: Vec<Tree>,
    /// `Some`: every record is read from and written to this store and
    /// never the principal's, until [`StateTrees::attach`] finds the
    /// principal's records are the same trees. A replay computes every
    /// intermediate state, and the store holds only the last.
    scratch: Option<MemoryStorage>,
}

/// Every state-tree component of one principal.
///
/// Printed as the roots it holds, which are what two states are equal by:
/// where the records are kept, and what a copy has staged, are not.
#[derive(Clone)]
pub struct StateTrees {
    /// The handles (roots and read caches), shared by copies of a state.
    shared: Arc<Mutex<Option<Open>>>,
    /// This copy's unapplied changes, one per component.
    batches: Vec<Batch>,
    algs: Vec<HashAlg>,
}

impl std::fmt::Debug for StateTrees {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut roots = f.debug_map();
        for component in Component::ALL {
            let by_family: Vec<_> = self
                .algs
                .iter()
                .map(|&alg| (alg, self.root(component, alg)))
                .collect();
            roots.entry(&component, &by_family);
        }
        roots.finish()
    }
}

/// The five trees over one store, for one operation.
struct Ctx<'a, T: Storage> {
    trees: &'a mut [Tree],
    batches: &'a mut [Batch],
    store: &'a mut T,
    algs: &'a [HashAlg],
}

impl<T: Storage> Ctx<'_, T> {
    /// Refuse a copy that is not the tree's tip: its batch was computed from
    /// a root the tree has since left.
    fn current(&self, component: Component) -> Result<()> {
        let i = component.index();
        match (self.batches.get(i), self.trees.get(i)) {
            (Some(batch), Some(tree)) if batch.expected_root() == tree.batch().expected_root() => {
                Ok(())
            },
            _ => Err(Error::StaleTrees),
        }
    }

    async fn set(&mut self, component: Component, key: &[u8], payload: &[u8]) -> Result<()> {
        self.current(component)?;
        let i = component.index();
        let (Some(tree), Some(batch)) = (self.trees.get_mut(i), self.batches.get_mut(i)) else {
            return Err(Error::StaleTrees);
        };
        let ns = Namespaced::new(&mut *self.store, component.namespace());
        tree.set(&ns, batch, key, payload)
            .await
            .map_err(|e| tree_error(component, e))
    }

    async fn remove(&mut self, component: Component, key: &[u8]) -> Result<()> {
        self.current(component)?;
        let i = component.index();
        let (Some(tree), Some(batch)) = (self.trees.get_mut(i), self.batches.get_mut(i)) else {
            return Err(Error::StaleTrees);
        };
        let ns = Namespaced::new(&mut *self.store, component.namespace());
        tree.remove(&ns, batch, key)
            .await
            .map(drop)
            .map_err(|e| tree_error(component, e))
    }

    /// `child`'s root in every family, as the cell above it holds it.
    fn cell(&self, child: Component) -> Result<Option<Vec<u8>>> {
        let Some(batch) = self.batches.get(child.index()) else {
            return Err(Error::StaleTrees);
        };
        let variants: BTreeMap<u64, Box<[u8]>> = self
            .algs
            .iter()
            .filter_map(|&alg| {
                let id = hash_alg_to_u64(alg);
                batch.root(id).map(|d| (id, d.into()))
            })
            .collect();
        if variants.is_empty() {
            return Ok(None);
        }
        variants_payload(&variants).map(Some)
    }

    /// Carry a change of `from` up through every cell above it.
    async fn cascade(&mut self, from: Component) -> Result<()> {
        let first = CHAIN.iter().position(|&(_, child)| child == from);
        for &(parent, child) in CHAIN.iter().skip(first.unwrap_or(CHAIN.len())) {
            match self.cell(child)? {
                Some(payload) => self.set(parent, &FIRST_ROLE, &payload).await?,
                None => self.remove(parent, &FIRST_ROLE).await?,
            }
        }
        Ok(())
    }

    async fn apply(&mut self, change: Change) -> Result<()> {
        let algs = self.algs;
        match change {
            Change::AddKey { tmb, native } => {
                let payload = leaf_payload(&tmb, native, algs)?;
                self.set(Component::Key, &kt_key(&tmb, KT_KEY), &payload)
                    .await?;
                self.cascade(Component::Key).await
            },
            Change::RemoveKey { tmb } => {
                self.remove(Component::Key, &kt_key(&tmb, KT_KEY)).await?;
                self.cascade(Component::Key).await
            },
            Change::AddNonce {
                level,
                nonce,
                native,
            } => {
                let payload = leaf_payload(&nonce, native, algs)?;
                let (component, key) = nonce_slot(level, &nonce);
                self.set(component, &key, &payload).await?;
                self.cascade(component).await
            },
            Change::RemoveNonce { level, nonce } => {
                let (component, key) = nonce_slot(level, &nonce);
                self.remove(component, &key).await?;
                self.cascade(component).await
            },
            Change::AddAction { now, czd, native } => {
                let payload = leaf_payload(&czd, native, algs)?;
                self.set(Component::Data, &action_key(now, &czd), &payload)
                    .await
            },
            Change::RemoveAction { now, czd } => {
                self.remove(Component::Data, &action_key(now, &czd)).await
            },
            Change::SetDataRoot(dr) => {
                match dr {
                    Some(dr) => {
                        let payload = cell_payload(&dr.0, algs)?;
                        self.set(Component::State, &SECOND_ROLE, &payload).await?;
                    },
                    None => self.remove(Component::State, &SECOND_ROLE).await?,
                }
                self.cascade(Component::State).await
            },
            Change::SetCommitRoot(cr) => {
                let payload = cell_payload(cr.as_multihash(), algs)?;
                self.set(Component::Principal, &SECOND_ROLE, &payload).await
            },
            Change::RemoveCommitRoot => self.remove(Component::Principal, &SECOND_ROLE).await,
        }
    }

    async fn write(&mut self) -> Result<()> {
        for component in Component::ALL {
            let i = component.index();
            let (Some(tree), Some(batch)) = (self.trees.get_mut(i), self.batches.get_mut(i)) else {
                return Err(Error::StaleTrees);
            };
            if batch.puts().is_empty() && batch.deletes().is_empty() {
                continue;
            }
            let staged = batch.clone();
            Namespaced::new(&mut *self.store, component.namespace())
                .write(staged.clone())
                .await
                .map_err(|e| tree_error(component, e))?;
            tree.applied(staged);
            *batch = tree.batch();
        }
        Ok(())
    }
}

/// Where a nonce at `level` lives: KT holds it among the digests, AT and
/// PT after their role cells.
fn nonce_slot(level: NonceLevel, nonce: &[u8]) -> (Component, Vec<u8>) {
    match level {
        NonceLevel::Kt => (Component::Key, kt_key(nonce, KT_NONCE)),
        NonceLevel::At => (Component::Auth, nonce_key(nonce)),
        NonceLevel::Pr => (Component::Principal, nonce_key(nonce)),
    }
}

/// The five trees of `store`: one record read each.
async fn open_trees<T: Storage>(store: &mut T, algs: &[HashAlg]) -> Result<Vec<Tree>> {
    let mut trees = Vec::with_capacity(Component::ALL.len());
    for component in Component::ALL {
        let ns = Namespaced::new(&mut *store, component.namespace());
        trees.push(
            Tree::open(&ns, config(), hashers(algs))
                .await
                .map_err(|e| tree_error(component, e))?,
        );
    }
    Ok(trees)
}

impl StateTrees {
    /// Trees bound to no store yet, hashed under the families `algs`: what a
    /// state holds before there is a log to keep them beside. The first
    /// operation binds them.
    #[must_use]
    pub(crate) fn unopened(algs: &[HashAlg]) -> Self {
        Self {
            shared: Arc::new(Mutex::new(None)),
            batches: Vec::new(),
            algs: algs.to_vec(),
        }
    }

    /// The trees held in `store`, hashed under the families `algs`. Reads
    /// one record per component and nothing else; a component with no
    /// record is empty.
    ///
    /// # Errors
    ///
    /// `Storage` if a record cannot be read or does not decode.
    pub async fn open<S: Storage>(store: &mut S, algs: &[HashAlg]) -> Result<Self> {
        let mut this = Self::unopened(algs);
        let trees = open_trees(store, algs).await?;
        this.batches = trees.iter().map(Tree::batch).collect();
        *this.shared.lock().await = Some(Open {
            trees,
            scratch: None,
        });
        Ok(this)
    }

    /// Bind trees that are not yet bound to a store: in `store` when it
    /// holds no history and no trees, and otherwise in private memory, for
    /// a replay of a history the store already holds.
    ///
    /// # Errors
    ///
    /// `Storage` if the store cannot be read.
    pub(crate) async fn bind<S: Storage>(&mut self, store: &mut S) -> Result<()> {
        let mut guard = self.shared.lock().await;
        if guard.is_none() {
            let trees = open_trees(store, &self.algs).await?;
            let appended = store
                .append_count()
                .await
                .map_err(|e| Error::Storage(e.to_string()))?;
            let open = if appended == 0 && trees.iter().all(Tree::is_empty) {
                Open {
                    trees,
                    scratch: None,
                }
            } else {
                let mut scratch = MemoryStorage::new();
                let trees = open_trees(&mut scratch, &self.algs).await?;
                Open {
                    trees,
                    scratch: Some(scratch),
                }
            };
            *guard = Some(open);
        }
        if self.batches.len() != Component::ALL.len()
            && let Some(open) = guard.as_ref()
        {
            self.batches = open.trees.iter().map(Tree::batch).collect();
        }
        Ok(())
    }

    /// `component`'s root under `alg`; `None` when the component is empty
    /// (SPEC 3.7: an empty component is omitted) or `alg` is not a family
    /// of these trees.
    #[must_use]
    pub fn root(&self, component: Component, alg: HashAlg) -> Option<Vec<u8>> {
        self.batches
            .get(component.index())?
            .root(hash_alg_to_u64(alg))
    }

    /// `component`'s root as a multihash over `algs`; `None` when it is
    /// empty or lacks a family.
    pub(crate) fn multihash(
        &self,
        component: Component,
        algs: &[HashAlg],
    ) -> Option<MultihashDigest> {
        let variants: Option<BTreeMap<HashAlg, Box<[u8]>>> = algs
            .iter()
            .map(|&alg| self.root(component, alg).map(|d| (alg, d.into())))
            .collect();
        MultihashDigest::new(variants?).ok()
    }

    /// Run `change` against the trees bound to `store` (or to their private
    /// memory).
    pub(crate) async fn stage<S: Storage>(&mut self, store: &mut S, change: Change) -> Result<()> {
        self.bind(store).await?;
        let mut guard = self.shared.lock().await;
        let Some(open) = guard.as_mut() else {
            return Err(Error::StaleTrees);
        };
        let Open { trees, scratch } = open;
        match scratch {
            Some(memory) => {
                Ctx {
                    trees,
                    batches: &mut self.batches,
                    store: memory,
                    algs: &self.algs,
                }
                .apply(change)
                .await
            },
            None => {
                Ctx {
                    trees,
                    batches: &mut self.batches,
                    store,
                    algs: &self.algs,
                }
                .apply(change)
                .await
            },
        }
    }

    /// Stage a key thumbprint `tmb` under its key's hash algorithm
    /// `native`. A revoked key stays in KT, so only `key/create` and
    /// `key/delete` reach here.
    ///
    /// # Errors
    ///
    /// `Storage` if a record cannot be read; `StaleTrees` for a copy that is
    /// not the tip.
    pub async fn add_key<S: Storage>(
        &mut self,
        store: &mut S,
        tmb: &[u8],
        native: HashAlg,
    ) -> Result<()> {
        let tmb = tmb.to_vec();
        self.stage(store, Change::AddKey { tmb, native }).await
    }

    /// Stage the removal of key thumbprint `tmb`.
    ///
    /// # Errors
    ///
    /// As [`Self::add_key`].
    pub async fn remove_key<S: Storage>(&mut self, store: &mut S, tmb: &[u8]) -> Result<()> {
        let tmb = tmb.to_vec();
        self.stage(store, Change::RemoveKey { tmb }).await
    }

    /// Stage a nonce at `level`, under its own hash algorithm `native`.
    ///
    /// # Errors
    ///
    /// As [`Self::add_key`].
    pub async fn add_nonce<S: Storage>(
        &mut self,
        store: &mut S,
        level: NonceLevel,
        nonce: &[u8],
        native: HashAlg,
    ) -> Result<()> {
        let nonce = nonce.to_vec();
        self.stage(
            store,
            Change::AddNonce {
                level,
                nonce,
                native,
            },
        )
        .await
    }

    /// Stage the removal of a nonce at `level`.
    ///
    /// # Errors
    ///
    /// As [`Self::add_key`].
    pub async fn remove_nonce<S: Storage>(
        &mut self,
        store: &mut S,
        level: NonceLevel,
        nonce: &[u8],
    ) -> Result<()> {
        let nonce = nonce.to_vec();
        self.stage(store, Change::RemoveNonce { level, nonce })
            .await
    }

    /// Stage a data action: DT orders them by `now`, then `czd` (SPEC
    /// 3.7.7). `czd` is under the action's signing key's algorithm
    /// `native`.
    ///
    /// # Errors
    ///
    /// As [`Self::add_key`].
    pub async fn add_action<S: Storage>(
        &mut self,
        store: &mut S,
        now: i64,
        czd: &[u8],
        native: HashAlg,
    ) -> Result<()> {
        let czd = czd.to_vec();
        self.stage(store, Change::AddAction { now, czd, native })
            .await
    }

    /// Stage the removal of a data action DT no longer shows.
    ///
    /// # Errors
    ///
    /// As [`Self::add_key`].
    pub async fn remove_action<S: Storage>(
        &mut self,
        store: &mut S,
        now: i64,
        czd: &[u8],
    ) -> Result<()> {
        let czd = czd.to_vec();
        self.stage(store, Change::RemoveAction { now, czd }).await
    }

    /// Stage ST's Data Root cell: the DR a `ds/create` signed, or none.
    ///
    /// # Errors
    ///
    /// As [`Self::add_key`].
    pub async fn set_data_root<S: Storage>(
        &mut self,
        store: &mut S,
        dr: Option<&DataRoot>,
    ) -> Result<()> {
        self.stage(store, Change::SetDataRoot(dr.cloned())).await
    }

    /// Stage the Commit Root: cell 1 of PT after the State Root.
    ///
    /// # Errors
    ///
    /// As [`Self::add_key`].
    pub async fn set_commit_root<S: Storage>(
        &mut self,
        store: &mut S,
        cr: &CommitRoot,
    ) -> Result<()> {
        self.stage(store, Change::SetCommitRoot(cr.clone())).await
    }

    /// Persist every staged change, one write per component, and adopt it.
    /// Trees held in private memory are written there.
    ///
    /// # Errors
    ///
    /// `Storage` if a write is refused, in which case the staged changes
    /// are kept and the store is as it was.
    pub async fn write<S: Storage>(&mut self, store: &mut S) -> Result<()> {
        self.bind(store).await?;
        let mut guard = self.shared.lock().await;
        let Some(Open { trees, scratch }) = guard.as_mut() else {
            return Err(Error::StaleTrees);
        };
        match scratch {
            Some(memory) => {
                Ctx {
                    trees,
                    batches: &mut self.batches,
                    store: memory,
                    algs: &self.algs,
                }
                .write()
                .await
            },
            None => {
                Ctx {
                    trees,
                    batches: &mut self.batches,
                    store,
                    algs: &self.algs,
                }
                .write()
                .await
            },
        }
    }

    /// Whether the trees are the ones `store` holds, adopting them if so.
    ///
    /// Trees replayed in private memory are adopted by the store only when
    /// the store's own records are the same trees (every component's size
    /// and roots): the store is then a cache of this history and is used
    /// from here on. `false` is a store that is not, left unread from then
    /// on, for the caller to regenerate.
    ///
    /// # Errors
    ///
    /// `Storage` if a record cannot be read.
    pub(crate) async fn attach<S: Storage>(&mut self, store: &mut S) -> Result<bool> {
        self.bind(store).await?;
        let mut guard = self.shared.lock().await;
        let Some(open) = guard.as_mut() else {
            return Err(Error::StaleTrees);
        };
        if open.scratch.is_none() {
            return Ok(true);
        }
        let stored = open_trees(store, &self.algs).await?;
        let same = stored.iter().zip(&open.trees).all(|(a, b)| {
            a.len() == b.len()
                && a.families() == b.families()
                && self
                    .algs
                    .iter()
                    .all(|&alg| a.root(hash_alg_to_u64(alg)) == b.root(hash_alg_to_u64(alg)))
        });
        if same {
            open.trees = stored;
            open.scratch = None;
        }
        Ok(same)
    }

    /// Whether the trees are in private memory.
    pub(crate) async fn is_private(&self) -> bool {
        self.shared
            .lock()
            .await
            .as_ref()
            .is_some_and(|open| open.scratch.is_some())
    }

    /// An independent copy over a copy of the store: `forked` is the
    /// principal's store after it was copied. Trees in private memory are
    /// copied with it.
    ///
    /// # Errors
    ///
    /// `Storage` if a record cannot be read.
    pub(crate) async fn fork<S: Storage>(&self, forked: &mut S) -> Result<Self> {
        let guard = self.shared.lock().await;
        let Some(open) = guard.as_ref() else {
            return Ok(Self {
                shared: Arc::new(Mutex::new(None)),
                batches: self.batches.clone(),
                algs: self.algs.clone(),
            });
        };
        let (trees, scratch) = match &open.scratch {
            Some(memory) => {
                let mut copy = memory.clone();
                (open_trees(&mut copy, &self.algs).await?, Some(copy))
            },
            None => (open_trees(forked, &self.algs).await?, None),
        };
        Ok(Self {
            shared: Arc::new(Mutex::new(Some(Open { trees, scratch }))),
            batches: self.batches.clone(),
            algs: self.algs.clone(),
        })
    }
}

/// A read-only view of a state's trees: every root of every component and
/// family, and nothing that changes a record.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Clone, Copy)]
pub struct TreeRoots<'a>(&'a StateTrees);

#[cfg(any(test, feature = "test-utils"))]
impl TreeRoots<'_> {
    /// `component`'s root under `alg`; see [`StateTrees::root`].
    #[must_use]
    pub fn root(&self, component: Component, alg: HashAlg) -> Option<Vec<u8>> {
        self.0.root(component, alg)
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl PrincipalState {
    /// The roots of the state's trees, for tests that cross-check them
    /// against the accessors (`kr`, `ar`, `sr`, `pr`), the one reader in
    /// production. They agree for every settled state; a genesis state not
    /// yet settled over a store has none here.
    #[must_use]
    pub fn trees(&self) -> TreeRoots<'_> {
        TreeRoots(&self.trees)
    }
}
