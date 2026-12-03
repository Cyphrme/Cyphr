//! The state trees of a principal, as eml keyed trees.
//!
//! Five components: the Key, Auth, State, Data and Principal trees. Cyphr
//! decides what they hold: which components exist and how they nest, each
//! component's keys and their order, what a leaf and a cell are, and how a
//! digest of one hash family becomes a leaf of another. The tree shape, its
//! records and its roots are `ckt`'s.
//!
//! Two readers of the same definition, and nothing between:
//!
//! - A state reads its roots from [`ckt::fold`] over the entries it holds ([`Content`]): a function
//!   of a list, with no store, no tree and no copy of a record. Every state, the tip included, does
//!   this.
//! - The tip of a principal also keeps the trees in the principal's own [`eml::Storage`], one
//!   namespace per component ([`StateTrees`]). A commit stages its changes on them and writes them
//!   in the same `Storage::apply` as the commit log's append (`NaryMerkleLog::commit_with`), so the
//!   two are one write. Where the stored trees are not the state's, `Tree::rebuild` replaces them.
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
//! registered for a principal.
//!
//! The Data Tree holds the actions DT shows. ST's DR cell is the snapshot
//! a `ds/create` signed, not DT's live root: SR moves only when a commit
//! says so (SPEC 4.8.2).

use std::collections::BTreeMap;

use ckt::{Batch, BatchSink, Config, Tree};
use eml::Storage;
use polydigest::Namespaced;

use crate::commit_root::{CommitRoot, MaltHasher, hash_alg_to_u64, variants_payload};
use crate::error::{Error, Result};
use crate::multihash::MultihashDigest;
use crate::nonce::NonceLevel;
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
const KT_KEY: u8 = 0x00;
const KT_NONCE: u8 = 0x01;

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

/// Where a nonce at `level` lives: KT holds it among the digests, AT and
/// PT after their role cells.
fn nonce_slot(level: NonceLevel, nonce: &[u8]) -> (Component, Vec<u8>) {
    match level {
        NonceLevel::Kt => (Component::Key, kt_key(nonce, KT_NONCE)),
        NonceLevel::At => (Component::Auth, nonce_key(nonce)),
        NonceLevel::Pr => (Component::Principal, nonce_key(nonce)),
    }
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

/// A tree root's child digests in each hash family, in fold order.
pub(crate) type Children = BTreeMap<HashAlg, Vec<Vec<u8>>>;

/// A key and its payload.
pub(crate) type Entry = (Vec<u8>, Vec<u8>);
/// A root in every family, by family id.
pub(crate) type Roots = Vec<(u64, Vec<u8>)>;

/// Everything the five trees hold, borrowed from a state: the entries
/// [`fold`] and [`StateTrees::rebuild`] take. Held and revoked thumbprints
/// both are members of KT.
#[derive(Debug, Default)]
pub(crate) struct Content<'a> {
    pub keys: Vec<(&'a [u8], HashAlg)>,
    pub kt_nonces: Vec<(&'a [u8], HashAlg)>,
    pub at_nonces: Vec<(&'a [u8], HashAlg)>,
    pub pr_nonces: Vec<(&'a [u8], HashAlg)>,
    /// ST's DR cell: the `id` of the last `ds/create`.
    pub dr: Option<&'a DataRoot>,
    /// The actions DT shows, as `(now, czd, native)`.
    pub actions: Vec<(i64, &'a [u8], HashAlg)>,
    pub cr: Option<&'a CommitRoot>,
}

/// What [`fold`] of a state's content gives: each component's entries and
/// roots.
#[derive(Clone)]
pub(crate) struct Built {
    entries: [Vec<Entry>; 5],
    roots: [Roots; 5],
}

impl Built {
    /// `component`'s root under `alg`; `None` for an empty component.
    pub(crate) fn root(&self, component: Component, alg: HashAlg) -> Option<Vec<u8>> {
        let id = hash_alg_to_u64(alg);
        self.roots[component.index()]
            .iter()
            .find_map(|(a, d)| (*a == id).then(|| d.clone()))
    }

    /// The Principal Tree root's children in each of `algs`, derived from
    /// the entries of a state that is not the tip (a replay step, a fork, a
    /// trial), which has no stored tree to read: SR at child 0, CR at child
    /// 1, then the PR nonces.
    ///
    /// Up to 256 entries the root is one bucket, so its children are every
    /// entry's leaf in key order. Past that the root splits by first key
    /// byte, and the role keys (`0x00`, `0x01`) each stand alone under
    /// theirs while the nonces share `0x02`, so the children are one digest
    /// per first-byte group, each the root of the group's own entries. The
    /// tip reads the same lists from its staged tree
    /// ([`StateTrees::staged_pt_children`]); the certificate and opening property tests hold the
    /// two equal.
    ///
    /// # Errors
    ///
    /// `Storage` if a group cannot be folded.
    pub(crate) fn principal_children(&self, algs: &[HashAlg]) -> Result<Children> {
        let entries = self
            .entries
            .get(Component::Principal.index())
            .map_or(&[][..], Vec::as_slice);
        algs.iter()
            .map(|&alg| {
                let id = hash_alg_to_u64(alg);
                let hasher = hashers(&[alg]);
                let leaf = |e: &Entry| hasher.iter().map(|(_, h)| h.leaf(&e.1)).next();
                let list = if entries.len() <= ckt::BUCKET_CAPACITY {
                    entries.iter().filter_map(leaf).collect()
                } else {
                    let mut out: Vec<Vec<u8>> = Vec::new();
                    for group in entries.chunk_by(|a, b| a.0.first() == b.0.first()) {
                        let root = fold(Component::Principal, group, &[alg])?
                            .into_iter()
                            .find_map(|(a, d)| (a == id).then_some(d));
                        out.extend(root);
                    }
                    out
                };
                Ok((alg, list))
            })
            .collect()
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
}

/// The roots of the tree `entries` define, in every family of `algs`.
fn fold(component: Component, entries: &[Entry], algs: &[HashAlg]) -> Result<Roots> {
    ckt::fold(
        entries.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
        &hashers(algs),
    )
    .map_err(|e| tree_error(component, e))
}

/// The cell a child's roots make: its root in every family, or none for an
/// empty child.
fn cell_of(roots: &Roots) -> Result<Option<Vec<u8>>> {
    if roots.is_empty() {
        return Ok(None);
    }
    let variants: BTreeMap<u64, Box<[u8]>> = roots
        .iter()
        .map(|(id, d)| (*id, d.clone().into_boxed_slice()))
        .collect();
    variants_payload(&variants).map(Some)
}

fn sorted(mut entries: Vec<Entry>) -> Vec<Entry> {
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries
}

/// PT's entries over `sr` (the State Root in every family), a CR and the PR
/// nonces, and the roots they fold to.
fn principal_tree(
    sr: &Roots,
    cr: Option<&CommitRoot>,
    pr_nonces: &[(&[u8], HashAlg)],
    algs: &[HashAlg],
) -> Result<(Vec<Entry>, Roots)> {
    let mut pt: Vec<Entry> = cell_of(sr)?
        .map(|cell| (FIRST_ROLE.to_vec(), cell))
        .into_iter()
        .collect();
    if let Some(cr) = cr {
        pt.push((SECOND_ROLE.to_vec(), cell_payload(&cr.0, algs)?));
    }
    for &(nonce, native) in pr_nonces {
        pt.push((nonce_key(nonce), leaf_payload(nonce, native, algs)?));
    }
    let pt = sorted(pt);
    let pr = fold(Component::Principal, &pt, algs)?;
    Ok((pt, pr))
}

/// The Principal Root of a state whose State Root is `built`'s, once `cr` is
/// its Commit Root: PT over SR, CR and the PR nonces, folded again with
/// nothing else.
///
/// # Errors
///
/// `Storage` if the entries cannot be folded.
pub(crate) fn principal_root(
    built: &Built,
    cr: &CommitRoot,
    pr_nonces: &[(&[u8], HashAlg)],
    algs: &[HashAlg],
) -> Result<Built> {
    let (pt, pr) = principal_tree(
        &built.roots[Component::State.index()],
        Some(cr),
        pr_nonces,
        algs,
    )?;
    let mut roots = built.roots.clone();
    let mut entries = built.entries.clone();
    roots[Component::Principal.index()] = pr;
    entries[Component::Principal.index()] = pt;
    Ok(Built { entries, roots })
}

/// The five components of `content`, folded: KT, then AT over KR, ST over
/// AR, DT, and PT over SR. The roots are what every tree holding these
/// entries reports.
///
/// # Errors
///
/// `Storage` if the entries cannot be folded (a key past the longest a
/// tree holds, or one member held twice).
pub(crate) fn build(content: &Content<'_>, algs: &[HashAlg]) -> Result<Built> {
    let leaves = |members: &[(&[u8], HashAlg)], key: &dyn Fn(&[u8]) -> Vec<u8>| {
        members
            .iter()
            .map(|&(raw, native)| Ok((key(raw), leaf_payload(raw, native, algs)?)))
            .collect::<Result<Vec<Entry>>>()
    };
    let mut kt = leaves(&content.keys, &|d| kt_key(d, KT_KEY))?;
    kt.extend(leaves(&content.kt_nonces, &|d| kt_key(d, KT_NONCE))?);
    let kt = sorted(kt);
    let kr = fold(Component::Key, &kt, algs)?;

    let mut at: Vec<Entry> = cell_of(&kr)?
        .map(|cell| (FIRST_ROLE.to_vec(), cell))
        .into_iter()
        .collect();
    at.extend(leaves(&content.at_nonces, &nonce_key)?);
    let at = sorted(at);
    let ar = fold(Component::Auth, &at, algs)?;

    let mut st: Vec<Entry> = cell_of(&ar)?
        .map(|cell| (FIRST_ROLE.to_vec(), cell))
        .into_iter()
        .collect();
    if let Some(dr) = content.dr {
        st.push((SECOND_ROLE.to_vec(), cell_payload(&dr.0, algs)?));
    }
    let st = sorted(st);
    let sr = fold(Component::State, &st, algs)?;

    let dt = sorted(
        content
            .actions
            .iter()
            .map(|&(now, czd, native)| Ok((action_key(now, czd), leaf_payload(czd, native, algs)?)))
            .collect::<Result<Vec<Entry>>>()?,
    );
    let dr_view = fold(Component::Data, &dt, algs)?;

    let (pt, pr) = principal_tree(&sr, content.cr, &content.pr_nonces, algs)?;

    Ok(Built {
        entries: [kt, at, st, dt, pt],
        roots: [kr, ar, sr, dr_view, pr],
    })
}

/// The Data Root of `actions`, as a signer names it in a `ds/create` (SPEC
/// 4.8.2): the root of the Data Tree they define, folded from them with no
/// store. `None` for none.
///
/// # Errors
///
/// `Storage` if the actions cannot be folded.
pub fn data_root_of(
    actions: &[&crate::action::Action],
    algs: &[HashAlg],
) -> Result<Option<DataRoot>> {
    let entries = sorted(
        actions
            .iter()
            .map(|a| {
                Ok((
                    action_key(a.now, a.czd.as_bytes()),
                    leaf_payload(a.czd.as_bytes(), a.hash_alg, algs)?,
                ))
            })
            .collect::<Result<Vec<Entry>>>()?,
    );
    let roots = fold(Component::Data, &entries, algs)?;
    let variants: Option<BTreeMap<HashAlg, Box<[u8]>>> = algs
        .iter()
        .map(|&alg| {
            let id = hash_alg_to_u64(alg);
            roots
                .iter()
                .find_map(|(a, d)| (*a == id).then(|| (alg, d.clone().into())))
        })
        .collect();
    Ok(variants
        .and_then(|v| MultihashDigest::new(v).ok())
        .map(DataRoot))
}

/// A change to the trees, as the state records it when a coz applies.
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
    /// A data action DT shows: held, and not hidden by a verdict.
    AddAction {
        now: i64,
        czd: Vec<u8>,
        native: HashAlg,
    },
    /// A data action DT stops showing: a later commit hid it.
    RemoveAction {
        now: i64,
        czd: Vec<u8>,
    },
    SetDataRoot(Option<DataRoot>),
    SetCommitRoot(CommitRoot),
}

/// The five trees of a principal's store, and the changes staged on them.
///
/// Only the tip of a principal holds these. A change is staged in memory
/// and writes nothing; [`Self::staged`] hands the batches to the commit
/// that writes them with the log's append, and [`Self::applied`] adopts
/// them once it has.
#[derive(Debug)]
pub struct StateTrees {
    trees: Vec<Tree>,
    batches: Vec<Batch>,
    algs: Vec<HashAlg>,
}

/// The five trees over one store, for one change.
struct Ctx<'a, T: Storage> {
    trees: &'a mut [Tree],
    batches: &'a mut [Batch],
    store: &'a mut T,
    algs: &'a [HashAlg],
}

impl<T: Storage> Ctx<'_, T> {
    async fn set(&mut self, component: Component, key: &[u8], payload: &[u8]) -> Result<()> {
        let i = component.index();
        let (Some(tree), Some(batch)) = (self.trees.get_mut(i), self.batches.get_mut(i)) else {
            return Err(Error::Storage(format!("{component:?} tree is not open")));
        };
        let ns = Namespaced::new(&mut *self.store, component.namespace());
        tree.set(&ns, batch, key, payload)
            .await
            .map_err(|e| tree_error(component, e))
    }

    async fn remove(&mut self, component: Component, key: &[u8]) -> Result<()> {
        let i = component.index();
        let (Some(tree), Some(batch)) = (self.trees.get_mut(i), self.batches.get_mut(i)) else {
            return Err(Error::Storage(format!("{component:?} tree is not open")));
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
            return Err(Error::Storage(format!("{child:?} tree is not open")));
        };
        let roots: Roots = self
            .algs
            .iter()
            .filter_map(|&alg| {
                let id = hash_alg_to_u64(alg);
                batch.root(id).map(|d| (id, d))
            })
            .collect();
        cell_of(&roots)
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
                let payload = cell_payload(&cr.0, algs)?;
                self.set(Component::Principal, &SECOND_ROLE, &payload).await
            },
        }
    }
}

impl StateTrees {
    /// The trees held in `store`, hashed under the families `algs`. Reads
    /// one record per component and nothing else; a component with no
    /// record is empty.
    ///
    /// # Errors
    ///
    /// `Storage` if a record cannot be read or does not decode.
    pub async fn open<S: Storage>(store: &mut S, algs: &[HashAlg]) -> Result<Self> {
        let mut trees = Vec::with_capacity(Component::ALL.len());
        for component in Component::ALL {
            let ns = Namespaced::new(&mut *store, component.namespace());
            trees.push(
                Tree::open(&ns, config(), hashers(algs))
                    .await
                    .map_err(|e| tree_error(component, e))?,
            );
        }
        let batches = trees.iter().map(Tree::batch).collect();
        Ok(Self {
            trees,
            batches,
            algs: algs.to_vec(),
        })
    }

    /// Stage `change` on the trees.
    pub(crate) async fn stage<S: Storage>(&mut self, store: &mut S, change: Change) -> Result<()> {
        Ctx {
            trees: &mut self.trees,
            batches: &mut self.batches,
            store,
            algs: &self.algs,
        }
        .apply(change)
        .await
    }

    /// The staged batches of the components that changed, each with its
    /// namespace: what `NaryMerkleLog::commit_with` writes with the log's
    /// append. Nothing is written until it is.
    #[must_use]
    pub fn staged(&self) -> Vec<(&'static [u8], Batch)> {
        Component::ALL
            .into_iter()
            .zip(&self.batches)
            .filter(|(_, b)| !b.puts().is_empty() || !b.deletes().is_empty())
            .map(|(c, b)| (c.namespace(), b.clone()))
            .collect()
    }

    /// Drop the staged changes: the write that was to carry them did not
    /// happen.
    pub(crate) fn discard_staged(&mut self) {
        self.batches = self.trees.iter().map(Tree::batch).collect();
    }

    /// Adopt the staged batches, after the write that carried them landed.
    pub fn applied(&mut self) {
        for (tree, batch) in self.trees.iter_mut().zip(&mut self.batches) {
            if !batch.puts().is_empty() || !batch.deletes().is_empty() {
                tree.applied(batch.clone());
                *batch = tree.batch();
            }
        }
    }

    /// The components whose stored tree is not the one `built` defines: by
    /// size or by a root in any family.
    pub(crate) fn differing(&self, built: &Built) -> Vec<Component> {
        Component::ALL
            .into_iter()
            .filter(|&c| {
                let i = c.index();
                let (Some(tree), Some(batch)) = (self.trees.get(i), self.batches.get(i)) else {
                    return true;
                };
                let entries = built.entries.get(i).map_or(0, Vec::len);
                tree.len() != entries as u64
                    || !batch.puts().is_empty()
                    || !batch.deletes().is_empty()
                    || built.roots.get(i).is_none_or(|roots| {
                        roots
                            .iter()
                            .any(|(id, d)| tree.root(*id).as_ref() != Some(d))
                    })
            })
            .collect()
    }

    /// Replace the stored `component` tree with the one `built` defines, in
    /// one write.
    ///
    /// # Errors
    ///
    /// `Storage` if the write is refused, which leaves the store as it was.
    pub(crate) async fn rebuild<S: Storage>(
        &mut self,
        store: &mut S,
        component: Component,
        built: &Built,
    ) -> Result<()> {
        let i = component.index();
        let (Some(tree), Some(entries)) = (self.trees.get_mut(i), built.entries.get(i)) else {
            return Err(Error::Storage(format!("{component:?} tree is not open")));
        };
        let mut ns = Namespaced::new(&mut *store, component.namespace());
        #[cfg(any(test, feature = "test-utils"))]
        crate::probe::rebuilt();
        tree.rebuild(&mut ns, entries.iter().map(|(k, v)| (k, v)))
            .await
            .map_err(|e| tree_error(component, e))?;
        self.batches[i] = tree.batch();
        Ok(())
    }
}

impl StateTrees {
    /// The first role cell's key of AT, ST and PT, for [`Self::opening`].
    pub(crate) const ROLE_KEY: [u8; 1] = FIRST_ROLE;

    /// `component`'s root under `alg`, with every staged change; `None`
    /// when the component is empty (SPEC 3.7: an empty component is
    /// omitted) or `alg` is not a family of these trees.
    #[must_use]
    pub fn root(&self, component: Component, alg: HashAlg) -> Option<Vec<u8>> {
        self.batches
            .get(component.index())?
            .root(hash_alg_to_u64(alg))
    }

    /// `component`'s root as a multihash over `algs`, with every staged
    /// change; `None` when it is empty or lacks a family.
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

    /// The Principal Tree root's children in each of `algs` as the staged
    /// changes leave them: the last list of an opening of the State Root
    /// cell (`0x00`, always a child of the root), read through `Tree::opening`
    /// over a view of the store with the Principal Tree's staged batch laid
    /// over it. Nothing is written and no record format is read here.
    ///
    /// # Errors
    ///
    /// `Storage` if the staged tree cannot be read or holds no SR cell.
    pub(crate) async fn staged_pt_children<S: Storage>(
        &self,
        store: &mut S,
        algs: &[HashAlg],
    ) -> Result<Children> {
        let component = Component::Principal;
        let batch = self
            .batches
            .get(component.index())
            .ok_or_else(|| tree_error(component, "tree is not open"))?;
        let below = Namespaced::new(store, component.namespace());
        let view = StagedView {
            batch,
            below: &below,
        };
        let mut tree = Tree::open(&view, config(), hashers(&crate::state::HASH_ALGS))
            .await
            .map_err(|e| tree_error(component, e))?;
        let mut out = Children::new();
        for &alg in algs {
            let mut levels = tree
                .opening(&view, &FIRST_ROLE, hash_alg_to_u64(alg))
                .await
                .map_err(|e| tree_error(component, e))?;
            let children = levels
                .pop()
                .ok_or_else(|| tree_error(component, "an opening with no root node"))?;
            out.insert(alg, children);
        }
        Ok(out)
    }

    /// Write the staged changes now, apart from any commit, and adopt them:
    /// for what the Data Tree gains between commits, which has no log
    /// append to ride with.
    ///
    /// # Errors
    ///
    /// `Storage` if a write is refused; the staged changes are then
    /// dropped and the store is as it was.
    pub(crate) async fn persist<S: Storage>(&mut self, store: &mut S) -> Result<()> {
        for (namespace, batch) in self.staged() {
            let component = Component::ALL
                .into_iter()
                .find(|c| c.namespace() == namespace)
                .ok_or_else(|| Error::Storage("a staged batch of no component".into()))?;
            let mut ns = Namespaced::new(&mut *store, namespace);
            if let Err(e) = BatchSink::write(&mut ns, batch).await {
                self.discard_staged();
                return Err(tree_error(component, e));
            }
        }
        self.applied();
        Ok(())
    }

    /// The opening of `key` in `component`'s stored tree in `alg`, as
    /// `Tree::opening` returns it: what the last write left, with nothing
    /// staged.
    ///
    /// # Errors
    ///
    /// `UnknownKey` if the tree holds no such key; `Storage` otherwise.
    pub(crate) async fn opening<S: Storage>(
        &mut self,
        store: &mut S,
        component: Component,
        key: &[u8],
        alg: HashAlg,
    ) -> Result<Vec<Vec<Vec<u8>>>> {
        let ns = Namespaced::new(store, component.namespace());
        let tree = self
            .trees
            .get_mut(component.index())
            .ok_or_else(|| tree_error(component, "tree is not open"))?;
        tree.opening(&ns, key, hash_alg_to_u64(alg))
            .await
            .map_err(|e| match e {
                ckt::Error::KeyAbsent { .. } => Error::UnknownKey,
                e => tree_error(component, e),
            })
    }

    /// The Key Tree key of a thumbprint, for [`Self::opening`].
    pub(crate) fn key_member(tmb: &[u8]) -> Vec<u8> {
        kt_key(tmb, KT_KEY)
    }
}

/// A tree's records as a batch would leave them: the batch's puts and
/// deletes over what the store holds, so a staged tree can be opened and
/// read before anything is written.
struct StagedView<'a, R> {
    batch: &'a Batch,
    below: &'a R,
}

impl<R: ckt::KeyedReader + Sync> ckt::KeyedReader for StagedView<'_, R> {
    type Error = R::Error;

    async fn get_keyed(&self, key: &[u8]) -> std::result::Result<Option<Vec<u8>>, Self::Error> {
        if let Some((_, value)) = self.batch.puts().iter().find(|(k, _)| k == key) {
            return Ok(Some(value.clone()));
        }
        if self.batch.deletes().iter().any(|k| k == key) {
            return Ok(None);
        }
        self.below.get_keyed(key).await
    }
}

/// The change operations, for the tests that drive the trees directly.
#[cfg(any(test, feature = "test-utils"))]
impl StateTrees {
    /// Stage a key thumbprint `tmb` under its key's hash algorithm
    /// `native`.
    ///
    /// # Errors
    ///
    /// `Storage` if a record cannot be read.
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
}

/// A read-only view of a state's trees: every root of every component and
/// family, folded from the state's entries, and nothing that changes a
/// record.
#[cfg(any(test, feature = "test-utils"))]
pub struct TreeRoots(Option<Built>);

#[cfg(any(test, feature = "test-utils"))]
impl TreeRoots {
    pub(crate) fn new(built: Option<Built>) -> Self {
        Self(built)
    }

    /// `component`'s root under `alg`; `None` for an empty component.
    #[must_use]
    pub fn root(&self, component: Component, alg: HashAlg) -> Option<Vec<u8>> {
        self.0.as_ref()?.root(component, alg)
    }
}
