//! The certificate's parsed form and its JSON wire.
//!
//! Every byte string is base64url without padding and every family is named
//! by its Coz name. Parsing is the one way a certificate comes from outside,
//! and it refuses, before any hashing, a field over its cap (checked on the
//! encoded string before it is decoded), a list over its count, a digest not
//! the width of its family, and a Principal Tree list of fewer than two
//! children or of one digest repeated. A Principal Tree list is the root's children in one family,
//! SR first and CR second; the fold over it is `nary_mr`, which frames every
//! digest by the family's width, so the widths are what keep one list from
//! folding to the same root as a re-partition of the same bytes.

use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::HashAlg;
use crate::state::TaggedDigest;

/// Largest decoded leaf map and coz.
pub(super) const MAX_LEAF: usize = 2048;
pub(super) const MAX_COZ: usize = 4096;
/// Most digests in one list of siblings or peaks, and levels in one path:
/// what a log of `u64` size can need. Nothing else is counted: the number of
/// cells, transactions and cozies of a commit has no bound but the commit's
/// own size, and parsing hashes nothing, so the bytes of the input are the
/// bound on the work it costs.
const MAX_SIBLINGS: usize = 256;
const MAX_STEPS: usize = 64;
const MAX_PEAKS: usize = 64;
/// Most openings of one level's boundary: the first and last leaf of each
/// of at most 64 mountains.
const MAX_ENDS: usize = 2 * MAX_PEAKS;
/// Most openers of one level (one for each run of null leaves that a
/// mountain follows) and deepest nesting of openers (an opener's own level
/// can need openers). An honest log exceeds them only when one family
/// enters the Principal Root more than 32 times, or 16 families' runs
/// nest on one path.
const MAX_OPENERS: usize = 32;
pub(super) const MAX_OPENER_DEPTH: usize = 16;
/// Most children of a Principal Tree root: a bucket's 256 entries, or a
/// split's 256 byte-children and the entry at the prefix itself.
const MAX_CHILDREN: usize = 257;
/// The fewest: SR and CR.
const MIN_CHILDREN: usize = 2;
/// Most families a binding names: the supported hash algorithms.
const MAX_FAMILIES: usize = 3;
/// Most epochs of one family in a binding's timeline.
const MAX_EPOCHS: usize = 4096;

/// A digest's width in bytes.
pub(super) fn width(alg: HashAlg) -> usize {
    alg.digest_size()
}

fn alg_named(name: &str) -> Result<HashAlg, String> {
    crate::state::hash_alg_named(name).map_err(|_| format!("unknown hash family {name:?}"))
}

fn encoded_len(bytes: usize) -> usize {
    (bytes * 4).div_ceil(3) + 2
}

/// A byte string of at most `N` bytes, base64url on the wire.
pub(super) struct Capped<const N: usize>(pub Vec<u8>);

impl<const N: usize> Serialize for Capped<N> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&Base64UrlUnpadded::encode_string(&self.0))
    }
}

impl<'de, const N: usize> Deserialize<'de> for Capped<N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<const N: usize>;
        impl<const N: usize> Visitor<'_> for V<N> {
            type Value = Capped<N>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a base64url string of at most {N} bytes")
            }

            fn visit_str<E: de::Error>(self, s: &str) -> Result<Capped<N>, E> {
                if s.len() > encoded_len(N) {
                    return Err(E::custom(format!("a field over {N} bytes")));
                }
                Base64UrlUnpadded::decode_vec(s)
                    .map(Capped)
                    .map_err(|_| E::custom("not base64url"))
            }
        }
        d.deserialize_str(V::<N>)
    }
}

/// A list of at most `N` items, refused as it grows past that.
pub(super) struct Lim<T, const N: usize>(pub Vec<T>);

impl<T, const N: usize> Lim<T, N> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<T, const N: usize> Default for Lim<T, N> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T: Serialize, const N: usize> Serialize for Lim<T, N> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

impl<'de, T: Deserialize<'de>, const N: usize> Deserialize<'de> for Lim<T, N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T, const N: usize>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for V<T, N> {
            type Value = Lim<T, N>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a list of at most {N} items")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Lim<T, N>, A::Error> {
                let mut out = Vec::new();
                while let Some(item) = seq.next_element()? {
                    if out.len() == N {
                        return Err(de::Error::custom(format!("a list over {N} items")));
                    }
                    out.push(item);
                }
                Ok(Lim(out))
            }
        }
        d.deserialize_seq(V::<T, N>(PhantomData))
    }
}

// ---- the validated form ----

/// The Principal Tree root's children, framed: for each family the list of
/// its child digests in fold order, at least SR and CR, every digest
/// exactly its family's width.
#[derive(Clone, Debug)]
pub(super) struct Children {
    lists: BTreeMap<HashAlg, Vec<Vec<u8>>>,
}

impl Children {
    pub(super) fn new(lists: BTreeMap<HashAlg, Vec<Vec<u8>>>) -> Result<Self, String> {
        if lists.is_empty() {
            return Err("no principal tree children".into());
        }
        for (&alg, list) in &lists {
            if !(MIN_CHILDREN..=MAX_CHILDREN).contains(&list.len()) {
                return Err(format!("{} {alg} principal tree children", list.len()));
            }
            if list.iter().any(|d| d.len() != width(alg)) {
                return Err(format!("a {alg} child not {} bytes", width(alg)));
            }
            // Equal digests collapse under SPEC 3.7, so a list of one
            // digest repeated folds as that digest alone: no honest root
            // has such children, and accepting one would let a list of
            // any length stand for a single node.
            if list.windows(2).all(|w| w[0] == w[1]) {
                return Err(format!("{alg} children that collapse to one digest"));
            }
        }
        Ok(Self { lists })
    }

    /// The families the lists are of.
    pub(super) fn families(&self) -> impl Iterator<Item = HashAlg> + '_ {
        self.lists.keys().copied()
    }

    /// The root's children in `alg`.
    pub(super) fn list(&self, alg: HashAlg) -> Option<&[Vec<u8>]> {
        self.lists.get(&alg).map(Vec::as_slice)
    }
}

/// What a Commit Root's binding roots commit to at one log size: the
/// member roots (one per active family) and the epoch timeline, which
/// polydigest recomputes each family's binding root from.
#[derive(Clone, Debug)]
pub(super) struct BindingW(pub eml::BindingProof);

#[derive(Clone, Debug)]
pub(super) struct PathW {
    pub alg: HashAlg,
    pub index: u64,
    pub size: u64,
    pub steps: Vec<eml::ProofStep>,
}

#[derive(Clone, Debug)]
pub(super) struct ConsW {
    pub alg: HashAlg,
    pub proof: eml::ConsistencyProof,
}

#[derive(Clone, Debug)]
pub(super) enum Terminal {
    Path(PathW),
    Consistency(ConsW),
}

#[derive(Clone, Debug)]
pub(super) struct OpeningW {
    /// The commit's log leaf: its transaction root's variants.
    pub tr_map: Vec<u8>,
    /// The labelled czds of each mutation transaction, in order: what the leaf's
    /// transaction root and the arrow's mutation root are both made of.
    pub txs: Vec<Vec<TaggedDigest>>,
    /// The closing coz, in its wire form.
    pub coz: Vec<u8>,
    /// The forward State Root's variants, empty when the commit leaves none.
    pub fwd: Vec<(HashAlg, Vec<u8>)>,
    /// The Principal Tree root's children at the commit before.
    pub cells: Children,
    /// What the Commit Root those children hold binds, at the size before
    /// the commit.
    pub binding: BindingW,
}

/// A boundary leaf of a tree of the size a level states: the first or last
/// leaf of one of its mountains, shown as the commit it is.
#[derive(Clone, Debug)]
pub(super) struct EndW {
    pub index: u64,
    /// The commit's transactions, each its cozies in signed order; `None`
    /// where the family had no leaf at `index` (a null).
    pub txs: Option<Vec<Vec<Vec<u8>>>>,
    pub steps: Vec<eml::ProofStep>,
}

/// The commit that ends a run of null leaves in a family's tree, opened as a
/// stitch opens one: its path, its transaction opening, and the levels of
/// the family its arrow binds, whose `pre` fixes where the commit sits.
#[derive(Clone, Debug)]
pub(super) struct OpenerW {
    pub index: u64,
    pub leaf: PathW,
    pub opening: OpeningW,
    pub bounds: Vec<EndW>,
    pub openers: Vec<OpenerW>,
}

#[derive(Clone, Debug)]
pub(super) struct StitchW {
    pub alg: HashAlg,
    pub leaf: PathW,
    pub opening: OpeningW,
    /// The boundary of the tree this stitch is taken in.
    pub bounds: Vec<EndW>,
    pub openers: Vec<OpenerW>,
}

/// A parsed certificate.
#[derive(Clone, Debug)]
pub(super) struct Cert {
    pub top: Children,
    pub top_binding: BindingW,
    pub base: Option<(Children, BindingW)>,
    pub stitches: Vec<StitchW>,
    pub terminal: Terminal,
    /// The boundary of the tree the terminal is taken in.
    pub bounds: Vec<EndW>,
    pub openers: Vec<OpenerW>,
}

// ---- the raw wire ----

/// A family's name to the Principal Tree root's children in it.
type RawChildren = BTreeMap<String, Lim<Capped<64>, MAX_CHILDREN>>;

#[derive(Serialize, Deserialize)]
struct RawStep {
    position: usize,
    siblings: Lim<Capped<64>, MAX_SIBLINGS>,
}

#[derive(Serialize, Deserialize)]
struct RawPath {
    alg: String,
    index: u64,
    size: u64,
    steps: Lim<RawStep, MAX_STEPS>,
}

#[derive(Serialize, Deserialize)]
struct RawBinding {
    member_roots: Lim<(u64, Capped<64>), MAX_FAMILIES>,
    alg_epochs: Lim<(u64, Lim<(u64, u64), MAX_EPOCHS>), MAX_FAMILIES>,
}

#[derive(Serialize, Deserialize)]
struct RawOpening {
    tr_map: Capped<MAX_LEAF>,
    txs: Vec<Vec<TaggedDigest>>,
    coz: Capped<MAX_COZ>,
    fwd_variants: Lim<(String, Capped<64>), 3>,
    pt_children: RawChildren,
    binding: RawBinding,
}

#[derive(Serialize, Deserialize)]
struct RawEnd {
    index: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    txs: Option<Vec<Vec<Capped<MAX_COZ>>>>,
    steps: Lim<RawStep, MAX_STEPS>,
}

#[derive(Serialize, Deserialize)]
struct RawOpener {
    index: u64,
    leaf: RawPath,
    opening: RawOpening,
    #[serde(default, skip_serializing_if = "Lim::is_empty")]
    bounds: Lim<RawEnd, MAX_ENDS>,
    #[serde(default, skip_serializing_if = "Lim::is_empty")]
    openers: Lim<RawOpener, MAX_OPENERS>,
}

#[derive(Serialize, Deserialize)]
struct RawStitch {
    alg: String,
    leaf: RawPath,
    opening: RawOpening,
    #[serde(default, skip_serializing_if = "Lim::is_empty")]
    bounds: Lim<RawEnd, MAX_ENDS>,
    #[serde(default, skip_serializing_if = "Lim::is_empty")]
    openers: Lim<RawOpener, MAX_OPENERS>,
}

#[derive(Serialize, Deserialize)]
struct RawEnds {
    pt_children: RawChildren,
    binding: RawBinding,
}

/// The terminal object: a path (`index`, `size`, `steps`) or a consistency
/// proof (`boundary_hash`, `peak_path`, `new_peaks`, `split_index`).
#[derive(Serialize, Deserialize)]
struct RawTerminal {
    alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    index: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    steps: Option<Lim<RawStep, MAX_STEPS>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boundary_hash: Option<Capped<64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    peak_path: Option<Lim<RawStep, MAX_STEPS>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    new_peaks: Option<Lim<Capped<64>, MAX_PEAKS>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    split_index: Option<usize>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct RawCert {
    top: RawEnds,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    base: Option<RawEnds>,
    stitches: Vec<RawStitch>,
    terminal: RawTerminal,
    #[serde(default, skip_serializing_if = "Lim::is_empty")]
    bounds: Lim<RawEnd, MAX_ENDS>,
    #[serde(default, skip_serializing_if = "Lim::is_empty")]
    openers: Lim<RawOpener, MAX_OPENERS>,
}

fn steps_of(raw: Vec<RawStep>, w: usize) -> Result<Vec<eml::ProofStep>, String> {
    raw.into_iter()
        .map(|s| {
            let siblings = s
                .siblings
                .0
                .into_iter()
                .map(|d| {
                    (d.0.len() == w)
                        .then_some(d.0)
                        .ok_or_else(|| format!("a digest not {w} bytes"))
                })
                .collect::<Result<_, _>>()?;
            Ok(eml::ProofStep {
                position: s.position,
                siblings,
            })
        })
        .collect()
}

fn raw_steps(steps: &[eml::ProofStep]) -> Lim<RawStep, MAX_STEPS> {
    Lim(steps
        .iter()
        .map(|s| RawStep {
            position: s.position,
            siblings: Lim(s.siblings.iter().map(|d| Capped(d.clone())).collect()),
        })
        .collect())
}

fn children_of(raw: RawChildren) -> Result<Children, String> {
    let lists = raw
        .into_iter()
        .map(|(name, list)| {
            Ok((
                alg_named(&name)?,
                list.0.into_iter().map(|d| d.0).collect::<Vec<_>>(),
            ))
        })
        .collect::<Result<_, String>>()?;
    Children::new(lists)
}

fn binding_of(raw: RawBinding) -> BindingW {
    BindingW(eml::BindingProof::produce(
        raw.member_roots
            .0
            .into_iter()
            .map(|(id, r)| (id, r.0))
            .collect(),
        raw.alg_epochs
            .0
            .into_iter()
            .map(|(id, e)| (id, e.0))
            .collect(),
    ))
}

fn raw_binding(b: &BindingW) -> RawBinding {
    RawBinding {
        member_roots: Lim(b
            .0
            .member_roots
            .iter()
            .map(|(id, r)| (*id, Capped(r.clone())))
            .collect()),
        alg_epochs: Lim(b
            .0
            .alg_epochs
            .iter()
            .map(|(id, e)| (*id, Lim(e.clone())))
            .collect()),
    }
}

fn raw_children(c: &Children) -> RawChildren {
    c.lists
        .iter()
        .map(|(alg, list)| {
            (
                alg.to_string(),
                Lim(list.iter().map(|d| Capped(d.clone())).collect()),
            )
        })
        .collect()
}

fn path_of(raw: RawPath) -> Result<PathW, String> {
    let alg = alg_named(&raw.alg)?;
    Ok(PathW {
        alg,
        index: raw.index,
        size: raw.size,
        steps: steps_of(raw.steps.0, width(alg))?,
    })
}

fn raw_path(p: &PathW) -> RawPath {
    RawPath {
        alg: p.alg.to_string(),
        index: p.index,
        size: p.size,
        steps: raw_steps(&p.steps),
    }
}

/// A level's boundary openings. A sibling's width is the family's, which the
/// verifier checks where it knows the family the level is verified in, not
/// the family a certificate names for it.
fn ends_of(raw: Lim<RawEnd, MAX_ENDS>) -> Vec<EndW> {
    raw.0
        .into_iter()
        .map(|e| EndW {
            index: e.index,
            txs: e.txs.map(|txs| {
                txs.into_iter()
                    .map(|tx| tx.into_iter().map(|c| c.0).collect())
                    .collect()
            }),
            steps: e
                .steps
                .0
                .into_iter()
                .map(|s| eml::ProofStep {
                    position: s.position,
                    siblings: s.siblings.0.into_iter().map(|d| d.0).collect(),
                })
                .collect(),
        })
        .collect()
}

fn raw_ends(ends: &[EndW]) -> Lim<RawEnd, MAX_ENDS> {
    Lim(ends
        .iter()
        .map(|e| RawEnd {
            index: e.index,
            txs: e.txs.as_ref().map(|txs| {
                txs.iter()
                    .map(|tx| tx.iter().map(|c| Capped(c.clone())).collect())
                    .collect()
            }),
            steps: raw_steps(&e.steps),
        })
        .collect())
}

fn opening_of(o: RawOpening) -> Result<OpeningW, String> {
    let txs = o
        .txs
        .into_iter()
        .map(|tx| {
            if tx.is_empty() {
                return Err("a transaction of no coz".to_owned());
            }
            Ok(tx)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut fwd: Vec<(HashAlg, Vec<u8>)> = Vec::new();
    for (name, bytes) in o.fwd_variants.0 {
        let alg = alg_named(&name)?;
        if bytes.0.len() != width(alg) || fwd.iter().any(|(a, _)| *a == alg) {
            return Err(format!(
                "a {alg} forward variant of {} bytes",
                bytes.0.len()
            ));
        }
        fwd.push((alg, bytes.0));
    }
    Ok(OpeningW {
        tr_map: o.tr_map.0,
        txs,
        coz: o.coz.0,
        fwd,
        cells: children_of(o.pt_children)?,
        binding: binding_of(o.binding),
    })
}

fn raw_opening(o: &OpeningW) -> RawOpening {
    RawOpening {
        tr_map: Capped(o.tr_map.clone()),
        txs: o.txs.clone(),
        coz: Capped(o.coz.clone()),
        fwd_variants: Lim(o
            .fwd
            .iter()
            .map(|(a, b)| (a.to_string(), Capped(b.clone())))
            .collect()),
        pt_children: raw_children(&o.cells),
        binding: raw_binding(&o.binding),
    }
}

/// The openers of a level, `depth` levels of them deep.
fn openers_of(raw: Lim<RawOpener, MAX_OPENERS>, depth: usize) -> Result<Vec<OpenerW>, String> {
    if !raw.0.is_empty() && depth > MAX_OPENER_DEPTH {
        return Err(format!("openers nested over {MAX_OPENER_DEPTH} deep"));
    }
    raw.0
        .into_iter()
        .map(|o| {
            Ok(OpenerW {
                index: o.index,
                leaf: path_of(o.leaf)?,
                opening: opening_of(o.opening)?,
                bounds: ends_of(o.bounds),
                openers: openers_of(o.openers, depth + 1)?,
            })
        })
        .collect()
}

fn raw_openers(openers: &[OpenerW]) -> Lim<RawOpener, MAX_OPENERS> {
    Lim(openers
        .iter()
        .map(|o| RawOpener {
            index: o.index,
            leaf: raw_path(&o.leaf),
            opening: raw_opening(&o.opening),
            bounds: raw_ends(&o.bounds),
            openers: raw_openers(&o.openers),
        })
        .collect())
}

impl TryFrom<RawCert> for Cert {
    type Error = String;

    fn try_from(raw: RawCert) -> Result<Self, String> {
        let stitches = raw
            .stitches
            .into_iter()
            .map(|s| {
                Ok(StitchW {
                    alg: alg_named(&s.alg)?,
                    bounds: ends_of(s.bounds),
                    openers: openers_of(s.openers, 1)?,
                    leaf: path_of(s.leaf)?,
                    opening: opening_of(s.opening)?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let t = raw.terminal;
        let alg = alg_named(&t.alg)?;
        let bounds = ends_of(raw.bounds);
        let openers = openers_of(raw.openers, 1)?;
        let terminal = match (t.steps, t.peak_path) {
            (Some(steps), None) => Terminal::Path(PathW {
                alg,
                index: t.index.ok_or("a path without an index")?,
                size: t.size.ok_or("a path without a size")?,
                steps: steps_of(steps.0, width(alg))?,
            }),
            (None, Some(peak_path)) => {
                let new_peaks: Vec<Vec<u8>> = t
                    .new_peaks
                    .ok_or("a consistency proof without peaks")?
                    .0
                    .into_iter()
                    .map(|p| p.0)
                    .collect();
                let boundary_hash = t
                    .boundary_hash
                    .ok_or("a consistency proof without a boundary")?
                    .0;
                let split_index = t.split_index.ok_or("a consistency proof without a split")?;
                // Equal sizes carry no proof: all four parts empty.
                let proofless =
                    new_peaks.is_empty() && boundary_hash.is_empty() && peak_path.0.is_empty();
                if !proofless
                    && (boundary_hash.len() != width(alg)
                        || split_index >= new_peaks.len()
                        || new_peaks.iter().any(|p| p.len() != width(alg)))
                {
                    return Err("a consistency proof not framed for its family".into());
                }
                Terminal::Consistency(ConsW {
                    alg,
                    proof: eml::ConsistencyProof {
                        boundary_hash,
                        peak_path: steps_of(peak_path.0, width(alg))?,
                        new_peaks,
                        split_index,
                    },
                })
            },
            _ => return Err("a terminal that is neither a path nor a consistency proof".into()),
        };
        Ok(Cert {
            top: children_of(raw.top.pt_children)?,
            top_binding: binding_of(raw.top.binding),
            base: raw
                .base
                .map(|b| Ok::<_, String>((children_of(b.pt_children)?, binding_of(b.binding))))
                .transpose()?,
            stitches,
            terminal,
            bounds,
            openers,
        })
    }
}

fn raw_terminal(t: &Terminal) -> RawTerminal {
    match t {
        Terminal::Path(p) => RawTerminal {
            alg: p.alg.to_string(),
            index: Some(p.index),
            size: Some(p.size),
            steps: Some(raw_steps(&p.steps)),
            boundary_hash: None,
            peak_path: None,
            new_peaks: None,
            split_index: None,
        },
        Terminal::Consistency(k) => RawTerminal {
            alg: k.alg.to_string(),
            index: None,
            size: None,
            steps: None,
            boundary_hash: Some(Capped(k.proof.boundary_hash.clone())),
            peak_path: Some(raw_steps(&k.proof.peak_path)),
            new_peaks: Some(Lim(k
                .proof
                .new_peaks
                .iter()
                .map(|p| Capped(p.clone()))
                .collect())),
            split_index: Some(k.proof.split_index),
        },
    }
}

impl From<&Cert> for RawCert {
    fn from(c: &Cert) -> Self {
        let stitches = c
            .stitches
            .iter()
            .map(|s| RawStitch {
                alg: s.alg.to_string(),
                leaf: raw_path(&s.leaf),
                bounds: raw_ends(&s.bounds),
                openers: raw_openers(&s.openers),
                opening: raw_opening(&s.opening),
            })
            .collect();
        let terminal = raw_terminal(&c.terminal);
        RawCert {
            top: RawEnds {
                pt_children: raw_children(&c.top),
                binding: raw_binding(&c.top_binding),
            },
            base: c.base.as_ref().map(|(cells, binding)| RawEnds {
                pt_children: raw_children(cells),
                binding: raw_binding(binding),
            }),
            stitches,
            terminal,
            bounds: raw_ends(&c.bounds),
            openers: raw_openers(&c.openers),
        }
    }
}

/// A path or consistency terminal as the wire's JSON object, for the
/// forger's builders in test support.
#[cfg(feature = "test-utils")]
pub(super) fn terminal_json(t: &Terminal) -> Result<serde_json::Value, serde_json::Error> {
    serde_json::to_value(raw_terminal(t))
}

/// A commit's opening as the wire's JSON object, for the forger's builders
/// in test support.
#[cfg(feature = "test-utils")]
pub(super) fn opening_json(o: &OpeningW) -> Result<serde_json::Value, serde_json::Error> {
    serde_json::to_value(raw_opening(o))
}
