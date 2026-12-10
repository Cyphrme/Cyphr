//! The verifier: every proof is `PR` -(open)-> `CR` -(hop)*-> terminal.
//!
//! `PR[X]` binds `CR[X]` alone (each family's hasher reads only its own
//! variant of a cell), so an opening yields only the families the hash that
//! reached it binds: all of a pinned Principal Root's, at the ends; at a
//! stitch, what the arrow's `pre` binds under the conversion rule.

use super::wire::{
    BindingW, Cert, Children, ConsW, EndW, MAX_OPENER_DEPTH, OpenerW, OpeningW, PathW, StitchW,
    Terminal, width,
};
use super::{Anchor, Cause as ProofError, Certificate, Root};
use crate::commit_root::{MaltHasher, hash_alg_to_u64};
use crate::multihash::MultihashDigest;
use crate::state::{TaggedCzd, TaggedDigest, hash_concat_bytes, hash_sorted_concat_bytes};
use crate::{HashAlg, PrincipalRoot, TransactionRoot};

/// Family roots of the log at one size.
pub(super) type Roots = Vec<(HashAlg, Vec<u8>)>;

fn mismatch(what: impl Into<String>) -> ProofError {
    ProofError::Mismatch(what.into())
}

fn asked(what: impl Into<String>) -> ProofError {
    ProofError::Asked(what.into())
}

fn framing(what: impl Into<String>) -> ProofError {
    ProofError::Framing(what.into())
}

/// The transaction root of the commit `bundle` carries, under family `alg`
/// alone (all a walk in `alg` needs): each transaction's cozies' czds
/// converted to `alg`, grouped as the transactions group them, the commit
/// transaction last. A bundle suffices; the family set the commit was stored
/// with is not needed. Each czd is derived from the coz's own bytes (its pay
/// and signature), never taken from a value the bundle carries, so a coz
/// altered with its signature left as is changes the root and is refused.
fn tr_of_bundle(
    bundle: &crate::replay::CommitBundle,
    alg: HashAlg,
) -> Result<TransactionRoot, ProofError> {
    let Some((commit_tx, mutations)) = bundle.txs().split_last() else {
        return Err(framing("a bundle with no transaction"));
    };
    let id_of = |tx: &Vec<crate::replay::StoredCoz>| -> Result<Vec<u8>, ProofError> {
        let czds: Vec<Vec<u8>> = tx
            .iter()
            .map(|coz| TaggedCzd::new(coz.czd(), coz.hash_alg()).convert_to(alg))
            .collect();
        if let [one] = czds.as_slice() {
            return Ok(one.clone());
        }
        let refs: Vec<&[u8]> = czds.iter().map(Vec::as_slice).collect();
        Ok(hash_concat_bytes(alg, &refs))
    };
    let mut parts = mutations.iter().map(id_of).collect::<Result<Vec<_>, _>>()?;
    parts.push(id_of(commit_tx)?);
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let tr = hash_concat_bytes(alg, &refs);
    MultihashDigest::from_single(alg, tr)
        .map(TransactionRoot)
        .map_err(|e| framing(e.to_string()))
}

fn root_of(roots: &Roots, alg: HashAlg) -> Result<&[u8], ProofError> {
    roots
        .iter()
        .find_map(|(a, r)| (*a == alg).then_some(r.as_slice()))
        .ok_or(ProofError::Family)
}

/// The node whose children are `list`, in family `alg`: the protocol's one
/// fold of a list of digests.
pub(super) fn fold_list(alg: HashAlg, list: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = list.iter().map(Vec::as_slice).collect();
    eml::nary_mr(&MaltHasher::new(alg), &refs)
}

/// The Principal Tree root over `cells` in family `alg`.
fn fold(cells: &Children, alg: HashAlg) -> Result<Vec<u8>, ProofError> {
    cells
        .list(alg)
        .map(|list| fold_list(alg, list))
        .ok_or(ProofError::PtCell)
}

/// The Commit Root's variants (child 1) in the families `of` asks for.
pub(super) fn cr_roots(cells: &Children, of: &[HashAlg]) -> Result<Roots, ProofError> {
    of.iter()
        .map(|&a| {
            cells
                .list(a)
                .and_then(|l| l.get(1))
                .map(|d| (a, d.clone()))
                .ok_or(ProofError::PtCell)
        })
        .collect()
}

/// The member roots the Commit Root's binding roots `roots` commit to at a
/// log of `size`: each family's cell is its binding root, and polydigest
/// recomputes it from the shared member roots and epoch timeline. A cell
/// the witness does not reproduce is refused, so no member root is read
/// from a root it is not bound by.
fn member_roots(roots: Roots, size: u64, binding: &BindingW) -> Result<Roots, ProofError> {
    let hashers: Vec<MaltHasher> = roots.iter().map(|(a, _)| MaltHasher::new(*a)).collect();
    let trusted: Vec<eml::TrustedBindingRoot<'_>> = roots
        .iter()
        .zip(&hashers)
        .map(|((a, r), h)| eml::TrustedBindingRoot {
            alg_id: hash_alg_to_u64(*a),
            hasher: h,
            root: r,
        })
        .collect();
    if !binding.0.verify(&trusted, size, eml::LOG_ARITY) {
        return Err(ProofError::Binding);
    }
    roots
        .into_iter()
        .map(|(a, _)| {
            let id = hash_alg_to_u64(a);
            binding
                .0
                .member_roots
                .iter()
                .find_map(|(i, m)| (*i == id).then(|| (a, m.clone())))
                .ok_or(ProofError::Binding)
        })
        .collect()
}

/// Open a Principal Root that is pinned (the anchor's, or the head a
/// peer claims): the lists carry exactly its families, each folds to its
/// variant, and the Commit Root's every variant is then bound.
pub(super) fn open_pinned(cells: &Children, pr: &PrincipalRoot) -> Result<Roots, ProofError> {
    if !pr.0.algorithms().eq(cells.families()) {
        return Err(ProofError::PtCell);
    }
    for (&alg, bound) in pr.0.variants() {
        if fold(cells, alg)? != **bound {
            return Err(ProofError::PtCell);
        }
    }
    cr_roots(cells, &cells.families().collect::<Vec<_>>())
}

fn digest_leaf(hasher: &MaltHasher) -> Vec<u8> {
    use eml::Hasher as _;
    // A leaf with no variant for the family: its null constant.
    hasher.leaf(&[])
}

/// Whether `leaf` sits at `index` of the family tree of `size` leaves under
/// `root`.
fn reaches(alg: HashAlg, leaf: &[u8], p: &PathW, root: &[u8]) -> bool {
    crate::commit_root::verify_inclusion(
        &MaltHasher::new(alg),
        leaf,
        p.index,
        p.size,
        &eml::InclusionProof {
            path: p.steps.clone(),
        },
        root,
    )
}

/// Whether the log of `size` leaves under `root` in family `alg` is shown by
/// `ends`: exactly the first and last leaf of each of its mountains (less
/// `skip`, which the claim itself shows), each the commit its bundle is at
/// its position, or a null where the family had no leaf. This is what binds
/// the size: a digest that no bundle opens may be a leaf or a subtree as the
/// size pleases, and these openings are the leaves that cannot be both.
///
/// A null boundary leaf does not fix its mountain's height: a step of a null
/// beside a null yields a null (SPEC 3.7), so any number of them can be put
/// under a null path. A mountain is *pinned* when one of its boundary
/// leaves is a commit, or it holds `member`, the leaf the level's own path
/// reaches (collapse refused); an unpinned mountain can be given another
/// height, which moves everything after it. Each run of unpinned mountains
/// is therefore pinned by an opener (see [`open_opener`]): the first commit
/// of the mountain that follows it, whose `pre` binds another family's log
/// and so fixes that commit's absolute index. A run at the end of the log
/// cannot be, and is refused: a root belongs to a family its Principal Root
/// holds, whose last leaf is a commit.
#[allow(clippy::too_many_arguments)]
fn open_bounds(
    alg: HashAlg,
    size: u64,
    root: &[u8],
    ends: &[EndW],
    openers: &[OpenerW],
    skip: Option<u64>,
    member: Option<u64>,
    depth: usize,
) -> Result<(), ProofError> {
    let expected: Vec<u64> = crate::commit_root::boundary_leaves(size)
        .into_iter()
        .filter(|&i| Some(i) != skip)
        .collect();
    if !ends.iter().map(|e| e.index).eq(expected.iter().copied()) {
        return Err(mismatch(format!(
            "the certificate does not open the boundary of a log of {size}"
        )));
    }
    let hasher = MaltHasher::new(alg);
    let w = width(alg);
    if ends.iter().any(|e| {
        e.steps
            .iter()
            .flat_map(|s| &s.siblings)
            .any(|d| d.len() != w)
    }) {
        return Err(framing(format!("a boundary digest not {w} bytes")));
    }
    for e in ends {
        let path = eml::InclusionProof {
            path: e.steps.clone(),
        };
        let reached = match &e.txs {
            None => crate::commit_root::verify_null_inclusion(&hasher, e.index, size, &path, root),
            Some(txs) => {
                let bundle = crate::replay::WireBundle {
                    txs: txs.clone(),
                    ..Default::default()
                }
                .decode_commit()
                .map_err(|e| framing(format!("a bundle not shaped like a commit: {e}")))?;
                let tr = tr_of_bundle(&bundle, alg)?;
                let leaf = tr.get(alg).ok_or(ProofError::Family)?;
                crate::commit_root::verify_inclusion(&hasher, leaf, e.index, size, &path, root)
            },
        };
        if !reached {
            return Err(ProofError::Path);
        }
    }

    // The mountains that follow a run of unpinned ones, in order.
    let mut after_runs = Vec::new();
    let mut in_run = false;
    for (first, leaves) in crate::commit_root::mountains(size) {
        let within = |i: u64| first <= i && i - first < leaves;
        let pinned =
            member.is_some_and(within) || ends.iter().any(|e| e.txs.is_some() && within(e.index));
        if pinned {
            if in_run {
                after_runs.push((first, leaves));
            }
            in_run = false;
        } else {
            in_run = true;
        }
    }
    if in_run {
        return Err(mismatch(format!(
            "a log of {size} that ends in a run of nulls"
        )));
    }
    if openers.len() != after_runs.len() {
        return Err(mismatch(format!(
            "{} openers for {} runs of nulls in a log of {size}",
            openers.len(),
            after_runs.len()
        )));
    }
    for (opener, mountain) in openers.iter().zip(after_runs) {
        open_opener(alg, size, root, opener, mountain, depth)?;
    }
    Ok(())
}

/// The commit `o` opens, the first leaf of the mountain `(first, leaves)`
/// after a run of nulls in `alg`'s log of `size` under `root`, as a stitch
/// opens one. Its `pre` is the state before it, which has no `alg` (the
/// leaf before it is null, and a family with a null leaf is not in the
/// Principal Root), so it binds another family's log of exactly `o.index`
/// leaves: that log is shown in turn, which fixes the index the leaf sits
/// at, and the leaf's position in its mountain then fixes where the
/// mountain, and so the run before it, ends.
fn open_opener(
    alg: HashAlg,
    size: u64,
    root: &[u8],
    o: &OpenerW,
    (first, leaves): (u64, u64),
    depth: usize,
) -> Result<(), ProofError> {
    let at = o.leaf.index;
    if depth >= MAX_OPENER_DEPTH
        || o.index != at
        || o.leaf.alg != alg
        || o.leaf.size != size
        || at < first
        || at - first >= leaves
    {
        return Err(mismatch(format!(
            "an opener at {} of {} for the mountain at {first} of a log of {size}",
            o.index, o.leaf.size
        )));
    }
    let roots = open_leaf(alg, root, &o.leaf, &o.opening)?;
    if roots.iter().any(|(a, _)| *a == alg) {
        return Err(mismatch(
            "an opener whose state before it holds its own family",
        ));
    }
    let Some((g, below)) = roots.iter().min_by_key(|(a, _)| *a) else {
        return Err(ProofError::Family);
    };
    open_bounds(*g, at, below, &o.bounds, &o.openers, None, None, depth + 1)
}

/// What the arrow's `pre` binds, from the children of `PR_{s-1}`'s Principal Tree
/// root the lists give, under Cyphr's component conversion rule: the arrow family's variant
/// if the Principal Root has it (that family alone is bound), else the one
/// variant, else the hash of them all (every family is bound).
fn derive_pre(cells: &Children, g: HashAlg) -> Result<(Vec<u8>, Vec<HashAlg>), ProofError> {
    let families: Vec<HashAlg> = cells.families().collect();
    if families.contains(&g) {
        return Ok((fold(cells, g)?, vec![g]));
    }
    let mut folds = Vec::with_capacity(families.len());
    for &x in &families {
        folds.push(fold(cells, x)?);
    }
    if let [only] = folds.as_slice() {
        return Ok((only.clone(), families));
    }
    let all: Vec<&[u8]> = folds.iter().map(Vec::as_slice).collect();
    Ok((hash_sorted_concat_bytes(g, &all), families))
}

/// A labelled czd as its digest in family `to`.
fn convert(czd: &TaggedDigest, to: HashAlg) -> Vec<u8> {
    let bytes = coz::Czd::from_bytes(czd.as_bytes().to_vec());
    TaggedCzd::new(&bytes, czd.alg()).convert_to(to)
}

/// A transaction's id in family `alg` (SPEC 3.7.5): a lone coz's czd
/// promoted, else the hash of the czds in order.
fn tx_id(czds: &[TaggedDigest], alg: HashAlg) -> Result<Vec<u8>, ProofError> {
    let converted: Vec<Vec<u8>> = czds.iter().map(|c| convert(c, alg)).collect();
    if let [one] = converted.as_slice() {
        return Ok(one.clone());
    }
    let refs: Vec<&[u8]> = converted.iter().map(Vec::as_slice).collect();
    Ok(hash_concat_bytes(alg, &refs))
}

/// Cross one epoch boundary: leaf `s` (whose family-`f` variant is `leaf`)
/// opened through its transaction root and its closing coz to the arrow,
/// and the arrow to `PR_{s-1}` and the Commit Root it holds.
fn open_stitch(f: HashAlg, leaf: &[u8], o: &OpeningW) -> Result<(Roots, HashAlg), ProofError> {
    let coz = crate::replay::StoredCoz::from_wire(&o.coz).map_err(|_| ProofError::Arrow)?;
    let arrow: TaggedDigest = coz
        .pay()
        .get("arrow")
        .and_then(serde_json::Value::as_str)
        .and_then(|a| a.parse().ok())
        .ok_or(ProofError::Arrow)?;
    let g = arrow.alg();

    // The leaf binds the transaction ids, and so the czds, of the commit.
    let closing = TaggedCzd::new(coz.czd(), coz.hash_alg()).convert_to(f);
    let mut parts: Vec<Vec<u8>> = o
        .txs
        .iter()
        .map(|tx| tx_id(tx, f))
        .collect::<Result<_, _>>()?;
    if parts.is_empty() {
        return Err(ProofError::Arrow);
    }
    parts.push(closing);
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    if hash_concat_bytes(f, &refs) != leaf {
        return Err(ProofError::Arrow);
    }

    // The arrow: pre, fwd (when the commit leaves one), TMR, in SPEC 4.2
    // order. TMR is recomputed from those czds, never carried.
    let (pre, yields) = derive_pre(&o.cells, g)?;
    let tmr_ids: Vec<Vec<u8>> = o
        .txs
        .iter()
        .map(|tx| tx_id(tx, g))
        .collect::<Result<_, _>>()?;
    let tmr = match tmr_ids.as_slice() {
        [one] => one.clone(),
        many => {
            let refs: Vec<&[u8]> = many.iter().map(Vec::as_slice).collect();
            hash_concat_bytes(g, &refs)
        },
    };
    let fwd = if o.fwd.is_empty() {
        None
    } else {
        let md = MultihashDigest::new(
            o.fwd
                .iter()
                .map(|(a, b)| (*a, b.clone().into_boxed_slice()))
                .collect(),
        )
        .map_err(|_| ProofError::Arrow)?;
        Some(
            md.arrow_component_bytes(g)
                .map_err(|_| ProofError::Arrow)?
                .into_owned(),
        )
    };
    let mut components: Vec<&[u8]> = vec![&pre];
    components.extend(fwd.as_deref());
    components.push(&tmr);
    if hash_concat_bytes(g, &components) != arrow.as_bytes() {
        return Err(ProofError::Arrow);
    }
    Ok((cr_roots(&o.cells, &yields)?, g))
}

/// Open the commit at `leaf` of `alg`'s tree under `root`: the leaf is the
/// commit `opening` shows, and the families it yields at the state before it.
fn open_leaf(alg: HashAlg, root: &[u8], leaf: &PathW, o: &OpeningW) -> Result<Roots, ProofError> {
    let map: std::collections::BTreeMap<u64, Vec<u8>> =
        serde_json::from_slice(&o.tr_map).map_err(|_| framing("a leaf that is no map"))?;
    let digest = map
        .get(&hash_alg_to_u64(alg))
        .filter(|d| d.len() == width(alg))
        .ok_or(ProofError::Path)?;
    if !reaches(alg, digest, leaf, root) {
        return Err(ProofError::Path);
    }
    // The state before the commit is a log of `leaf.index` commits.
    member_roots(open_stitch(alg, digest, o)?.0, leaf.index, &o.binding)
}

/// Cross every stitch from `roots` at `size`: the roots and size reached.
fn walk(mut roots: Roots, mut size: u64, stitches: &[StitchW]) -> Result<(Roots, u64), ProofError> {
    for st in stitches {
        let root = root_of(&roots, st.alg)?;
        let (leaf, o) = (&st.leaf, &st.opening);
        if leaf.alg != st.alg || leaf.size != size || leaf.index == 0 || leaf.index >= size {
            return Err(mismatch(format!(
                "a stitch at {} of {} in a log of {size}",
                leaf.index, leaf.size
            )));
        }
        let next = open_leaf(st.alg, root, leaf, o)?;
        open_bounds(
            st.alg,
            size,
            root,
            &st.bounds,
            &st.openers,
            None,
            Some(leaf.index),
            0,
        )?;
        roots = next;
        size = leaf.index;
    }
    Ok((roots, size))
}

fn parse(c: &Certificate) -> &Cert {
    &c.0
}

pub(super) fn membership(
    anchor: &Anchor<'_>,
    certificate: &Certificate,
    size: u64,
    index: u64,
    bundle: &crate::replay::CommitBundle,
) -> Result<(), ProofError> {
    let cert = parse(certificate);
    let Terminal::Path(path) = &cert.terminal else {
        return Err(framing("a membership claim needs a path"));
    };
    if cert.base.is_some() {
        return Err(framing("not a certificate of membership"));
    }
    if index >= size {
        return Err(asked(format!("index {index} is not below the size {size}")));
    }
    let pr = anchor
        .pr_at(size)
        .ok_or_else(|| asked(format!("the anchor pins no root at size {size}")))?;
    let top = member_roots(open_pinned(&cert.top, pr)?, size, &cert.top_binding)?;
    let (roots, cur) = walk(top, size, &cert.stitches)?;
    let root = root_of(&roots, path.alg)?;
    if path.size != cur || path.index != index {
        return Err(mismatch(format!(
            "a path to {} of {}, not {index} of {cur}",
            path.index, path.size
        )));
    }
    // A holder of the chain reads the leaf from it: the path must reach
    // the root, and the claim must be the commit it holds there. A thin
    // client has only the claim.
    let tr = tr_of_bundle(bundle, path.alg)?;
    let own = anchor.tr_at(index);
    let leaf = own.unwrap_or(&tr).get(path.alg);
    let null;
    let reached = reaches(
        path.alg,
        match leaf {
            Some(l) => l,
            None => {
                null = digest_leaf(&MaltHasher::new(path.alg));
                &null
            },
        },
        path,
        root,
    );
    if !reached {
        return Err(if own.is_some() {
            ProofError::Path
        } else {
            mismatch("the transaction root is not the leaf at that index")
        });
    }
    if leaf.is_none() {
        // The family had no leaf there: the path is to a null.
        return Err(ProofError::Path);
    }
    if own.is_some_and(|own| own.get(path.alg) != tr.get(path.alg)) {
        return Err(mismatch("not the transaction root of that commit"));
    }
    open_bounds(
        path.alg,
        cur,
        root,
        &cert.bounds,
        &cert.openers,
        Some(index),
        Some(index),
        0,
    )
}

pub(super) fn extension(
    anchor: &Anchor<'_>,
    certificate: &Certificate,
    from: u64,
    head: &Root,
) -> Result<(), ProofError> {
    let cert = parse(certificate);
    let (Terminal::Consistency(ConsW { alg, proof }), Some(base)) = (&cert.terminal, &cert.base)
    else {
        return Err(framing("an extension claim needs a base and a consistency"));
    };
    if from == 0 || head.size < from {
        return Err(asked(format!(
            "a head of {} does not follow {from}",
            head.size
        )));
    }
    // The held root at `from` is what the base's binding must reproduce; a
    // log that does not is another history than the one held, so not an
    // extension of it.
    let old = member_roots(anchor.old_roots(from, &base.0)?, from, &base.1).map_err(|e| {
        if e == ProofError::Binding {
            ProofError::NotAnExtension
        } else {
            e
        }
    })?;
    let top = member_roots(
        open_pinned(&cert.top, &head.pr)?,
        head.size,
        &cert.top_binding,
    )?;
    let (roots, cur) = walk(top, head.size, &cert.stitches)?;
    let (old, new) = (root_of(&old, *alg)?, root_of(&roots, *alg)?);
    let holds = match from.cmp(&cur) {
        std::cmp::Ordering::Greater => false,
        // Equal sizes carry no proof: the logs agree exactly when the roots do.
        std::cmp::Ordering::Equal => old == new,
        std::cmp::Ordering::Less => crate::commit_root::verify_consistency(
            &MaltHasher::new(*alg),
            from,
            cur,
            proof,
            old,
            new,
        ),
    };
    if !holds {
        return Err(ProofError::NotAnExtension);
    }
    open_bounds(*alg, cur, new, &cert.bounds, &cert.openers, None, None, 0)
}
