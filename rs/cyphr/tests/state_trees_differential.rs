//! The state trees equal SPEC 3.7, written out in this file.
//!
//! The reference below is the root calculation of SPEC be0663f 3.7
//! (collect, omit empties, sort, promote, collapse, hash) with the shape
//! the keyed tree gives past one node: a group of more than 256 entries
//! is split by its next key byte after the prefix its keys share (the
//! spec states no shape past one node, and this is the one nrd approved).
//! It shares no code with `ckt` or the owner type: its only dependency is
//! the SHA-2 family. The factoring-trust paper (5f32fb6) has no word on
//! the tree, so nothing in it overrides the spec here.
//!
//! Past 256 only the Key Tree is exercised, because its key is the digest
//! bytes and so fixed by the corpus. The keys of the other components'
//! roles and of Data Tree entries are not settled, and a test of their
//! shape past one node would pin a choice nobody has made; their order
//! is, and is checked up to 256.

use std::collections::BTreeMap;

use coz::digest::Digest;
use coz::sha2::{Sha256, Sha384, Sha512};
use cyphr::eml::MemoryStorage;
use cyphr::nonce::NonceLevel;
use cyphr::{CommitRoot, Component, HashAlg, MultihashDigest, StateTrees};
use futures::executor::block_on;
use proptest::prelude::*;

const FAMILIES: [HashAlg; 3] = [HashAlg::Sha256, HashAlg::Sha384, HashAlg::Sha512];

fn hash(alg: HashAlg, data: &[u8]) -> Vec<u8> {
    match alg {
        HashAlg::Sha256 => Sha256::digest(data).to_vec(),
        HashAlg::Sha384 => Sha384::digest(data).to_vec(),
        HashAlg::Sha512 => Sha512::digest(data).to_vec(),
    }
}

/// SPEC 3.7: nothing is omitted, one digest is promoted, equal digests
/// collapse, otherwise the hash of their concatenation.
fn merkle_root(alg: HashAlg, digests: &[Vec<u8>]) -> Option<Vec<u8>> {
    match digests {
        [] => None,
        [only] => Some(only.clone()),
        [first, rest @ ..] if rest.iter().all(|d| d == first) => Some(first.clone()),
        _ => Some(hash(alg, &digests.concat())),
    }
}

/// A leaf in family `alg`: a digest in its own family is itself, any other
/// is converted by hashing it (SPEC 14.2).
fn leaf(alg: HashAlg, raw: &[u8], native: HashAlg) -> Vec<u8> {
    if alg == native {
        raw.to_vec()
    } else {
        hash(alg, raw)
    }
}

fn common_prefix(keys: &[&Vec<u8>]) -> usize {
    let first = keys[0];
    (0..first.len())
        .take_while(|&i| keys.iter().all(|k| k.get(i) == first.get(i)))
        .count()
}

/// The root of entries sorted by key, each `(key, leaf digest)`.
fn keyed_root(alg: HashAlg, entries: &[(Vec<u8>, Vec<u8>)]) -> Option<Vec<u8>> {
    if entries.len() <= 256 {
        let leaves: Vec<_> = entries.iter().map(|(_, l)| l.clone()).collect();
        return merkle_root(alg, &leaves);
    }
    let keys: Vec<&Vec<u8>> = entries.iter().map(|(k, _)| k).collect();
    let depth = common_prefix(&keys);
    let mut children: Vec<Vec<u8>> = Vec::new();
    let mut groups: BTreeMap<u8, Vec<(Vec<u8>, Vec<u8>)>> = BTreeMap::new();
    for (key, l) in entries {
        match key.get(depth) {
            None => children.push(l.clone()),
            Some(&b) => groups.entry(b).or_default().push((key.clone(), l.clone())),
        }
    }
    children.extend(groups.values().filter_map(|g| keyed_root(alg, g)));
    merkle_root(alg, &children)
}

/// Everything a principal's trees hold, as plain collections.
#[derive(Default)]
struct Model {
    keys: BTreeMap<Vec<u8>, HashAlg>,
    kt_nonces: BTreeMap<Vec<u8>, HashAlg>,
    at_nonces: BTreeMap<Vec<u8>, HashAlg>,
    pr_nonces: BTreeMap<Vec<u8>, HashAlg>,
    actions: BTreeMap<(i64, Vec<u8>), HashAlg>,
    cr: Option<BTreeMap<HashAlg, Vec<u8>>>,
}

impl Model {
    fn nonces(&mut self, level: NonceLevel) -> &mut BTreeMap<Vec<u8>, HashAlg> {
        match level {
            NonceLevel::Kt => &mut self.kt_nonces,
            NonceLevel::At => &mut self.at_nonces,
            _ => &mut self.pr_nonces,
        }
    }

    /// The root of `component` in family `alg`, from nothing but the
    /// collections.
    fn root(&self, component: Component, alg: HashAlg) -> Option<Vec<u8>> {
        let sorted_leaves = |set: &BTreeMap<Vec<u8>, HashAlg>| -> Vec<Vec<u8>> {
            set.iter().map(|(b, &n)| leaf(alg, b, n)).collect()
        };
        let kr = || {
            let entries: Vec<_> = self
                .keys
                .iter()
                .chain(&self.kt_nonces)
                .map(|(b, &n)| (b.clone(), leaf(alg, b, n)))
                .collect::<BTreeMap<_, _>>()
                .into_iter()
                .collect();
            keyed_root(alg, &entries)
        };
        let ar = || {
            let cells: Vec<_> = kr()
                .into_iter()
                .chain(sorted_leaves(&self.at_nonces))
                .collect();
            merkle_root(alg, &cells)
        };
        let dr = || {
            let czds: Vec<_> = self
                .actions
                .iter()
                .map(|((_, czd), &n)| leaf(alg, czd, n))
                .collect();
            merkle_root(alg, &czds)
        };
        let sr = || {
            let cells: Vec<_> = ar().into_iter().chain(dr()).collect();
            merkle_root(alg, &cells)
        };
        match component {
            Component::Key => kr(),
            Component::Auth => ar(),
            Component::Data => dr(),
            Component::State => sr(),
            Component::Principal => {
                let cells: Vec<_> = sr()
                    .into_iter()
                    .chain(self.cr.as_ref().and_then(|cr| cr.get(&alg).cloned()))
                    .chain(sorted_leaves(&self.pr_nonces))
                    .collect();
                merkle_root(alg, &cells)
            },
        }
    }
}

/// An id's digest in `native`: distinct per (domain, id), and the width
/// of the key algorithm it stands for. Ids, not bytes, are what a failing
/// case shrinks, so a shrunk case never makes two entries equal.
fn digest_of(domain: &[u8], id: u16, native: HashAlg) -> Vec<u8> {
    hash(
        native,
        &[b"state-trees/", domain, &id.to_be_bytes()].concat(),
    )
}

#[derive(Debug, Clone)]
enum Op {
    AddKey(u16, HashAlg),
    RemoveKey(u16),
    AddNonce(NonceLevel, u16, HashAlg),
    RemoveNonce(NonceLevel, u16),
    AddAction(i64, u16, HashAlg),
    SetCr(u16),
    /// Many keys at once, to cross 256 in KT.
    Bulk(u16),
}

fn alg() -> impl Strategy<Value = HashAlg> {
    prop::sample::select(FAMILIES.to_vec())
}

fn level() -> impl Strategy<Value = NonceLevel> {
    prop::sample::select(vec![NonceLevel::Kt, NonceLevel::At, NonceLevel::Pr])
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (any::<u16>(), alg()).prop_map(|(i, a)| Op::AddKey(i, a)),
        2 => any::<u16>().prop_map(Op::RemoveKey),
        3 => (level(), any::<u16>(), alg()).prop_map(|(l, i, a)| Op::AddNonce(l, i, a)),
        2 => (level(), any::<u16>()).prop_map(|(l, i)| Op::RemoveNonce(l, i)),
        3 => (1..40i64, any::<u16>(), alg()).prop_map(|(n, i, a)| Op::AddAction(n, i, a)),
        2 => any::<u16>().prop_map(Op::SetCr),
        1 => (250u16..=300).prop_map(Op::Bulk),
    ]
}

/// Apply `op` to the trees and the model alike; an op that cannot apply
/// (a key already held, nothing to remove) does nothing to either.
async fn apply(
    op: &Op,
    trees: &mut StateTrees,
    store: &MemoryStorage,
    model: &mut Model,
    algs: &[HashAlg],
) {
    match *op {
        Op::AddKey(id, native) => {
            let tmb = digest_of(b"key", id, native);
            if model.keys.insert(tmb.clone(), native).is_none() {
                trees.add_key(store, &tmb, native).await.expect("add key");
            }
        },
        Op::RemoveKey(pick) => {
            if let Some(tmb) = model
                .keys
                .keys()
                .nth(usize::from(pick) % model.keys.len().max(1))
                .cloned()
            {
                model.keys.remove(&tmb);
                trees.remove_key(store, &tmb).await.expect("remove key");
            }
        },
        Op::AddNonce(level, id, native) => {
            let nonce = digest_of(&[b"nonce".as_slice(), &[level as u8]].concat(), id, native);
            if model.nonces(level).insert(nonce.clone(), native).is_none() {
                trees
                    .add_nonce(store, level, &nonce, native)
                    .await
                    .expect("add nonce");
            }
        },
        Op::RemoveNonce(level, pick) => {
            let held = model.nonces(level);
            if let Some(nonce) = held
                .keys()
                .nth(usize::from(pick) % held.len().max(1))
                .cloned()
            {
                held.remove(&nonce);
                trees
                    .remove_nonce(store, level, &nonce)
                    .await
                    .expect("remove nonce");
            }
        },
        Op::AddAction(now, id, native) => {
            let czd = digest_of(b"action", id, native);
            if model.actions.insert((now, czd.clone()), native).is_none() {
                trees
                    .add_action(store, now, &czd, native)
                    .await
                    .expect("add action");
            }
        },
        Op::SetCr(id) => {
            let variants: BTreeMap<HashAlg, Box<[u8]>> = algs
                .iter()
                .map(|&a| (a, digest_of(b"cr", id, a).into_boxed_slice()))
                .collect();
            model.cr = Some(variants.iter().map(|(&a, d)| (a, d.to_vec())).collect());
            let cr = CommitRoot(MultihashDigest::new(variants).expect("a commit root"));
            trees
                .set_commit_root(store, &cr)
                .await
                .expect("set commit root");
        },
        Op::Bulk(count) => {
            if model.keys.len() > 300 {
                return;
            }
            for id in 0..count {
                let tmb = digest_of(b"bulk", id, HashAlg::Sha256);
                if model.keys.insert(tmb.clone(), HashAlg::Sha256).is_none() {
                    trees
                        .add_key(store, &tmb, HashAlg::Sha256)
                        .await
                        .expect("add key");
                }
            }
        },
    }
}

fn check(
    trees: &StateTrees,
    model: &Model,
    algs: &[HashAlg],
    when: &str,
) -> Result<(), TestCaseError> {
    for component in Component::ALL {
        for alg in FAMILIES {
            let expected = algs
                .contains(&alg)
                .then(|| model.root(component, alg))
                .flatten();
            prop_assert_eq!(
                trees.root(component, alg),
                expected,
                "{:?} root under {:?} {}",
                component,
                alg,
                when
            );
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    /// Claim: for any sequence of key, nonce and action changes and any
    /// set of hash families, after every commit-sized step each component's
    /// root equals the SPEC 3.7 root of the collections the changes leave
    /// (staged, after the write, and after reopening the store), and a
    /// family not in the set has no root.
    ///
    /// Turns red if: an order, promotion, collapse or conversion differs
    /// from SPEC 3.7; a split past 256 differs from the next-byte rule; a
    /// removal leaves a stale digest; a change to a lower component does
    /// not reach the roots above it; or a write is not what a reopen reads.
    /// Property test; the unit-level counterpart is the pinned roots in
    /// `state_trees_pinned_roots.rs`.
    #[test]
    fn roots_equal_the_spec_reference_after_every_step(
        algs in prop::sample::subsequence(FAMILIES.to_vec(), 1..=3),
        steps in prop::collection::vec(prop::collection::vec(op(), 1..5), 1..9),
    ) {
        block_on(async {
            let mut store = MemoryStorage::new();
            let mut trees = StateTrees::open(&store, &algs).await.expect("open");
            let mut model = Model::default();
            check(&trees, &model, &algs, "of an empty principal")?;
            for (i, step) in steps.iter().enumerate() {
                for op in step {
                    apply(op, &mut trees, &store, &mut model, &algs).await;
                }
                check(&trees, &model, &algs, &format!("staged at step {i}"))?;
                trees.write(&mut store).await.expect("write");
                check(&trees, &model, &algs, &format!("written at step {i}"))?;
            }
            let reopened = StateTrees::open(&store, &algs).await.expect("reopen");
            check(&reopened, &model, &algs, "after a reopen")
        })?;
    }
}
