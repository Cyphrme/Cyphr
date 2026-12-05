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
//! Every component is exercised past 256. The keys are the ones the owner
//! type documents (SPEC 3.7: lexical unless an order is defined): a digest
//! for KT (then a class byte, `0` thumbprint and `1` nonce); a role byte, then nonces after `0x02`,
//! for AT and PT; the role byte for ST; `now` (sign bit flipped, big-endian) then the czd for DT.
//! The reference states them again here, and shares nothing with the owner.
//!
//! ST's DR cell is the snapshot a `ds/create` signed, which no change to DT
//! moves (SPEC 4.8.2), so the model keeps it apart from DT's own root.

mod state_trees_support;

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

/// A key and the leaf digest under it.
type Entry = (Vec<u8>, Vec<u8>);

/// The root of entries sorted by key, each `(key, leaf digest)`.
fn keyed_root(alg: HashAlg, entries: &[Entry]) -> Option<Vec<u8>> {
    if entries.len() <= 256 {
        let leaves: Vec<_> = entries.iter().map(|(_, l)| l.clone()).collect();
        return merkle_root(alg, &leaves);
    }
    let keys: Vec<&Vec<u8>> = entries.iter().map(|(k, _)| k).collect();
    let depth = common_prefix(&keys);
    let mut children: Vec<Vec<u8>> = Vec::new();
    let mut groups: BTreeMap<u8, Vec<Entry>> = BTreeMap::new();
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
    /// The DR a `ds/create` signed: ST's cell 1.
    snapshot: Option<BTreeMap<HashAlg, Vec<u8>>>,
}

/// A role key, or a nonce key after the roles.
fn nonce_key(nonce: &[u8]) -> Vec<u8> {
    [&[2u8][..], nonce].concat()
}

/// `now` ordered as bytes: big-endian with the sign bit flipped.
fn action_key(now: i64, czd: &[u8]) -> Vec<u8> {
    [&((now as u64) ^ (1 << 63)).to_be_bytes()[..], czd].concat()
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
        let nonces = |set: &BTreeMap<Vec<u8>, HashAlg>| -> Vec<Entry> {
            set.iter()
                .map(|(b, &n)| (nonce_key(b), leaf(alg, b, n)))
                .collect()
        };
        let sorted = |entries: Vec<Entry>| -> Vec<Entry> {
            entries
                .into_iter()
                .collect::<BTreeMap<_, _>>()
                .into_iter()
                .collect()
        };
        let kr = || {
            // A thumbprint and a nonce of one value are two members.
            let entries = self
                .keys
                .iter()
                .map(|(b, &n)| ([b.as_slice(), &[0]].concat(), leaf(alg, b, n)))
                .chain(
                    self.kt_nonces
                        .iter()
                        .map(|(b, &n)| ([b.as_slice(), &[1]].concat(), leaf(alg, b, n))),
                )
                .collect();
            keyed_root(alg, &sorted(entries))
        };
        let ar = || {
            let mut entries: Vec<_> = kr().into_iter().map(|kr| (vec![0u8], kr)).collect();
            entries.extend(nonces(&self.at_nonces));
            keyed_root(alg, &sorted(entries))
        };
        let dr = || {
            let entries = self
                .actions
                .iter()
                .map(|((now, czd), &n)| (action_key(*now, czd), leaf(alg, czd, n)))
                .collect();
            keyed_root(alg, &sorted(entries))
        };
        let sr = || {
            let mut entries: Vec<_> = ar().into_iter().map(|ar| (vec![0u8], ar)).collect();
            entries.extend(
                self.snapshot
                    .as_ref()
                    .and_then(|s| s.get(&alg))
                    .map(|dr| (vec![1u8], dr.clone())),
            );
            keyed_root(alg, &sorted(entries))
        };
        match component {
            Component::Key => kr(),
            Component::Auth => ar(),
            Component::Data => dr(),
            Component::State => sr(),
            Component::Principal => {
                let mut entries: Vec<_> = sr().into_iter().map(|sr| (vec![0u8], sr)).collect();
                entries.extend(
                    self.cr
                        .as_ref()
                        .and_then(|cr| cr.get(&alg))
                        .map(|cr| (vec![1u8], cr.clone())),
                );
                entries.extend(nonces(&self.pr_nonces));
                keyed_root(alg, &sorted(entries))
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
    /// The DR a `ds/create` signs: DT's root now.
    SetDr,
    /// Many keys at once, to cross 256 in KT.
    Bulk(u16),
    /// Many entries at once in AT, PT or DT, to cross 256 there.
    BulkIn(Bulk, u16),
}

#[derive(Debug, Clone, Copy)]
enum Bulk {
    AtNonces,
    PrNonces,
    Actions,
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
        2 => Just(Op::SetDr),
        1 => (250u16..=300).prop_map(Op::Bulk),
        3 => (
            prop::sample::select(vec![Bulk::AtNonces, Bulk::PrNonces, Bulk::Actions]),
            250u16..=300,
        )
            .prop_map(|(b, n)| Op::BulkIn(b, n)),
    ]
}

/// Apply `op` to the trees and the model alike; an op that cannot apply
/// (a key already held, nothing to remove) does nothing to either.
async fn apply(
    op: &Op,
    trees: &mut StateTrees,
    store: &mut MemoryStorage,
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
        Op::SetDr => {
            let dr: BTreeMap<HashAlg, Vec<u8>> = algs
                .iter()
                .filter_map(|&a| model.root(Component::Data, a).map(|d| (a, d)))
                .collect();
            let variants: BTreeMap<HashAlg, Box<[u8]>> = dr
                .iter()
                .map(|(&a, d)| (a, d.clone().into_boxed_slice()))
                .collect();
            let signed = MultihashDigest::new(variants).ok().map(cyphr::DataRoot);
            model.snapshot = signed.as_ref().map(|_| dr);
            trees
                .set_data_root(store, signed.as_ref())
                .await
                .expect("set data root");
        },
        Op::BulkIn(kind, count) => {
            for id in 0..count {
                match kind {
                    Bulk::AtNonces | Bulk::PrNonces => {
                        let level = if matches!(kind, Bulk::AtNonces) {
                            NonceLevel::At
                        } else {
                            NonceLevel::Pr
                        };
                        let nonce = digest_of(b"bulk-nonce", id, HashAlg::Sha256);
                        if model
                            .nonces(level)
                            .insert(nonce.clone(), HashAlg::Sha256)
                            .is_none()
                        {
                            trees
                                .add_nonce(store, level, &nonce, HashAlg::Sha256)
                                .await
                                .expect("add nonce");
                        }
                    },
                    Bulk::Actions => {
                        let czd = digest_of(b"bulk-action", id, HashAlg::Sha256);
                        let now = i64::from(id % 7) + 1;
                        if model
                            .actions
                            .insert((now, czd.clone()), HashAlg::Sha256)
                            .is_none()
                        {
                            trees
                                .add_action(store, now, &czd, HashAlg::Sha256)
                                .await
                                .expect("add action");
                        }
                    },
                }
            }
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
    #![proptest_config(ProptestConfig { cases: 40, ..ProptestConfig::default() })]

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
            let mut trees = StateTrees::open(&mut store, &algs).await.expect("open");
            let mut model = Model::default();
            check(&trees, &model, &algs, "of an empty principal")?;
            for (i, step) in steps.iter().enumerate() {
                for op in step {
                    apply(op, &mut trees, &mut store, &mut model, &algs).await;
                }
                check(&trees, &model, &algs, &format!("staged at step {i}"))?;
                state_trees_support::write(&mut trees, &mut store).await;
                check(&trees, &model, &algs, &format!("written at step {i}"))?;
            }
            let reopened = StateTrees::open(&mut store, &algs).await.expect("reopen");
            check(&reopened, &model, &algs, "after a reopen")
        })?;
    }
}
