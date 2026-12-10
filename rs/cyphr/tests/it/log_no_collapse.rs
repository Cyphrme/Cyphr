//! The no-collapse rule of the commit log (SPEC 3.7 step 3: "collapse if all
//! children are of equal value"). A node whose children are all equal is
//! equal to its child, so a proof step through one proves nothing about
//! depth. `commit_root::verify_inclusion` and the three folds of
//! `commit_root::verify_consistency` (the climb from the boundary hash, the
//! bag over `new_peaks`, the bag over the old peaks) must refuse such a node.
//!
//! The rule changes no root and refuses no honest proof, so each test pairs
//! a refusal with the honest control that keeps an over-refusing
//! implementation from passing: the controls are green before and after, the
//! refusals are red until the rule exists.
//!
//! Tests reach a verdict only through the real verifiers, over trees the
//! real `CommitTrees` engine built; the model digests are checked against the
//! engine's own root before any forgery is built from them.

use std::collections::BTreeMap;

use cyphr::commit_root::{CommitTrees, MaltHasher, hash_alg_to_u64};
use cyphr::eml::{ConsistencyProof, Hasher as _, InclusionProof, MemoryStorage, ProofStep};
use cyphr::{HashAlg, verify_consistency, verify_inclusion};

const ALG: HashAlg = HashAlg::Sha256;

fn alg_id() -> u64 {
    hash_alg_to_u64(ALG)
}

fn hasher() -> MaltHasher {
    MaltHasher::new(ALG)
}

/// `n` distinct leaf digests, none equal to any interior node.
fn digests(n: u64) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| hasher().hash(format!("leaf {i}").as_bytes()))
        .collect()
}

fn leaf_data(digest: &[u8]) -> Vec<u8> {
    let m: BTreeMap<u64, Vec<u8>> = BTreeMap::from([(alg_id(), digest.to_vec())]);
    serde_json::to_vec(&m).expect("leaf json")
}

/// A real log over exactly these leaf digests.
async fn log_of(leaves: &[Vec<u8>]) -> CommitTrees<MemoryStorage> {
    let mut t = CommitTrees::open(MemoryStorage::new()).await.expect("open");
    t.add_algorithm(alg_id(), Box::new(hasher()))
        .await
        .expect("register");
    for d in leaves {
        t.append(&leaf_data(d)).await.expect("append");
    }
    t
}

/// What one step gives when `v` stands at its `position` among `siblings`,
/// with the library's collapse of equal children.
fn climb(step: &ProofStep, v: &[u8]) -> Vec<u8> {
    let mut children: Vec<&[u8]> = step.siblings.iter().map(Vec::as_slice).collect();
    children.insert(step.position, v);
    if children.iter().all(|c| *c == children[0]) {
        return v.to_vec();
    }
    hasher().node(&children)
}

/// The values a path climbs through: `out[k]` is what step `k` is applied to.
fn climbed(start: &[u8], steps: &[ProofStep]) -> Vec<Vec<u8>> {
    let mut out = vec![start.to_vec()];
    for s in steps {
        let next = climb(s, out.last().expect("nonempty"));
        out.push(next);
    }
    out
}

/// A step whose only sibling is the value it climbs from.
fn self_step(position: usize, v: &[u8]) -> ProofStep {
    ProofStep {
        position,
        siblings: vec![v.to_vec()],
    }
}

/// Every proof got by putting `count` self-sibling steps into `steps`, at
/// every choice of insertion points and of `position` for each.
fn paddings(start: &[u8], steps: &[ProofStep], count: usize) -> Vec<Vec<ProofStep>> {
    let mut out = vec![steps.to_vec()];
    for _ in 0..count {
        let mut next = Vec::new();
        for base in &out {
            let values = climbed(start, base);
            for (at, value) in values.iter().enumerate() {
                for position in [0, 1] {
                    let mut p = base.clone();
                    p.insert(at, self_step(position, value));
                    next.push(p);
                }
            }
        }
        out = next;
    }
    out
}

fn proof(steps: Vec<ProofStep>) -> InclusionProof {
    InclusionProof { path: steps }
}

// ---------------------------------------------------------------------------
// Controls: the rule must not touch an honest proof.
// ---------------------------------------------------------------------------

/// Control. Every honest inclusion proof, in every log of 1 to 17 leaves
/// (sizes of up to five peaks, so every shape of bag), verifies at its true
/// size and index. A refold that is left-recursive, where the library bags
/// right-recursively, fails here at three or more peaks.
#[tokio::test]
async fn honest_inclusion_proofs_still_verify() {
    for size in 1..=17u64 {
        let leaves = digests(size);
        let t = log_of(&leaves).await;
        let root = t.member_root(alg_id()).expect("root");
        for i in 0..size {
            let p = t.inclusion_proof(alg_id(), i).await.expect("proof");
            assert!(
                verify_inclusion(&hasher(), &leaves[i as usize], i, size, &p, &root),
                "honest proof refused: leaf {i} of {size}"
            );
        }
    }
}

/// Control, more than one hash family. A family that begins after commit 0
/// has a run of null leaves below it, so its honest paths carry null
/// siblings, and the null subtrees collapse as the spec says. The rule
/// refuses an equal-children node on a path, and the value a path climbs is
/// never null, so no honest path is refused; this keeps an implementation
/// that exempts nothing from refusing them.
#[tokio::test]
async fn honest_proofs_of_a_late_family_still_verify() {
    let sha512 = hash_alg_to_u64(HashAlg::Sha512);
    for late in 1..=6u64 {
        for size in (late + 1)..=(late + 9) {
            let leaves = digests(size);
            let mut t = CommitTrees::open(MemoryStorage::new()).await.expect("open");
            t.add_algorithm(alg_id(), Box::new(hasher()))
                .await
                .expect("register");
            let h512 = MaltHasher::new(HashAlg::Sha512);
            let late_leaf = |i: u64| -> Vec<u8> {
                let mut m = BTreeMap::new();
                m.insert(alg_id(), leaves[i as usize].clone());
                if i >= late {
                    m.insert(sha512, h512.hash(format!("512 leaf {i}").as_bytes()));
                }
                serde_json::to_vec(&m).expect("leaf json")
            };
            for i in 0..size {
                if i == late {
                    t.add_algorithm(sha512, Box::new(h512.clone()))
                        .await
                        .expect("register late family");
                }
                t.append(&late_leaf(i)).await.expect("append");
            }
            let root = t.member_root(sha512).expect("root");
            for i in late..size {
                let p = t.inclusion_proof(sha512, i).await.expect("proof");
                let leaf = h512.hash(format!("512 leaf {i}").as_bytes());
                assert!(
                    verify_inclusion(&h512, &leaf, i, size, &p, &root),
                    "honest proof refused in the late family: leaf {i} of {size}, begun at {late}"
                );
            }
            for old in (late + 1)..size {
                let c = t.consistency_proof(sha512, old).await.expect("consistency");
                let old_root = t.member_root_at(sha512, old).await.expect("old root");
                assert!(
                    verify_consistency(&h512, old, size, &c, &old_root, &root),
                    "honest consistency refused in the late family: {old} to {size}, begun at \
                     {late}"
                );
            }
        }
    }
}

/// Control, a family retired and then resumed. Its leaves are null from
/// `retired` to `resumed`. A principal root carries a family only while it
/// is active, so an old root a certificate can pin has the family's last
/// leaf present; consistency is checked from those old sizes only. From an
/// old size inside the gap the old root's last leaf is null and its peaks
/// can be equal null digests, which the rule refuses; no principal root pins
/// such a root. Every inclusion proof of a present leaf is checked. The
/// engine cannot build a proof that opens a null subtree in the middle of a
/// log (it stores none), so those cases are skipped and the count of proofs
/// built and checked is asserted instead.
#[tokio::test]
async fn honest_proofs_of_a_retired_then_resumed_family_still_verify() {
    let sha512 = hash_alg_to_u64(HashAlg::Sha512);
    let h512 = MaltHasher::new(HashAlg::Sha512);
    let present = |i: u64, retired: u64, resumed: u64| i < retired || i >= resumed;
    let (mut inclusions, mut consistencies) = (0usize, 0usize);
    for retired in 1..=4u64 {
        for resumed in (retired + 1)..=(retired + 6) {
            for size in (resumed + 1)..=(resumed + 5) {
                let leaves = digests(size);
                let mut t = CommitTrees::open(MemoryStorage::new()).await.expect("open");
                t.add_algorithm(alg_id(), Box::new(hasher()))
                    .await
                    .expect("register");
                t.add_algorithm(sha512, Box::new(h512.clone()))
                    .await
                    .expect("register");
                let digest512 = |i: u64| h512.hash(format!("512 leaf {i}").as_bytes());
                for i in 0..size {
                    let mut m = BTreeMap::new();
                    m.insert(alg_id(), leaves[i as usize].clone());
                    if present(i, retired, resumed) {
                        m.insert(sha512, digest512(i));
                    }
                    t.append(&serde_json::to_vec(&m).expect("leaf json"))
                        .await
                        .expect("append");
                }
                let root = t.member_root(sha512).expect("root");
                for i in (0..size).filter(|&i| present(i, retired, resumed)) {
                    let Ok(p) = t.inclusion_proof(sha512, i).await else {
                        continue;
                    };
                    inclusions += 1;
                    assert!(
                        verify_inclusion(&h512, &digest512(i), i, size, &p, &root),
                        "inclusion refused: leaf {i} of {size}, retired {retired}, resumed \
                         {resumed}"
                    );
                }
                for old in (1..size).filter(|&old| present(old - 1, retired, resumed)) {
                    let (Ok(c), Ok(old_root)) = (
                        t.consistency_proof(sha512, old).await,
                        t.member_root_at(sha512, old).await,
                    ) else {
                        continue;
                    };
                    consistencies += 1;
                    assert!(
                        verify_consistency(&h512, old, size, &c, &old_root, &root),
                        "consistency refused: {old} to {size}, retired {retired}, resumed \
                         {resumed}"
                    );
                }
            }
        }
    }
    assert!(
        inclusions > 0 && consistencies > 0,
        "setup: {inclusions} inclusion and {consistencies} consistency proofs were built"
    );
}

/// Control. Every honest consistency proof, between every pair of sizes up
/// to 17, verifies.
#[tokio::test]
async fn honest_consistency_proofs_still_verify() {
    for new in 2..=17u64 {
        let leaves = digests(new);
        let t = log_of(&leaves).await;
        let new_root = t.member_root(alg_id()).expect("root");
        for old in 1..new {
            let c = t.consistency_proof(alg_id(), old).await.expect("proof");
            let old_root = t.member_root_at(alg_id(), old).await.expect("old root");
            assert!(
                verify_consistency(&hasher(), old, new, &c, &old_root, &new_root),
                "honest consistency refused: {old} to {new}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Fold 1: verify_inclusion.
// ---------------------------------------------------------------------------

/// A path that has a self-sibling step in it is refused, whatever size and
/// index it is offered for. Metamorphic: take each honest proof of a log of
/// 1 to 9 leaves, put one self-sibling step into it at every depth and at
/// either position, and offer the result at every claimed size up to twice
/// the true one and every index. With the rule reverted, a padded step lets
/// a leaf pass at a depth it does not have, so the accepted set is not empty
/// (it holds, for example, leaf 0 of a log claimed to have 8 leaves, for a
/// log of 4).
#[tokio::test]
async fn a_self_sibling_step_is_never_accepted() {
    let mut accepted = Vec::new();
    for size in 1..=9u64 {
        let leaves = digests(size);
        let t = log_of(&leaves).await;
        let root = t.member_root(alg_id()).expect("root");
        for i in 0..size {
            let honest = t.inclusion_proof(alg_id(), i).await.expect("proof");
            for padded in paddings(&leaves[i as usize], &honest.path, 1) {
                for claimed in 1..=(2 * size + 2) {
                    for index in 0..claimed {
                        if verify_inclusion(
                            &hasher(),
                            &leaves[i as usize],
                            index,
                            claimed,
                            &proof(padded.clone()),
                            &root,
                        ) {
                            accepted.push((size, i, claimed, index, padded.len()));
                        }
                    }
                }
            }
        }
    }
    assert!(
        accepted.is_empty(),
        "{} padded paths accepted, as (true size, true index, claimed size, claimed index, \
         steps), first ten: {:?}",
        accepted.len(),
        &accepted[..accepted.len().min(10)]
    );
}

/// The reproduced case of a lying size (`hacker-p11-collapse.log`): true 4,
/// claimed 8, with genuine commits 0 and 3 opened as leaves 0 and 7 through a
/// self-sibling step each.
#[tokio::test]
async fn four_leaves_cannot_pass_for_eight() {
    let leaves = digests(4);
    let t = log_of(&leaves).await;
    let root = t.member_root(alg_id()).expect("root");
    let (x, y) = (
        hasher().node(&[&leaves[0], &leaves[1]]),
        hasher().node(&[&leaves[2], &leaves[3]]),
    );
    let step = |position: usize, s: &[u8]| ProofStep {
        position,
        siblings: vec![s.to_vec()],
    };
    // Control: the same leaves at their true size and index.
    let honest0 = proof(vec![step(0, &leaves[1]), step(0, &y)]);
    assert!(
        verify_inclusion(&hasher(), &leaves[0], 0, 4, &honest0, &root),
        "control: leaf 0 of 4"
    );
    let at0 = proof(vec![step(0, &leaves[0]), step(0, &leaves[1]), step(0, &y)]);
    let at7 = proof(vec![step(1, &leaves[3]), step(1, &leaves[2]), step(1, &x)]);
    assert!(
        !verify_inclusion(&hasher(), &leaves[0], 0, 8, &at0, &root),
        "genuine commit 0 accepted as leaf 0 of 8, a log of 4"
    );
    assert!(
        !verify_inclusion(&hasher(), &leaves[3], 7, 8, &at7, &root),
        "genuine commit 3 accepted as leaf 7 of 8, a log of 4"
    );
}

/// Two self-sibling steps are no better than one: depth cannot be bought
/// by any number of them.
#[tokio::test]
async fn two_self_sibling_steps_are_refused_too() {
    let mut accepted = Vec::new();
    for size in 1..=5u64 {
        let leaves = digests(size);
        let t = log_of(&leaves).await;
        let root = t.member_root(alg_id()).expect("root");
        for i in 0..size {
            let honest = t.inclusion_proof(alg_id(), i).await.expect("proof");
            for padded in paddings(&leaves[i as usize], &honest.path, 2) {
                for claimed in 1..=(4 * size) {
                    for index in 0..claimed {
                        if verify_inclusion(
                            &hasher(),
                            &leaves[i as usize],
                            index,
                            claimed,
                            &proof(padded.clone()),
                            &root,
                        ) {
                            accepted.push((size, i, claimed, index));
                        }
                    }
                }
            }
        }
    }
    assert!(
        accepted.is_empty(),
        "{} double-padded paths accepted, first ten: {:?}",
        accepted.len(),
        &accepted[..accepted.len().min(10)]
    );
}

// ---------------------------------------------------------------------------
// Folds 2 to 4: verify_consistency.
// ---------------------------------------------------------------------------

/// Fold 2, the climb from the boundary hash: a consistency proof whose
/// `peak_path` has a self-sibling step in it is refused, at every claimed
/// pair of sizes. Built from each honest proof of a log of 2 to 9 leaves.
#[tokio::test]
async fn a_self_sibling_step_in_the_consistency_climb_is_refused() {
    let mut accepted = Vec::new();
    for new in 2..=9u64 {
        let leaves = digests(new);
        let t = log_of(&leaves).await;
        let new_root = t.member_root(alg_id()).expect("root");
        for old in 1..new {
            let honest = t.consistency_proof(alg_id(), old).await.expect("proof");
            let old_root = t.member_root_at(alg_id(), old).await.expect("old root");
            for padded in paddings(&honest.boundary_hash, &honest.peak_path, 1) {
                let forged = ConsistencyProof {
                    peak_path: padded,
                    ..honest.clone()
                };
                for claimed_new in 2..=(2 * new + 2) {
                    for claimed_old in 1..claimed_new {
                        if verify_consistency(
                            &hasher(),
                            claimed_old,
                            claimed_new,
                            &forged,
                            &old_root,
                            &new_root,
                        ) {
                            accepted.push((old, new, claimed_old, claimed_new));
                        }
                    }
                }
            }
        }
    }
    assert!(
        accepted.is_empty(),
        "{} padded climbs accepted, as (true old, true new, claimed old, claimed new), first ten: \
         {:?}",
        accepted.len(),
        &accepted[..accepted.len().min(10)]
    );
}

/// Fold 3, the bag over `new_peaks` (the refuter's case B): a log of 3 whose
/// honest peaks are `[R2, leaf 2]`, offered with `new_peaks = [R3, R3]`.
/// Their bag collapses to `R3`, the true root, and the climb is the honest
/// step from the size-2 root, so the size-2 root is "proved" to be the root
/// of the first leaf alone: a wrong `from`.
#[tokio::test]
async fn equal_new_peaks_do_not_prove_a_wrong_from() {
    let leaves = digests(3);
    let t = log_of(&leaves).await;
    let r2 = hasher().node(&[&leaves[0], &leaves[1]]);
    let r3 = hasher().node(&[&r2, &leaves[2]]);
    assert_eq!(
        t.member_root(alg_id()).expect("root"),
        r3,
        "the model of 3 leaves is the engine's"
    );
    // Controls: the two honest extensions into this root.
    for old in [1u64, 2] {
        let c = t.consistency_proof(alg_id(), old).await.expect("proof");
        let old_root = t.member_root_at(alg_id(), old).await.expect("old root");
        assert!(
            verify_consistency(&hasher(), old, 3, &c, &old_root, &r3),
            "control: honest {old} to 3"
        );
    }
    let forged = ConsistencyProof {
        boundary_hash: r2.clone(),
        peak_path: vec![ProofStep {
            position: 0,
            siblings: vec![leaves[2].clone()],
        }],
        new_peaks: vec![r3.clone(), r3.clone()],
        split_index: 0,
    };
    assert!(
        !verify_consistency(&hasher(), 1, 3, &forged, &r2, &r3),
        "the size-2 root accepted as the root of a log of 1, in a log of 3"
    );
}

/// Fold 3 as the rule itself, on a log whose own tree has the equal
/// children (a leaf digest equal to an interior digest, which a hash does
/// not give and a model can state): leaves `[a, b, m(a, b)]` have peaks
/// `[m(a, b), leaf 2]`, equal, so the bag over `new_peaks` of the honest
/// proof from size 2 folds an equal-children node. Refused; accepted with
/// the rule reverted. Only this fold is at issue: the old side is one peak
/// and the climb is empty.
#[tokio::test]
async fn equal_new_peaks_in_the_honest_bag_are_refused() {
    let mut leaves = digests(2);
    leaves.push(hasher().node(&[&leaves[0], &leaves[1]]));
    let t = log_of(&leaves).await;
    let new_root = t.member_root(alg_id()).expect("root");
    let c = t.consistency_proof(alg_id(), 2).await.expect("proof");
    let old_root = t.member_root_at(alg_id(), 2).await.expect("old root");
    assert_eq!(
        c.new_peaks[0], c.new_peaks[1],
        "setup: the two new peaks are equal"
    );
    assert!(
        !verify_consistency(&hasher(), 2, 3, &c, &old_root, &new_root),
        "fold 3: a bag over two equal new peaks accepted"
    );
}

/// Fold 4 as the rule itself, the same way: leaves `[a, b, m(a, b), d]`,
/// whose size-3 prefix has the equal peaks `[m(a, b), leaf 2]`. The honest
/// proof from size 3 to 4 gathers them as its old peaks, so the bag over the
/// old peaks folds an equal-children node. Its climb and its one new peak
/// have none.
#[tokio::test]
async fn equal_old_peaks_in_the_honest_bag_are_refused() {
    let mut leaves = digests(2);
    leaves.push(hasher().node(&[&leaves[0], &leaves[1]]));
    leaves.push(hasher().hash(b"leaf 3"));
    let t = log_of(&leaves).await;
    let new_root = t.member_root(alg_id()).expect("root");
    let c = t.consistency_proof(alg_id(), 3).await.expect("proof");
    let old_root = t.member_root_at(alg_id(), 3).await.expect("old root");
    assert_eq!(
        c.new_peaks.len(),
        1,
        "setup: one new peak, so no equal pair there"
    );
    assert!(
        !verify_consistency(&hasher(), 3, 4, &c, &old_root, &new_root),
        "fold 4: a bag over two equal old peaks accepted"
    );
}
