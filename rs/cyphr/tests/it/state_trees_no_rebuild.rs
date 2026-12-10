//! A change does not rebuild the state trees.
//!
//! The trees are a cache of the chain kept beside the log, and their point
//! is that a commit touches a path of records, not the whole tree. These
//! tests count the keyed records a store is asked for, so the cost is a
//! number and no timing is involved.

use cyphr::{CommitRoot, Component, HashAlg, MultihashDigest, StateTrees};
use futures::executor::block_on;
use proptest::prelude::*;

use crate::state_trees_support::Recording;

const FAMILIES: [HashAlg; 2] = [HashAlg::Sha256, HashAlg::Sha512];

/// A distinct 32-byte thumbprint per index, spread over the key space.
fn tmb(i: u32) -> Vec<u8> {
    use coz::digest::Digest;
    coz::sha2::Sha256::digest(i.to_be_bytes()).to_vec()
}

/// A store holding a principal of `keys` keys and a Commit Root, and
/// nothing else, as a restart finds it.
async fn stored_principal(keys: u32) -> Recording {
    let mut store = Recording::default();
    let mut trees = StateTrees::open(&mut store, &FAMILIES).await.expect("open");
    for i in 0..keys {
        trees
            .add_key(&mut store, &tmb(i), HashAlg::Sha256)
            .await
            .expect("add key");
        if i % 100 == 99 {
            crate::state_trees_support::write(&mut trees, &mut store).await;
        }
    }
    let cr = CommitRoot(
        MultihashDigest::new(
            FAMILIES
                .iter()
                .map(|&a| (a, vec![7u8; a.digest_size()].into_boxed_slice()))
                .collect(),
        )
        .expect("a commit root"),
    );
    trees
        .set_commit_root(&mut store, &cr)
        .await
        .expect("set cr");
    crate::state_trees_support::write(&mut trees, &mut store).await;
    store
}

/// What opening the store reads, and what one more key then reads and
/// writes: `(open reads, open writes, change reads + writes)`.
async fn cost_of_one_key_after_load(keys: u32) -> (u64, u64, u64) {
    let mut store = stored_principal(keys).await;
    store.reset_counts();
    let mut trees = StateTrees::open(&mut store, &FAMILIES)
        .await
        .expect("reopen");
    let opened = store.seen();
    store.reset_counts();
    trees
        .add_key(&mut store, &tmb(u32::MAX), HashAlg::Sha256)
        .await
        .expect("add key");
    crate::state_trees_support::write(&mut trees, &mut store).await;
    let changed = store.seen();
    (
        opened.reads,
        opened.puts + opened.deletes,
        changed.reads + changed.puts + changed.deletes,
    )
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 8, ..ProptestConfig::default() })]

    /// Claim: after a load, opening the trees reads one keyed record per
    /// component and writes none, and a commit that changes one key reads
    /// and writes a number of keyed records that does not grow with the
    /// number of keys: the same for any key count that fits one node (to
    /// 256), and at most twice that for any count past it, where the Key
    /// Tree gains one level. A rebuild would read and write a record per
    /// key, thousands at the larger counts.
    ///
    /// Turns red if: a component is built from scratch on open or on a
    /// change; a change reads or rewrites the nodes it does not lie on;
    /// or opening reads more than each component's root record.
    /// Property test over a counting store.
    #[test]
    fn a_change_after_load_costs_the_path_not_the_tree(
        small in 2u32..=250,
        large in 257u32..=1500,
    ) {
        let (baseline, small, large) = block_on(async {
            (
                cost_of_one_key_after_load(10).await,
                cost_of_one_key_after_load(small).await,
                cost_of_one_key_after_load(large).await,
            )
        });
        let components = Component::ALL.len() as u64;
        for (reads, writes, _) in [baseline, small, large] {
            prop_assert_eq!(reads, components, "opening reads a record per component");
            prop_assert_eq!(writes, 0, "opening writes nothing");
        }
        prop_assert!(baseline.2 > 0, "positive control: a change touches records");
        prop_assert_eq!(small.2, baseline.2, "within one node the cost is the same at any size");
        prop_assert!(
            large.2 <= 2 * baseline.2,
            "past one node the cost is {} against {} for ten keys",
            large.2,
            baseline.2
        );
    }
}

/// Digests the core computes while one key is deleted from a principal of
/// `keys` keys that is the tip of its store.
async fn hashes_of_one_commit(keys: usize) -> u64 {
    use crate::inclusion_support::{Spec, delete_key, world};
    let mut w = world(Spec {
        keys,
        kt_nonces: 0,
        at_nonces: 0,
        pr_nonces: 0,
        data: false,
    })
    .await;
    let before = cyphr::probe::hashes();
    delete_key(&mut w, 0, keys - 1, crate::inclusion_support::T + 1000).await;
    cyphr::probe::hashes() - before
}

/// Claim: a commit on the tip reads its roots from the stored trees and the
/// batches it staged, so the hashing it does follows the path it changes and
/// not the number of keys the principal holds. The store-record count above
/// cannot see a whole-state fold, which reads nothing from the store: this
/// counts the digests computed.
///
/// Turns red if: the commit path folds every entry of a component to find a
/// root (each key then costs a conversion hash in each foreign family, and
/// the count grows with the key count).
#[test]
fn a_commit_on_the_tip_hashes_the_path_not_the_state() {
    let (small, large) = block_on(async {
        (
            hashes_of_one_commit(10).await,
            hashes_of_one_commit(300).await,
        )
    });
    assert!(small > 0, "positive control: a commit hashes");
    assert!(
        large <= small + 64,
        "hashes for one commit: {small} with 10 keys, {large} with 300"
    );
}

/// Claim: an action held after the last commit reaches the stored Data
/// Tree when it is held, so a load that follows finds the stored trees
/// equal to the state's and rebuilds none. Scenario: a principal with data
/// holds two more actions between commits; a copy of its store (the load
/// that follows a restart) attaches its trees.
///
/// Turns red if: a held action is only in memory, so the load finds the
/// stored Data Tree behind the state and replaces it wholesale.
#[test]
fn a_load_after_held_actions_rebuilds_nothing() {
    use crate::inclusion_support::{Spec, hold_action, world};
    block_on(async {
        let mut w = world(Spec {
            keys: 3,
            kt_nonces: 0,
            at_nonces: 0,
            pr_nonces: 0,
            data: true,
        })
        .await;
        hold_action(&mut w, crate::inclusion_support::T + 5_000, "one").await;
        hold_action(&mut w, crate::inclusion_support::T + 5_001, "two").await;
        let mut loaded = w.p.fork().await.expect("a copy of the store");
        let before = cyphr::probe::rebuilds();
        loaded.attach_trees().await.expect("attach");
        assert_eq!(
            cyphr::probe::rebuilds(),
            before,
            "the load rebuilt a tree the held actions had left behind"
        );
        assert!(
            loaded
                .trees()
                .root(Component::Data, HashAlg::Sha256)
                .is_some(),
            "positive control: the Data Tree holds the actions"
        );
    });
}
