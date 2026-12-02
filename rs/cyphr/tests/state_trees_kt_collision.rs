//! A KT nonce and a thumbprint of the same bytes are two members of KT.
//!
//! KT holds thumbprints and nonces among each other, sorted by digest
//! (SPEC 3.7), so one value can be both. Removing one leaves the other.

mod state_trees_support;

use cyphr::eml::MemoryStorage;
use cyphr::nonce::NonceLevel;
use cyphr::{Component, HashAlg, StateTrees};
use futures::executor::block_on;

const SHA256: HashAlg = HashAlg::Sha256;

/// Claim: a thumbprint and a KT nonce with equal bytes are held apart: the
/// root with both is the root of the two equal leaves (collapsed to the
/// value), deleting the key leaves the nonce, and deleting the nonce leaves
/// the key.
///
/// Turns red if: the two share a record, so a removal of one takes the
/// other with it. Integration test over the owner type.
#[test]
fn a_kt_nonce_equal_to_a_thumbprint_is_a_member_of_its_own() {
    block_on(async {
        let value = [0x5a; 32];
        let mut store = MemoryStorage::new();
        let mut trees = StateTrees::open(&mut store, &[SHA256]).await.expect("open");
        trees
            .add_key(&mut store, &value, SHA256)
            .await
            .expect("key");
        trees
            .add_nonce(&mut store, NonceLevel::Kt, &value, SHA256)
            .await
            .expect("nonce");
        state_trees_support::write(&mut trees, &mut store).await;
        assert_eq!(trees.root(Component::Key, SHA256), Some(value.to_vec()));

        trees
            .remove_key(&mut store, &value)
            .await
            .expect("remove key");
        state_trees_support::write(&mut trees, &mut store).await;
        assert_eq!(
            trees.root(Component::Key, SHA256),
            Some(value.to_vec()),
            "the nonce survives the key's deletion"
        );

        trees
            .add_key(&mut store, &value, SHA256)
            .await
            .expect("key again");
        trees
            .remove_nonce(&mut store, NonceLevel::Kt, &value)
            .await
            .expect("remove nonce");
        state_trees_support::write(&mut trees, &mut store).await;
        assert_eq!(
            trees.root(Component::Key, SHA256),
            Some(value.to_vec()),
            "the key survives the nonce's deletion"
        );
        trees
            .remove_key(&mut store, &value)
            .await
            .expect("remove key");
        assert_eq!(trees.root(Component::Key, SHA256), None);
    });
}
