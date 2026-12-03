//! A principal replayed over a store that already holds its history passes
//! through every earlier state without touching the stored trees; at the
//! tip `attach_trees` compares them with the roots folded from the state
//! and rebuilds those that differ.
//!
//! The store is built by hand from the real thing: the same chain's log and
//! the trees of the commit before it, or none.

use std::path::PathBuf;

use cyphr::eml::MemoryStorage;
use cyphr::replay::{Bundle, StoredCoz, replay_bundle};
use cyphr::state::HASH_ALGS;
use cyphr::{Component, HashAlg, Key, Principal, StateTrees};

const T: i64 = 1_700_000_000;
const AUTHORITY: &str = "cyphr.me";

fn pool() -> test_fixtures::Pool {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .join("tests/keys/pool.toml");
    test_fixtures::Pool::load(&path).expect("pool")
}

/// The two commits of a chain of `golden` and `key_a`, and the store after
/// each: `(store after commit 1, store after commit 2, wire bundles)`.
async fn chain() -> (MemoryStorage, MemoryStorage, Vec<Bundle>, Key) {
    let pool = pool();
    let golden = pool.get("golden").expect("golden");
    let key_a = pool.get("key_a").expect("key_a");
    let signer = golden.software_signer().expect("signer");
    let mut p = Principal::open(golden.key().expect("key"), MemoryStorage::new())
        .await
        .expect("open");
    let mut bundles = Vec::new();
    let stored = |vc: &cyphr::parsed_coz::VerifiedCoz| {
        StoredCoz::new(
            &serde_json::to_vec(&vc.raw().pay).expect("pay"),
            vc.raw().sig.clone(),
        )
        .expect("stored coz")
    };
    let bundle_of = |p: &Principal<MemoryStorage>, keys: Vec<Key>| {
        let commit = p.commits().last().expect("a commit");
        let txs = commit
            .transactions()
            .map(|tx| tx.0.iter().map(stored).collect())
            .collect();
        Bundle::new(Vec::new(), txs, keys).expect("bundle")
    };

    p.commit_genesis(&signer, &[], T, AUTHORITY)
        .await
        .expect("genesis");
    bundles.push(bundle_of(&p, vec![golden.key().expect("key")]));
    let after_one = snapshot(&p);

    let pay = serde_json::json!({
        "alg": golden.alg,
        "id": key_a.compute_tmb_b64().expect("tmb"),
        "now": T + 1,
        "tmb": golden.compute_tmb_b64().expect("tmb"),
        "typ": format!("{AUTHORITY}/cyphr/key/create"),
    });
    let (pay, sig, czd) = sign(golden, pay);
    let mut scope = p.begin_commit();
    scope
        .verify_and_apply(&pay, &sig, czd, Some(key_a.key().expect("key")))
        .expect("key/create applies");
    scope
        .finalize_with_software(&signer, T + 2, AUTHORITY)
        .await
        .expect("second commit");
    bundles.push(bundle_of(&p, vec![key_a.key().expect("key")]));
    (after_one, snapshot(&p), bundles, golden.key().expect("key"))
}

fn snapshot(p: &Principal<MemoryStorage>) -> MemoryStorage {
    p.commit_trees().storage().clone()
}

fn sign(k: &test_fixtures::PoolKey, mut pay: serde_json::Value) -> (Vec<u8>, Vec<u8>, coz::Czd) {
    use coz::base64ct::{Base64UrlUnpadded, Encoding};

    pay.as_object_mut().expect("pay is an object").sort_keys();
    let bytes = serde_json::to_vec(&pay).expect("pay serializes");
    let prv = Base64UrlUnpadded::decode_vec(k.prv.as_deref().expect("prv")).expect("prv");
    let pubk = Base64UrlUnpadded::decode_vec(&k.pub_key).expect("pub");
    let (sig, cad) = coz::sign_json(&bytes, &k.alg, &prv, &pubk).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &k.alg).expect("czd");
    (bytes, sig, czd)
}

/// `log`'s log with `trees`' state-tree records.
fn mixed(log: &MemoryStorage, trees: &MemoryStorage) -> MemoryStorage {
    let mut store = log.clone();
    store.keyed = trees.keyed.clone();
    store
}

/// Replay `bundles` over `store` from the genesis key.
async fn replayed(
    store: MemoryStorage,
    genesis: &Key,
    bundles: &[Bundle],
) -> Result<Principal<MemoryStorage>, cyphr::replay::ReplayError> {
    let mut p = Principal::open(genesis.clone(), store).await.expect("open");
    for bundle in bundles {
        replay_bundle(&mut p, bundle).await?;
    }
    Ok(p)
}

/// Every root of every component and family, as `attach_trees` leaves the
/// store holding them: read from the stored trees themselves.
async fn stored_roots(store: &mut MemoryStorage) -> Vec<(Component, HashAlg, Option<Vec<u8>>)> {
    let trees = StateTrees::open(store, &HASH_ALGS).await.expect("open");
    Component::ALL
        .into_iter()
        .flat_map(|c| HASH_ALGS.into_iter().map(move |a| (c, a)))
        .map(|(c, a)| (c, a, trees.root(c, a)))
        .collect()
}

fn folded_roots(p: &Principal<MemoryStorage>) -> Vec<(Component, HashAlg, Option<Vec<u8>>)> {
    Component::ALL
        .into_iter()
        .flat_map(|c| HASH_ALGS.into_iter().map(move |a| (c, a)))
        .map(|(c, a)| (c, a, p.trees().root(c, a)))
        .collect()
}

/// Claim: whatever trees a store holds beside a chain's log (the chain's,
/// a commit behind, or none), a principal replayed over it ends with the
/// store holding exactly the roots folded from the principal's own
/// entries, and leaves a store that already holds them as it is.
///
/// Turns red if: stale trees are adopted, or a store that is right is
/// written. Property over the stores a fault or an upgrade can leave.
#[tokio::test]
async fn the_stored_trees_equal_the_folded_roots_after_attach() {
    let (one, two, bundles, genesis) = chain().await;
    let mut none = two.clone();
    none.keyed.clear();
    for (name, store) in [
        ("the chain's", two.clone()),
        ("a commit behind", mixed(&two, &one)),
        ("none", none),
    ] {
        let mut p = replayed(store, &genesis, &bundles)
            .await
            .expect("replay over a log that holds the history");
        p.attach_trees().await.expect("attach");
        let folded = folded_roots(&p);
        assert!(
            folded.iter().any(|(_, _, root)| root.is_some()),
            "{name}: positive control, the state has roots"
        );
        let mut stored = p.commit_trees().storage().clone();
        assert_eq!(stored_roots(&mut stored).await, folded, "{name}");
    }
    let mut own = replayed(two.clone(), &genesis, &bundles)
        .await
        .expect("replay");
    own.attach_trees().await.expect("attach");
    assert_eq!(
        own.commit_trees().storage().keyed,
        two.keyed,
        "a store that held the chain's trees is as it was"
    );
}

/// Claim: a commit made by a principal attached to its store writes its
/// trees with the log's leaf, so the store ends where a principal that
/// built the chain does.
///
/// Turns red if: the commit's tree changes are left out of the write, or
/// written apart from the leaf. Integration test over the store.
#[tokio::test]
async fn a_commit_after_attach_writes_the_trees_with_the_log() {
    let (one, two, bundles, genesis) = chain().await;
    let mut p = replayed(one, &genesis, &bundles[..1])
        .await
        .expect("the first commit is already durable");
    p.attach_trees().await.expect("attach");
    replay_bundle(&mut p, &bundles[1])
        .await
        .expect("second commit");
    assert_eq!(p.commit_trees().storage().keyed, two.keyed);
    assert_eq!(p.commit_trees().global_size(), 2);
}
