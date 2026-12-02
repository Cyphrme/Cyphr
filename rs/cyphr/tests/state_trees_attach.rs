//! A principal replayed over a store that already holds its history keeps
//! the state trees in memory until the store's own are known to be the
//! chain's: `attach_trees` says whether they are, and a write over trees
//! that are not is refused.
//!
//! The store is built by hand from the real thing: the same chain's log and
//! the trees of the commit before it (a fault after a commit's log append,
//! before its tree writes) or after it (never reachable by the commit
//! order, but a store restored from a mix).

use std::path::PathBuf;

use cyphr::eml::MemoryStorage;
use cyphr::replay::{Bundle, StoredCoz, replay_bundle};
use cyphr::{Error, Key, Principal};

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
        StoredCoz::new(&vc.raw().pay, vc.raw().sig.clone()).expect("stored coz")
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

/// Claim: a principal replayed over its own store finds the store's trees
/// are the chain's and adopts them, and replayed over a store whose trees
/// are a commit behind its log (a fault between the commit's log append and
/// its tree writes) finds they are not, and so does not write over them.
///
/// Turns red if: trees a commit behind are adopted (the next commit would
/// then be written over records it was not computed from), or trees that
/// are the chain's are refused.
/// Integration test over the commit log's store, built from a real chain.
#[tokio::test]
async fn stored_trees_are_adopted_only_when_they_are_the_chains() {
    let (one, two, bundles, genesis) = chain().await;

    let mut own = replayed(two.clone(), &genesis, &bundles)
        .await
        .expect("replay over the principal's own store");
    assert!(
        own.attach_trees().await.expect("attach"),
        "a store holding the chain's trees is adopted"
    );

    let mut behind = replayed(mixed(&two, &one), &genesis, &bundles)
        .await
        .expect("replay over a log ahead of its trees");
    assert!(
        !behind.attach_trees().await.expect("attach"),
        "trees a commit behind the log are not the chain's"
    );
}

/// Claim: a commit written over trees that are not the chain's is refused
/// with `StaleTrees` before anything is written, so records computed from
/// another state never land.
///
/// Turns red if: the commit's log leaf or tree records are written over
/// trees the replay did not derive. Integration test over the store.
#[tokio::test]
async fn a_commit_over_trees_that_are_not_the_chains_is_refused() {
    let (one, two, bundles, genesis) = chain().await;
    // The log holds the first commit only; its trees are the second's.
    let ahead = mixed(&one, &two);
    let mut p = replayed(ahead, &genesis, &bundles[..1])
        .await
        .expect("the first commit is already durable");
    let r = replay_bundle(&mut p, &bundles[1]).await;
    assert!(
        matches!(&r, Err(e) if matches!(e.source, Error::StaleTrees)),
        "a commit over trees that are not the chain's: {r:?}"
    );
}
