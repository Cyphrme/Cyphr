//! Crafted blobs, engines and submit helpers shared by the manifest-confusion tests.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_storage::Genesis;
use cyphr_storage::blob::{Blake3Hash, MemoryBlobStore};
use cyphr_storage::engine::{EngineError, StorageEngine, genesis_principal_id};
use cyphr_storage::index::{IndexableCommit, IndexableCoz, MemoryIndexer, NonEmpty};
use proptest::prelude::*;
use test_fixtures::PushWire as _;

pub(crate) const MANIFEST_KIND: &str = "cyphr-storage/commit-manifest/v2";

pub(crate) type Engine = StorageEngine<MemoryBlobStore, MemoryIndexer>;

pub(crate) fn load_golden(category: &str, name: &str) -> serde_json::Value {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests/golden")
        .join(category)
        .join(format!("{name}.json"));
    let content =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {path:?}: {e}"));
    serde_json::from_str(&content).unwrap_or_else(|e| panic!("failed to parse {path:?}: {e}"))
}

pub(crate) fn genesis_of(fixture: &serde_json::Value) -> (Genesis, cyphr::PrincipalGenesis) {
    let gk = &fixture["genesis_keys"][0];
    let key = cyphr::Key::new(
        gk["alg"].as_str().unwrap().to_string(),
        coz::Thumbprint::from_bytes(
            Base64UrlUnpadded::decode_vec(gk["tmb"].as_str().unwrap()).unwrap(),
        ),
        Base64UrlUnpadded::decode_vec(gk["pub"].as_str().unwrap()).unwrap(),
    )
    .expect("key binds its tmb");
    let g = Genesis::Implicit(key);
    let id = genesis_principal_id(&g).expect("genesis id");
    (g, id)
}

/// Wire blobs of a fixture commit, key material embedded as a client would.
pub(crate) fn raw_blobs(commit: &serde_json::Value) -> Vec<serde_json::Value> {
    let keys = commit["keys"].as_array();
    let mut key_idx = 0;
    // A line's data actions come first: they are recorded before its
    // transactions (SPEC 4.6.2).
    commit["actions"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(
            commit["txs"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|tx| tx.as_array().unwrap()),
        )
        .map(|c| {
            let mut coz = c.clone();
            let typ = coz["pay"]["typ"].as_str().unwrap_or("");
            if cyphr::parsed_coz::typ::is_key_introducing(typ)
                && let Some(k) = keys.and_then(|ks| ks.get(key_idx))
            {
                coz.as_object_mut().unwrap().insert("key".into(), k.clone());
                key_idx += 1;
            }
            coz
        })
        .collect()
}

/// The wire bundle (SPEC 4.6.2) a client pushes for the cozies `blobs`,
/// in order: data actions first (recorded before the transactions), each
/// transaction coz a transaction of its own, and every disclosed `key`
/// member moved to the bundle's `keys`. A coz with no `key` member keeps
/// its exact bytes, so the unsigned members a test adds reach the engine.
pub fn wire(blobs: &[Vec<u8>]) -> cyphr::replay::WireBundle {
    let mut bundle = cyphr::replay::WireBundle::default();
    for blob in blobs {
        let mut bytes = blob.clone();
        let mut value: serde_json::Value = serde_json::from_slice(blob).unwrap_or_default();
        if let Some(entry) = value
            .get("key")
            .and_then(|k| serde_json::from_value::<cyphr_storage::KeyEntry>(k.clone()).ok())
        {
            value.as_object_mut().unwrap().remove("key");
            bytes = serde_json::to_vec(&value).unwrap();
            if !bundle.keys.iter().any(|k| k.tmb == entry.tmb) {
                bundle.keys.push(entry);
            }
        }
        let is_action = value["pay"]["typ"]
            .as_str()
            .is_some_and(|t| !cyphr::parsed_coz::typ::is_transaction(t));
        if is_action {
            bundle.actions.push(bytes);
        } else {
            bundle.txs.push(vec![bytes]);
        }
    }
    bundle
}

/// An id no principal owns.
pub(crate) fn fake_pg(tag: u8) -> cyphr::PrincipalGenesis {
    cyphr::PrincipalGenesis::from_digest(cyphr::HashAlg::Sha256, vec![tag; 32]).expect("valid id")
}

pub(crate) fn fake_digest(tag: u8) -> String {
    format!("SHA-256:{}", Base64UrlUnpadded::encode_string(&[tag; 32]))
}

/// [`fake_digest`], typed.
pub(crate) fn fake_tagged(tag: u8) -> cyphr::state::TaggedDigest {
    fake_digest(tag).parse().expect("a labelled digest")
}

/// A forged commit naming `principal_id`, at `sequence`.
pub(crate) fn forged(
    principal_id: &cyphr::PrincipalGenesis,
    sequence: u64,
    tag: u8,
) -> IndexableCommit {
    let hash = Blake3Hash::from_bytes([tag; 32]);
    IndexableCommit {
        pg: Vec::new(),
        manifest: None,
        principal_id: principal_id.clone(),
        commit_ids: NonEmpty::one(fake_tagged(tag)),
        sequence,
        pre: None,
        prs: NonEmpty::one(fake_tagged(tag ^ 1)),
        srs: vec![fake_tagged(tag ^ 2)],
        ars: vec![fake_tagged(tag ^ 3)],
        crs: vec![fake_tagged(tag ^ 4)],
        blob_hashes: vec![hash],
        cozies: vec![IndexableCoz {
            blob_hash: hash,
            czd: fake_tagged(tag ^ 5),
            typ: "cyphr.me/cyphr/key/create".to_string(),
            tmb: coz::Thumbprint::from_bytes(b"forged".to_vec()),
            alg: coz::Alg::Ed25519,
            now: 1,
            payload: None,
        }],
        timestamp: 1,
        keys: Vec::new(),
    }
}

/// Add manifest-shaped top-level members to the LAST blob (outside `pay`,
/// so its signature still verifies).
pub(crate) fn craft(mut blobs: Vec<serde_json::Value>, commit: &IndexableCommit) -> Vec<Vec<u8>> {
    let o = blobs.last_mut().unwrap().as_object_mut().unwrap();
    o.insert("kind".into(), MANIFEST_KIND.into());
    o.insert("commit".into(), serde_json::to_value(commit).unwrap());
    blobs
        .iter()
        .map(|b| serde_json::to_vec(b).unwrap())
        .collect()
}

pub(crate) async fn submit(
    engine: &Engine,
    id: &cyphr::PrincipalGenesis,
    genesis: &Genesis,
    blobs: &[Vec<u8>],
) -> Result<(), cyphr_storage::engine::EngineError> {
    engine
        .push_wire(id, Some(genesis.clone()), &wire(blobs))
        .await
        .map(|_| ())
}

/// Push `fixture`'s genesis commit (`commits[0]`) alone, so its later
/// lines meet an established principal (a data action needs one).
pub(crate) async fn push_genesis(
    engine: &Engine,
    fixture: &serde_json::Value,
) -> (Genesis, cyphr::PrincipalGenesis) {
    let (g, id) = genesis_of(fixture);
    let blobs: Vec<Vec<u8>> = raw_blobs(&fixture["commits"][0])
        .iter()
        .map(|b| serde_json::to_vec(b).unwrap())
        .collect();
    submit(engine, &id, &g, &blobs)
        .await
        .expect("genesis commit");
    (g, id)
}

pub(crate) async fn submit_honest(
    engine: &Engine,
    fixture: &serde_json::Value,
) -> (Genesis, cyphr::PrincipalGenesis) {
    let (g, id) = genesis_of(fixture);
    for c in fixture["commits"].as_array().unwrap() {
        let blobs: Vec<Vec<u8>> = raw_blobs(c)
            .iter()
            .map(|b| serde_json::to_vec(b).unwrap())
            .collect();
        submit(engine, &id, &g, &blobs)
            .await
            .expect("honest commit");
    }
    (g, id)
}

pub(crate) async fn principals(
    engine: &Engine,
) -> Vec<(cyphr::PrincipalGenesis, cyphr::state::TaggedDigest, u64)> {
    let mut p: Vec<_> = cyphr_storage::index::conformance::all_principals(engine.indexer())
        .await
        .unwrap()
        .into_iter()
        .map(|s| (s.principal_id, s.pr, s.commit_count))
        .collect();
    p.sort();
    p
}

pub(crate) fn engine() -> Engine {
    StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new())
}

// ---------------------------------------------------------------------------
// H1F acceptance. Every test names the claim it backs and the defect that
// turns it red.
// ---------------------------------------------------------------------------
/// Submit with no caller genesis, the call shape of the server's witness
/// sync (`sync.rs`): genesis comes from storage or from the blobs.
pub(crate) async fn submit_as_witness(
    engine: &Engine,
    id: &cyphr::PrincipalGenesis,
    blobs: &[Vec<u8>],
) -> Result<(), EngineError> {
    engine.push_wire(id, None, &wire(blobs)).await.map(|_| ())
}

/// Wire blobs of a fixture commit with the fixture's genesis key attached
/// to every coz that carries no key. With no caller genesis the engine
/// reads a genesis only from a genesis commit's `key/create`s (SPEC 5.1),
/// so the extra `key` members are dropped as unsigned noise: a bundle can
/// carry them, but they never disclose (or bootstrap) a genesis.
pub(crate) fn raw_blobs_disclosing_genesis(
    fixture: &serde_json::Value,
    commit: &serde_json::Value,
) -> Vec<serde_json::Value> {
    let gk = fixture["genesis_keys"][0].clone();
    let key = serde_json::json!({"alg": gk["alg"], "pub": gk["pub"], "tmb": gk["tmb"]});
    raw_blobs(commit)
        .into_iter()
        .map(|mut b| {
            b.as_object_mut()
                .unwrap()
                .entry("key")
                .or_insert_with(|| key.clone());
            b
        })
        .collect()
}

#[derive(Debug, Clone)]
pub(crate) struct Hostile {
    pub(crate) target: usize,
    pub(crate) sequence: u64,
    pub(crate) tag: u8,
    pub(crate) pg_victim: bool,
    pub(crate) escaped_key: bool,
}

pub(crate) fn hostile() -> impl Strategy<Value = Option<Hostile>> {
    proptest::option::of(
        (0usize..3, 0u64..4, 0u8..8, any::<bool>(), any::<bool>()).prop_map(
            |(target, sequence, tag, pg_victim, escaped_key)| Hostile {
                target,
                sequence,
                tag,
                pg_victim,
                escaped_key,
            },
        ),
    )
}

/// No regression file: this node's tests must not write to the tree.
pub(crate) fn config() -> ProptestConfig {
    ProptestConfig {
        cases: 24,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// Store `commit` as an engine-format manifest (prefix plus JSON), the way
/// the engine's own writer does, bypassing the engine to model a corrupt
/// or foreign manifest that reached the blob store.
pub(crate) async fn plant_manifest(e: &Engine, commit: &IndexableCommit) {
    let mut bytes = cyphr_storage::engine::COMMIT_MANIFEST_PREFIX.to_vec();
    serde_json::to_writer(
        &mut bytes,
        &serde_json::json!({
            "kind": MANIFEST_KIND,
            "commit": commit,
            // One coz per transaction, as the honest writer records it.
            "shape": {"actions": 0, "txs": vec![1; commit.blob_hashes.len()]},
            "seen": 1_700_000_000,
        }),
    )
    .unwrap();
    cyphr_storage::blob::BlobStore::put(e.blob_store(), &bytes)
        .await
        .unwrap();
}
