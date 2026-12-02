//! The state trees survive a restart, and a fault between a commit's tree
//! write and its log append costs nothing but a regeneration (I1: the
//! trees are a cache of the blob store).
//!
//! `durable_commit_trees.rs` already pins that PR and CR survive a
//! drop-and-reload of the fjall store, and `replay_equivalence.rs` pins
//! that the core, ingest and a rebuild from blobs agree on PR and the
//! Data Tree for every corpus chain; neither reads a root of KT, AT, ST
//! or DT, or a family other than the first, and neither injects a fault
//! into the log. These tests are a separate target, and not cases in those
//! files, so the files keep compiling while the owner type is missing.

#![recursion_limit = "256"]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::eml::{AlgorithmMetas, Storage, WriteOp};
use cyphr::{Component, HashAlg, StateDigest};
use cyphr_blob_fjall::storage_fjall::FjallStorage;
use cyphr_blob_fjall::{EmlLogs, FjallBlobStore};
use cyphr_index_fjall::FjallIndexer;
use cyphr_storage::blob::{BlobStore, MemoryBlobStore};
use cyphr_storage::engine::{LogError, LogFactory, StorageEngine, genesis_principal_id};
use cyphr_storage::index::MemoryIndexer;
use cyphr_storage::{CommitEntry, Genesis};

type Durable<S = FjallStorage> = StorageEngine<FjallBlobStore, FjallIndexer, S>;
type Memory = StorageEngine<MemoryBlobStore, MemoryIndexer>;

/// A corpus vector as the engine takes it: its genesis and each line as a
/// wire bundle.
struct Chain {
    genesis: Genesis,
    bundles: Vec<cyphr::replay::WireBundle>,
}

fn golden(category: &str, name: &str) -> Chain {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "../../tests/golden",
        category,
        name,
    ]
    .iter()
    .collect();
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read golden")).expect("json");
    let keys: Vec<cyphr::Key> = v["genesis_keys"]
        .as_array()
        .expect("genesis keys")
        .iter()
        .map(|gk| {
            let field = |f: &str| {
                Base64UrlUnpadded::decode_vec(gk[f].as_str().expect("field")).expect("base64url")
            };
            cyphr::Key::new(
                gk["alg"].as_str().expect("alg"),
                coz::Thumbprint::from_bytes(field("tmb")),
                field("pub"),
            )
            .expect("key binds its tmb")
        })
        .collect();
    let genesis = if keys.len() == 1 {
        Genesis::Implicit(keys[0].clone())
    } else {
        Genesis::Disclosed(keys)
    };
    let bundles = v["commits"]
        .as_array()
        .expect("commits")
        .iter()
        .map(|c| {
            serde_json::from_value::<CommitEntry>(c.clone())
                .expect("golden line")
                .bundle()
                .expect("bundle")
        })
        .collect();
    Chain { genesis, bundles }
}

/// The id the engine stores `chain` under: the PG its genesis commit
/// establishes (a nonce in it is part of the PG), derived by the core
/// alone.
async fn principal_id(chain: &Chain) -> cyphr::PrincipalGenesis {
    let mut p = cyphr::Principal::implicit(chain.genesis.key().expect("genesis key").clone())
        .await
        .expect("principal");
    cyphr::replay::replay_held(&mut p, &chain.bundles[0].decode().expect("wire bundle"))
        .await
        .expect("first commit replays");
    match p.pg() {
        Some(pg) => {
            let alg = p.active_algs()[0];
            cyphr::PrincipalGenesis::from_digest(
                alg,
                pg.as_multihash().get(alg).expect("pg variant").to_vec(),
            )
            .expect("a PG variant is a PG")
        },
        None => genesis_principal_id(&chain.genesis).expect("principal id"),
    }
}

/// Every root a reader can ask of a principal: each component under each
/// family, and the three the principal has always answered.
#[derive(Debug, PartialEq, Eq)]
struct Roots {
    trees: Vec<(Component, HashAlg, Option<Vec<u8>>)>,
    pr: cyphr::PrincipalRoot,
    sr: Option<cyphr::StateRoot>,
    cr: Option<cyphr::CommitRoot>,
}

fn roots_of<S: Storage>(p: &cyphr::Principal<S>) -> Roots {
    let trees = Component::ALL
        .into_iter()
        .flat_map(|c| {
            [HashAlg::Sha256, HashAlg::Sha384, HashAlg::Sha512]
                .into_iter()
                .map(move |a| (c, a))
        })
        .map(|(c, a)| (c, a, p.trees().root(c, a)))
        .collect();
    Roots {
        trees,
        pr: p.pr().clone(),
        sr: p.sr().cloned(),
        cr: p.cr().cloned(),
    }
}

fn open(dir: &Path) -> Durable {
    let db = fjall::Database::builder(dir.join("blobs"))
        .open()
        .expect("db");
    StorageEngine::with_log_factory(
        FjallBlobStore::from_database(db.clone()).expect("blobs"),
        FjallIndexer::open(&dir.join("index")).expect("index"),
        EmlLogs::new(db).expect("logs"),
    )
}

/// A copy of `store`'s blobs in a fresh in-memory store.
async fn copy_blobs(store: &FjallBlobStore) -> MemoryBlobStore {
    let copy = MemoryBlobStore::new();
    for hash in store.iter().await.expect("iter") {
        let blob = store
            .get(&hash.expect("hash"))
            .await
            .expect("get")
            .expect("blob");
        copy.put(&blob).await.expect("put");
    }
    copy
}

/// The roots of `id` replayed from `blobs` alone, over in-memory logs and
/// an index built from them: what the trees must equal whatever the
/// durable store holds.
async fn replayed_from_blobs(
    blobs: MemoryBlobStore,
    id: &cyphr::PrincipalGenesis,
    genesis: &Genesis,
) -> Roots {
    let engine = Memory::new(blobs, MemoryIndexer::new());
    let principal = engine
        .load_principal(id, genesis.clone())
        .await
        .expect("replay from blobs");
    roots_of(&principal)
}

/// The vectors that between them put something in every component: keys of
/// two families, nonces at each of the three levels, data actions, many
/// commits, and a Key Tree past 256.
const VECTORS: [(&str, &str); 8] = [
    ("mutations", "transaction_sequence_replay.json"),
    ("mutations", "nonce_kt_principal_reaches_distinct_pg.json"),
    ("mutations", "nonce_at_create_changes_ar_not_kr.json"),
    ("mutations", "nonce_pr_create_changes_pr_only.json"),
    ("actions", "ds_create_sets_dr_to_signed_id.json"),
    ("actions", "multiple_actions_sorted.json"),
    ("algorithm_diversity", "two_algorithm_data_commit.json"),
    ("mutations", "arity_kt_overflow_past_256_items.json"),
];

/// Claim: after a restart (a fresh process over the same files) every root
/// of every component and family a principal answers equals its value
/// before the restart, and equals a replay from the blobs alone.
///
/// Turns red if: a tree is read back from the store differently from how
/// it was written; a restart opens trees that are not the chain's; a
/// family or component is lost in the round trip; or the trees read after
/// a restart are not what a replay of the blobs derives.
/// End-to-end scenario over the durable fjall store, for vectors that
/// between them fill every component.
#[tokio::test]
async fn every_root_survives_a_restart() {
    for (category, name) in VECTORS {
        let chain = golden(category, name);
        let id = principal_id(&chain).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let before = {
            let engine = open(dir.path());
            for (i, bundle) in chain.bundles.iter().enumerate() {
                engine
                    .submit_commit(&id, Some(chain.genesis.clone()), bundle)
                    .await
                    .unwrap_or_else(|e| panic!("{name}: commit {i}: {e}"));
            }
            let principal = engine
                .load_principal(&id, chain.genesis.clone())
                .await
                .expect("load before the restart");
            roots_of(&principal)
        };
        let engine = open(dir.path());
        let after = roots_of(
            &engine
                .load_principal(&id, chain.genesis.clone())
                .await
                .expect("load after the restart"),
        );
        assert_eq!(after, before, "{name}: roots differ across a restart");
        let replayed =
            replayed_from_blobs(copy_blobs(engine.blob_store()).await, &id, &chain.genesis).await;
        assert_eq!(
            after, replayed,
            "{name}: roots differ from a replay of the blobs"
        );
        assert!(
            after.trees.iter().any(|(_, _, root)| root.is_some()),
            "{name}: positive control, the vector fills some component"
        );
    }
}

/// A commit log whose next append can be made to fail, and every write
/// after it: the store is gone from the process's point of view, which is
/// a crash after a commit's trees were written and before its log append
/// (the engine cannot absorb the fault by regenerating the log, and what
/// the files hold is what a restart finds).
struct Faulty {
    inner: FjallStorage,
    armed: Arc<AtomicU64>,
    /// Like `armed`, for the next write of a state-tree record.
    armed_keyed: Arc<AtomicU64>,
    fired: Arc<AtomicU64>,
}

#[derive(Debug)]
struct Injected(String);

impl std::fmt::Display for Injected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for Injected {}

fn injected(e: impl std::fmt::Display) -> Injected {
    Injected(e.to_string())
}

impl Storage for Faulty {
    type Error = Injected;

    async fn get_leaf(&self, index: u64) -> Result<Vec<u8>, Injected> {
        self.inner.get_leaf(index).await.map_err(injected)
    }

    async fn len(&self) -> Result<u64, Injected> {
        self.inner.len().await.map_err(injected)
    }

    async fn get_node(
        &self,
        alg_id: u64,
        left: u64,
        height: u32,
    ) -> Result<Option<Vec<u8>>, Injected> {
        self.inner
            .get_node(alg_id, left, height)
            .await
            .map_err(injected)
    }

    async fn load_algorithm_metas(&self) -> Result<AlgorithmMetas, Injected> {
        self.inner.load_algorithm_metas().await.map_err(injected)
    }

    async fn append_count(&self) -> Result<u64, Injected> {
        self.inner.append_count().await.map_err(injected)
    }

    async fn get_keyed(&self, key: &[u8]) -> Result<Option<Vec<u8>>, Injected> {
        self.inner.get_keyed(key).await.map_err(injected)
    }

    async fn apply(&mut self, ops: &[WriteOp<'_>]) -> Result<(), Injected> {
        let appends = ops.iter().any(|op| {
            matches!(
                op,
                WriteOp::AppendLeaf { .. } | WriteOp::AppendSubtree { .. }
            )
        });
        let keyed = ops
            .iter()
            .any(|op| matches!(op, WriteOp::PutKeyed { .. } | WriteOp::DeleteKeyed { .. }));
        if appends && self.armed.load(Ordering::SeqCst) > 0 {
            self.armed.fetch_sub(1, Ordering::SeqCst);
            self.fired.fetch_add(1, Ordering::SeqCst);
        }
        if keyed && self.armed_keyed.load(Ordering::SeqCst) > 0 {
            self.armed_keyed.fetch_sub(1, Ordering::SeqCst);
            self.fired.fetch_add(1, Ordering::SeqCst);
        }
        if self.fired.load(Ordering::SeqCst) > 0 {
            return Err(Injected("injected fault: the store is gone".into()));
        }
        self.inner.apply(ops).await.map_err(injected)
    }
}

struct FaultyLogs {
    logs: EmlLogs,
    armed: Arc<AtomicU64>,
    armed_keyed: Arc<AtomicU64>,
    fired: Arc<AtomicU64>,
}

impl LogFactory<Faulty> for FaultyLogs {
    fn generation(&self, id: &cyphr::PrincipalGenesis) -> Result<u64, LogError> {
        self.logs.generation(id)
    }

    fn open(&self, id: &cyphr::PrincipalGenesis, generation: u64) -> Result<Faulty, LogError> {
        Ok(Faulty {
            inner: self.logs.open(id, generation)?,
            armed: self.armed.clone(),
            armed_keyed: self.armed_keyed.clone(),
            fired: self.fired.clone(),
        })
    }

    fn retire_below(&self, id: &cyphr::PrincipalGenesis, generation: u64) -> Result<(), LogError> {
        self.logs.retire_below(id, generation)
    }
}

/// Claim: when the store is lost at a commit's log append (after whatever
/// of its trees was written), a restart loads the principal, regenerating
/// what is stale, and every root equals a replay from the blobs alone.
///
/// Turns red if: the trees a restart reads are ahead of the chain's log
/// and are trusted anyway; the load refuses a store left by the fault; or
/// the regeneration leaves a root that a replay does not derive.
/// End-to-end fault scenario over the durable store: a transaction
/// sequence whose last commit meets the fault.
#[tokio::test]
async fn a_fault_between_tree_write_and_log_append_is_regenerated() {
    fault_then_restart(|counters| counters.armed.store(1, Ordering::SeqCst)).await;
}

/// Claim: when the store is lost after a commit's log append and before its
/// tree records are written, the stored trees are a commit behind the
/// chain; a restart finds they are not the chain's, regenerates the log and
/// trees from the blobs, and every root equals a replay from the blobs.
///
/// Turns red if: the trees a restart reads are behind the chain's log and
/// are trusted anyway (adopted, or written over by the next commit); the
/// load refuses the store; or the regeneration leaves a root a replay does
/// not derive. End-to-end fault scenario over the durable store, with the
/// fault at the first tree write of the last commit.
#[tokio::test]
async fn a_fault_after_the_log_append_leaves_trees_behind_and_is_regenerated() {
    fault_then_restart(|counters| counters.armed_keyed.store(1, Ordering::SeqCst)).await;
}

/// The fault switches a scenario arms before the last commit.
struct Counters {
    armed: Arc<AtomicU64>,
    armed_keyed: Arc<AtomicU64>,
}

async fn fault_then_restart(arm: impl FnOnce(&Counters)) {
    let chain = golden("mutations", "transaction_sequence_replay.json");
    assert!(
        chain.bundles.len() >= 3,
        "the commit before the last meets the fault"
    );
    let id = principal_id(&chain).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let counters = Counters {
        armed: Arc::new(AtomicU64::new(0)),
        armed_keyed: Arc::new(AtomicU64::new(0)),
    };
    let fired = Arc::new(AtomicU64::new(0));
    let last = chain.bundles.len() - 1;
    let faulted = last - 1;
    {
        let db = fjall::Database::builder(dir.path().join("blobs"))
            .open()
            .expect("db");
        let engine: Durable<Faulty> = StorageEngine::with_log_factory(
            FjallBlobStore::from_database(db.clone()).expect("blobs"),
            FjallIndexer::open(&dir.path().join("index")).expect("index"),
            FaultyLogs {
                logs: EmlLogs::new(db).expect("logs"),
                armed: counters.armed.clone(),
                armed_keyed: counters.armed_keyed.clone(),
                fired: fired.clone(),
            },
        );
        for bundle in &chain.bundles[..faulted] {
            engine
                .submit_commit(&id, Some(chain.genesis.clone()), bundle)
                .await
                .expect("commit before the fault");
        }
        arm(&counters);
        // Whether the engine acknowledges a commit whose log append failed
        // (the log is a cache; the blobs are the commit) is its own
        // contract, pinned elsewhere; what a restart finds is this test's.
        let _ = engine
            .submit_commit(&id, Some(chain.genesis.clone()), &chain.bundles[faulted])
            .await;
        assert_eq!(
            fired.load(Ordering::SeqCst),
            1,
            "positive control: the fault fired"
        );
    }
    let engine = open(dir.path());
    let loaded = roots_of(
        &engine
            .load_principal(&id, chain.genesis.clone())
            .await
            .expect("load after the fault"),
    );
    let replayed =
        replayed_from_blobs(copy_blobs(engine.blob_store()).await, &id, &chain.genesis).await;
    assert_eq!(
        loaded, replayed,
        "roots after the fault equal a replay from the blobs"
    );

    // The store is written to again: the trees it holds must be the chain's
    // for that write to land, whatever the fault left. The faulted commit is
    // submitted again (a client retries), then the one after it.
    let _ = engine
        .submit_commit(&id, Some(chain.genesis.clone()), &chain.bundles[faulted])
        .await;
    engine
        .submit_commit(&id, Some(chain.genesis.clone()), &chain.bundles[last])
        .await
        .expect("a commit after the fault lands");
    let after = roots_of(
        &engine
            .load_principal(&id, chain.genesis.clone())
            .await
            .expect("load after the next commit"),
    );
    let replayed =
        replayed_from_blobs(copy_blobs(engine.blob_store()).await, &id, &chain.genesis).await;
    assert_eq!(
        after, replayed,
        "roots after the next commit equal a replay from the blobs"
    );
}
