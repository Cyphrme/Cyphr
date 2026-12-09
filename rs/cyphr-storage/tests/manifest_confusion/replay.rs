//! Replayed cozes: nothing replayed may block, misattribute or brick.

// ---------------------------------------------------------------------------
// Replayed cozes. SPEC be0663f 7.6 lets
// principals that share keys reuse a coz, and `key/create` needs no proof of
// possession, so any principal can add another's public key and replay that
// principal's signed cozes. Nothing replayed may block, misattribute or brick.
// ---------------------------------------------------------------------------
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_storage::Genesis;
use cyphr_storage::blob::{Blake3Hash, BlobStore, BlobStoreError, MemoryBlobStore};
use cyphr_storage::engine::{EngineError, Ingested, StorageEngine, genesis_principal_id};
use cyphr_storage::index::{Indexer, IndexerWrite, MemoryIndexer};
use test_fixtures::PushWire as _;
use test_fixtures::kit::{Kp, b64};

pub const T: i64 = 1_700_000_000;

pub fn pool() -> test_fixtures::Pool {
    test_fixtures::Pool::load_default()
}
pub fn kj(pk: &Kp) -> serde_json::Value {
    serde_json::json!({"alg": pk.alg, "pub": b64(&pk.pubb), "tmb": pk.tmb.to_b64()})
}
pub fn sign(pk: &Kp, mut pay: serde_json::Value) -> (Vec<u8>, Vec<u8>, coz::Czd) {
    pay.as_object_mut().unwrap().sort_keys();
    let pb = serde_json::to_vec(&pay).unwrap();
    let prv = pk.prv();
    let (sig, cad) = test_fixtures::sign_unchecked(&pk.alg, prv, &pb).unwrap();
    let czd = coz::czd_for_alg(&cad, &sig, &pk.alg).unwrap();
    (pb, sig, czd)
}
pub fn blob(pb: &[u8], sig: &[u8], key: Option<serde_json::Value>) -> Vec<u8> {
    let mut o = serde_json::Map::new();
    o.insert("pay".into(), serde_json::from_slice(pb).unwrap());
    o.insert("sig".into(), Base64UrlUnpadded::encode_string(sig).into());
    if let Some(k) = key {
        o.insert("key".into(), k);
    }
    serde_json::to_vec(&o).unwrap()
}
/// The commit/create blob of `c`.
pub fn cc_blob(c: &cyphr::commit::Commit) -> Vec<u8> {
    serde_json::to_vec(c.commit_tx().0.last().unwrap().raw()).unwrap()
}
pub async fn push<B: BlobStore, I: Indexer + IndexerWrite>(
    e: &StorageEngine<B, I>,
    id: &cyphr::PrincipalGenesis,
    blobs: &[Vec<u8>],
) -> Result<Ingested, EngineError> {
    let mixed = crate::support::wire(blobs);
    if mixed.actions.is_empty() || mixed.txs.is_empty() {
        return e.push_wire(id, None, &mixed).await;
    }
    // A commit has no actions member (SPEC 4.6.2): the actions travel as
    // a bundle of their own, ahead of the commit, whose result is the
    // push's.
    e.push_wire(
        id,
        None,
        &cyphr::replay::WireBundle::actions(mixed.actions.clone()),
    )
    .await?;
    e.push_wire(
        id,
        None,
        &cyphr::replay::WireBundle {
            actions: Vec::new(),
            ..mixed
        },
    )
    .await
}

/// Push `pk`'s genesis commit at `T` (SPEC 5.1: `pk` creates itself,
/// then the principal), as a server push with no caller genesis does.
/// Returns the principal's id (its PG) and its client state.
pub async fn established<B: BlobStore, I: Indexer + IndexerWrite>(
    e: &StorageEngine<B, I>,
    pk: &Kp,
) -> (cyphr::PrincipalGenesis, cyphr::Principal) {
    let id = genesis_principal_id(&Genesis::Implicit(pk.key())).unwrap();
    let mut client = cyphr::Principal::implicit(pk.key()).await.unwrap();
    let blobs = test_fixtures::bundle::genesis_bundle(&mut client, pk, &[], T)
        .await
        .unwrap();
    e.push_wire(&id, None, &blobs)
        .await
        .expect("genesis commit");
    (id, client)
}

/// The attacker principal (bob) adds the victim's (alice) public key.
pub async fn attacker_with_victim_key<B: BlobStore, I: Indexer + IndexerWrite>(
    e: &StorageEngine<B, I>,
) -> (cyphr::PrincipalGenesis, cyphr::Principal) {
    let p = pool();
    let (bob, alice) = (&Kp::of(&p, "bob"), &Kp::of(&p, "alice"));
    let (aid, mut client) = established(e, bob).await;
    let (pb, sig, czd) = sign(
        bob,
        serde_json::json!({
            "alg": bob.alg, "id": alice.tmb.to_b64(), "now": T + 1,
            "tmb": bob.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/create"}),
    );
    let kc = blob(&pb, &sig, Some(kj(alice)));
    let mut s = client.begin_commit();
    s.verify_and_apply(&pb, &sig, czd, Some(alice.key()))
        .unwrap();
    let c = s
        .finalize_with_software(&bob.signer(), T + 2, "cyphr.me")
        .await
        .unwrap();
    let cc = cc_blob(c);
    push(e, &aid, &[kc, cc])
        .await
        .expect("attacker adds the victim's public key");
    (aid, client)
}

/// What a scenario leaves behind.
pub struct Outcome {
    pub vid: cyphr::PrincipalGenesis,
    pub aid: cyphr::PrincipalGenesis,
    /// The replayed coz's czd.
    pub czd: cyphr::state::TaggedDigest,
    /// The victim's own push, made after the attacker replayed first.
    pub victim_push: Result<Ingested, EngineError>,
}

fn tagged(czd: &coz::Czd) -> cyphr::state::TaggedDigest {
    format!(
        "SHA-256:{}",
        Base64UrlUnpadded::encode_string(czd.as_bytes())
    )
    .parse()
    .unwrap()
}

/// The attacker replays the victim's signed `key/create(golden)`
/// in its own commit first; the victim then pushes the same coz in its
/// own commit.
pub async fn replay_transaction<B: BlobStore, I: Indexer + IndexerWrite>(
    e: &StorageEngine<B, I>,
) -> Outcome {
    let p = pool();
    let (alice, golden, bob) = (
        &Kp::of(&p, "alice"),
        &Kp::of(&p, "golden"),
        &Kp::of(&p, "bob"),
    );
    let (vid, mut vclient) = established(e, alice).await;
    let (vpb, vsig, vczd) = sign(
        alice,
        serde_json::json!({
            "alg": alice.alg, "id": golden.tmb.to_b64(), "now": T + 10,
            "tmb": alice.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/create"}),
    );
    let vkc = blob(&vpb, &vsig, Some(kj(golden)));
    let mut vs = vclient.begin_commit();
    vs.verify_and_apply(&vpb, &vsig, vczd.clone(), Some(golden.key()))
        .unwrap();
    let vc = vs
        .finalize_with_software(&alice.signer(), T + 11, "cyphr.me")
        .await
        .unwrap();
    let vcc = cc_blob(vc);

    let (aid, mut aclient) = attacker_with_victim_key(e).await;
    let mut s = aclient.begin_commit();
    s.verify_and_apply(&vpb, &vsig, vczd.clone(), Some(golden.key()))
        .unwrap();
    let c = s
        .finalize_with_software(&bob.signer(), T + 12, "cyphr.me")
        .await
        .unwrap();
    push(e, &aid, &[vkc.clone(), cc_blob(c)])
        .await
        .expect("the attacker's replay is accepted");
    let victim_push = push(e, &vid, &[vkc, vcc]).await;
    Outcome {
        vid,
        aid,
        czd: tagged(&vczd),
        victim_push,
    }
}

/// F-B: the victim commits a signed action; the attacker replays the
/// same action in its own commit.
pub async fn replay_action<B: BlobStore, I: Indexer + IndexerWrite>(
    e: &StorageEngine<B, I>,
) -> Outcome {
    replay_action_ordered(e, false, "alice", "cyphr.me/action").await
}

/// [`replay_action`] with the pushes in either order. An action carries
/// no key (an action introduces none, and a bundle carries exactly the
/// keys its transactions introduce), so the attacker replays the
/// victim's action coz as it is.
pub async fn replay_action_ordered<B: BlobStore, I: Indexer + IndexerWrite>(
    e: &StorageEngine<B, I>,
    attacker_first: bool,
    _attacker_discloses: &str,
    typ: &str,
) -> Outcome {
    let p = pool();
    let (alice, golden, bob) = (
        &Kp::of(&p, "alice"),
        &Kp::of(&p, "golden"),
        &Kp::of(&p, "bob"),
    );
    let (vid, mut vclient) = established(e, alice).await;
    let (apb, asig, aczd) = sign(
        alice,
        serde_json::json!({
            "alg": alice.alg, "msg": "victim says hi", "now": T + 20,
            "tmb": alice.tmb.to_b64(), "typ": typ}),
    );
    let act = blob(&apb, &asig, None);
    let act_a = blob(&apb, &asig, None);
    let (vkpb, vksig, vkczd) = sign(
        alice,
        serde_json::json!({
            "alg": alice.alg, "id": golden.tmb.to_b64(), "now": T + 21,
            "tmb": alice.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/create"}),
    );
    let vkc = blob(&vkpb, &vksig, Some(kj(golden)));
    vclient
        .verify_and_record_action(&apb, &asig, aczd.clone())
        .await
        .unwrap();
    let mut vs = vclient.begin_commit();
    vs.verify_and_apply(&vkpb, &vksig, vkczd, Some(golden.key()))
        .unwrap();
    let vc = vs
        .finalize_with_software(&alice.signer(), T + 22, "cyphr.me")
        .await
        .unwrap();
    let vbundle = vec![act, vkc, cc_blob(vc)];

    let (aid, mut aclient) = attacker_with_victim_key(e).await;
    let (kpb, ksig, kczd) = sign(
        bob,
        serde_json::json!({
            "alg": bob.alg, "id": golden.tmb.to_b64(), "now": T + 23,
            "tmb": bob.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/create"}),
    );
    let kc = blob(&kpb, &ksig, Some(kj(golden)));
    aclient
        .verify_and_record_action(&apb, &asig, aczd.clone())
        .await
        .unwrap();
    let mut s = aclient.begin_commit();
    s.verify_and_apply(&kpb, &ksig, kczd, Some(golden.key()))
        .unwrap();
    let c = s
        .finalize_with_software(&bob.signer(), T + 24, "cyphr.me")
        .await
        .unwrap();
    let abundle = vec![act_a, kc, cc_blob(c)];

    let victim_push = if attacker_first {
        push(e, &aid, &abundle)
            .await
            .expect("the attacker's replay of the action is accepted");
        push(e, &vid, &vbundle).await
    } else {
        let r = push(e, &vid, &vbundle).await;
        push(e, &aid, &abundle)
            .await
            .expect("the attacker's replay of the action is accepted");
        r
    };
    Outcome {
        vid,
        aid,
        czd: tagged(&aczd),
        victim_push,
    }
}

pub async fn holder_ids<B: BlobStore, I: Indexer + IndexerWrite>(
    e: &StorageEngine<B, I>,
    d: &cyphr::state::TaggedDigest,
) -> Vec<cyphr::PrincipalGenesis> {
    e.indexer()
        .resolve_digest_holders(d)
        .await
        .unwrap()
        .into_iter()
        .filter_map(|h| h.principal_id)
        .collect()
}

pub fn sorted(mut v: Vec<cyphr::PrincipalGenesis>) -> Vec<cyphr::PrincipalGenesis> {
    v.sort();
    v
}

type Fjall = StorageEngine<cyphr_blob_fjall::FjallBlobStore, cyphr_index_fjall::FjallIndexer>;

pub fn fjall_engine(dir: &std::path::Path) -> Fjall {
    StorageEngine::new(
        cyphr_blob_fjall::FjallBlobStore::open(&dir.join("blobs")).unwrap(),
        cyphr_index_fjall::FjallIndexer::open(&dir.join("index")).unwrap(),
    )
}

type Mem = StorageEngine<MemoryBlobStore, MemoryIndexer>;

pub fn mem_engine() -> Mem {
    StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new())
}

/// A coz someone else replayed first does not block the
/// victim, and the replayed coz resolves to both principals.
pub async fn assert_victim_not_blocked<B: BlobStore, I: Indexer + IndexerWrite>(
    e: &StorageEngine<B, I>,
) {
    let o = replay_transaction(e).await;
    assert!(o.victim_push.is_ok(), "victim refused: {:?}", o.victim_push);
    assert_eq!(
        sorted(holder_ids(e, &o.czd).await),
        sorted(vec![o.vid, o.aid])
    );
}

/// F-B claim: a replayed action resolves to every principal that
/// committed it, never to the replayer alone.
pub async fn assert_action_resolves_to_both<B: BlobStore, I: Indexer + IndexerWrite>(
    e: &StorageEngine<B, I>,
) {
    let o = replay_action(e).await;
    assert!(o.victim_push.is_ok(), "victim refused: {:?}", o.victim_push);
    assert_eq!(
        sorted(holder_ids(e, &o.czd).await),
        sorted(vec![o.vid, o.aid])
    );
}

/// Backs the same claim (see `assert_victim_not_blocked`) on the durable backend, the
/// only backend the server runs.
#[tokio::test]
async fn replay_victim_transaction_does_not_block_victim_fjall() {
    let dir = tempfile::tempdir().unwrap();
    assert_victim_not_blocked(&fjall_engine(dir.path())).await;
}

/// Backs F-B (see `assert_action_resolves_to_both`) on the durable backend.
#[tokio::test]
async fn replay_victim_action_resolves_to_both_principals_fjall() {
    let dir = tempfile::tempdir().unwrap();
    assert_action_resolves_to_both(&fjall_engine(dir.path())).await;
}

/// F-C claim: a store holding one coz under two principals restarts and
/// rebuilds; every principal is served afterwards.
pub async fn assert_restart_survives<B: BlobStore, I: Indexer + IndexerWrite>(
    first: StorageEngine<B, I>,
    reopen: impl FnOnce(StorageEngine<B, I>) -> StorageEngine<B, I>,
) {
    let o = replay_transaction(&first).await;
    let tips = (
        first.get_tip(&o.aid).await.unwrap().map(|t| t.commit_count),
        first.get_tip(&o.vid).await.unwrap().map(|t| t.commit_count),
    );
    let e = reopen(first);
    let after = (
        e.get_tip(&o.aid)
            .await
            .expect("attacker served after restart")
            .map(|t| t.commit_count),
        e.get_tip(&o.vid)
            .await
            .expect("victim served after restart")
            .map(|t| t.commit_count),
    );
    assert_eq!(after, tips, "restart changed what is served");
    e.rebuild_index_from_scratch()
        .await
        .expect("scratch rebuild");
    assert_eq!(
        e.get_tip(&o.vid).await.unwrap().map(|t| t.commit_count),
        tips.1
    );
    assert_eq!(
        sorted(holder_ids(&e, &o.czd).await),
        sorted(vec![o.vid, o.aid])
    );
}

/// Backs F-C (see `assert_restart_survives`): a real close and reopen of the
/// durable stores.
#[tokio::test]
async fn replay_store_with_one_coz_under_two_principals_restarts_fjall() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    assert_restart_survives(fjall_engine(&path), |old| {
        drop(old);
        fjall_engine(&path)
    })
    .await;
}

/// A blob store whose `iter` order is a seeded permutation of the
/// stored blobs, to show that a rebuild does not depend on it.
#[derive(Clone)]
pub struct ShuffledBlobs {
    pub inner: MemoryBlobStore,
    pub seed: Arc<AtomicU64>,
}

impl BlobStore for ShuffledBlobs {
    async fn persist(&self) -> Result<(), BlobStoreError> {
        self.inner.persist().await
    }

    fn put(&self, data: &[u8]) -> impl Future<Output = Result<Blake3Hash, BlobStoreError>> + Send {
        self.inner.put(data)
    }

    fn get(
        &self,
        hash: &Blake3Hash,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, BlobStoreError>> + Send {
        self.inner.get(hash)
    }

    fn exists(
        &self,
        hash: &Blake3Hash,
    ) -> impl Future<Output = Result<bool, BlobStoreError>> + Send {
        self.inner.exists(hash)
    }

    fn iter(
        &self,
    ) -> impl Future<
        Output = Result<
            Box<dyn Iterator<Item = Result<Blake3Hash, BlobStoreError>> + Send>,
            BlobStoreError,
        >,
    > + Send {
        let inner = self.inner.clone();
        let seed = self.seed.load(Ordering::SeqCst);
        async move {
            let mut hashes: Vec<Blake3Hash> = inner.iter().await?.collect::<Result<_, _>>()?;
            hashes.sort_by_key(|h| {
                let mut k = seed.to_le_bytes().to_vec();
                k.extend_from_slice(h.as_bytes());
                *blake3::hash(&k).as_bytes()
            });
            let it: Box<dyn Iterator<Item = Result<Blake3Hash, BlobStoreError>> + Send> =
                Box::new(hashes.into_iter().map(Ok));
            Ok(it)
        }
    }
}

async fn snapshot<B: BlobStore, I: Indexer + IndexerWrite>(
    e: &StorageEngine<B, I>,
    czd: &cyphr::state::TaggedDigest,
) -> String {
    let mut out = Vec::new();
    let mut probes = vec![czd.clone()];
    let mut principals = cyphr_storage::index::conformance::all_principals(e.indexer())
        .await
        .unwrap();
    principals.sort_by(|a, b| a.principal_id.cmp(&b.principal_id));
    for p in &principals {
        out.push(format!(
            "{p:?} {:?}",
            e.indexer().get_tip(&p.principal_id).await.unwrap()
        ));
        for c in e
            .indexer()
            .get_commit_chain(&p.principal_id, None, None)
            .await
            .unwrap()
        {
            out.push(format!("{c:?}"));
            for d in [
                Some(&c.commit_id),
                Some(&c.pr),
                c.sr.as_ref(),
                c.ar.as_ref(),
                c.cr.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                probes.push(d.clone());
            }
        }
    }
    probes.sort_by_key(|d| d.to_string());
    probes.dedup();
    for d in &probes {
        out.push(format!(
            "{d} {:?}",
            e.indexer().resolve_digest_holders(d).await.unwrap()
        ));
    }
    out.join("\n")
}

/// Property: whatever order the blob store lists its blobs in, a scratch
/// rebuild gives the same index (tips, chains, and the holders of every
/// digest, including the coz stored under two principals), on both
/// index backends. Turns red if the index depends on manifest order.
#[test]
fn order_independent_rebuild_of_a_store_with_a_replayed_coz() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let blobs = MemoryBlobStore::new();
    let czd = rt.block_on(async {
        let e = StorageEngine::new(blobs.clone(), MemoryIndexer::new());
        replay_transaction(&e).await.czd
    });
    let seed = Arc::new(AtomicU64::new(0));
    let shuffled = ShuffledBlobs {
        inner: blobs,
        seed: seed.clone(),
    };
    let dir = tempfile::tempdir().unwrap();
    let mut runner = proptest::test_runner::TestRunner::new(crate::support::config());
    runner
        .run(&proptest::prelude::any::<u64>(), |s| {
            rt.block_on(async {
                let mut seen = Vec::new();
                for backend in 0..2 {
                    seed.store(s, Ordering::SeqCst);
                    let snap = if backend == 0 {
                        let e = StorageEngine::new(shuffled.clone(), MemoryIndexer::new());
                        e.rebuild_index_from_scratch()
                            .await
                            .expect("memory rebuild");
                        snapshot(&e, &czd).await
                    } else {
                        let sub = dir.path().join(format!("{s}"));
                        let e = StorageEngine::new(
                            shuffled.clone(),
                            cyphr_index_fjall::FjallIndexer::open(&sub).unwrap(),
                        );
                        e.rebuild_index_from_scratch().await.expect("fjall rebuild");
                        snapshot(&e, &czd).await
                    };
                    seen.push(snap);
                }
                proptest::prop_assert_eq!(&seen[0], &seen[1]);
                // The reference order: seed 0 on memory.
                seed.store(0, Ordering::SeqCst);
                let e = StorageEngine::new(shuffled.clone(), MemoryIndexer::new());
                e.rebuild_index_from_scratch()
                    .await
                    .expect("reference rebuild");
                proptest::prop_assert_eq!(&seen[0], &snapshot(&e, &czd).await);
                Ok(())
            })
        })
        .unwrap();
}
