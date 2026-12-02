//! An invite is spent inside the write that admits the principal. The
//! engine's invited genesis write takes the token's hash and, under the
//! invite's lock, refuses a spent token, verifies the genesis completely,
//! then puts the spent record before the commit's manifest, so an admitted
//! principal always has its token spent, and a genesis the protocol refuses
//! burns nothing.
//!
//! Red before: `submit_invited_commit` does not exist.

use std::sync::atomic::{AtomicUsize, Ordering};

use cyphr::replay::WireBundle;
use cyphr_storage::Genesis;
use cyphr_storage::blob::{Blake3Hash, BlobStore, BlobStoreError, MemoryBlobStore};
use cyphr_storage::engine::{EngineError, StorageEngine};
use cyphr_storage::index::MemoryIndexer;

mod common;
use common::*;

const TOKEN: [u8; 32] = [7; 32];

/// A principal of one fresh key and its genesis commit.
async fn principal() -> (cyphr::PrincipalGenesis, Genesis, WireBundle) {
    let k = fresh_kp();
    let genesis = Genesis::Implicit(key_of(&k));
    let id = cyphr_storage::engine::genesis_principal_id(&genesis).expect("id");
    let mut p = cyphr::Principal::implicit(key_of(&k)).await.expect("p");
    p.commit_genesis(&signer_of(&k), &[], NOW, "cyphr.me")
        .await
        .expect("genesis commit");
    (id, genesis, last(&p))
}

fn engine() -> Engine {
    StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new())
}

/// Claim: an admitted invited genesis has its token spent.
#[tokio::test]
async fn an_admitted_genesis_has_its_token_spent() {
    let (id, g, bundle) = principal().await;
    let e = engine();
    e.submit_invited_commit(&id, Some(g), &bundle, &TOKEN)
        .await
        .expect("admitted");
    assert!(e.get_tip(&id).await.expect("tip").is_some());
    assert!(e.is_invite_spent(&TOKEN).await.expect("read"));
}

/// Claim: a genesis the protocol refuses leaves the token unspent and
/// usable. The refused bundle is a second commit, which has no principal to
/// extend in a fresh store.
#[tokio::test]
async fn a_refused_genesis_burns_nothing() {
    let rig = Rig::new(2).await;
    let e = engine();
    let refused = e
        .submit_invited_commit(
            &rig.id,
            Some(rig.genesis.clone()),
            &last(&rig.states[1]),
            &TOKEN,
        )
        .await;
    assert!(refused.is_err(), "a second commit is no genesis");
    assert!(!e.is_invite_spent(&TOKEN).await.expect("read"), "burned");
    let (id, g, bundle) = principal().await;
    e.submit_invited_commit(&id, Some(g), &bundle, &TOKEN)
        .await
        .expect("the token still admits");
}

/// Claim: a spent token refuses a genesis and stores nothing of it.
#[tokio::test]
async fn a_spent_token_refuses_a_genesis_and_stores_nothing() {
    let (id, g, bundle) = principal().await;
    let e = engine();
    e.spend_invite(&TOKEN).await.expect("spent");
    let refused = e.submit_invited_commit(&id, Some(g), &bundle, &TOKEN).await;
    assert!(
        matches!(refused, Err(EngineError::InviteSpent)),
        "{refused:?}"
    );
    assert!(e.get_tip(&id).await.expect("tip").is_none());
}

/// Claim: two genesis writes with one token admit exactly one.
#[tokio::test(flavor = "multi_thread")]
async fn two_concurrent_geneses_with_one_token_admit_one() {
    let (a, ga, ba) = principal().await;
    let (b, gb, bb) = principal().await;
    let e = engine();
    let (x, y) = tokio::join!(
        e.submit_invited_commit(&a, Some(ga), &ba, &TOKEN),
        e.submit_invited_commit(&b, Some(gb), &bb, &TOKEN),
    );
    assert_eq!(
        u8::from(x.is_ok()) + u8::from(y.is_ok()),
        1,
        "one admitted: {x:?} {y:?}"
    );
}

/// A blob store whose `n`th put fails.
struct FailNth {
    inner: MemoryBlobStore,
    puts: AtomicUsize,
    n: usize,
}

impl BlobStore for FailNth {
    async fn put(&self, data: &[u8]) -> Result<Blake3Hash, BlobStoreError> {
        if self.puts.fetch_add(1, Ordering::SeqCst) + 1 == self.n {
            return Err(BlobStoreError::Backend("injected write failure".into()));
        }
        self.inner.put(data).await
    }

    async fn get(&self, hash: &Blake3Hash) -> Result<Option<Vec<u8>>, BlobStoreError> {
        self.inner.get(hash).await
    }

    async fn exists(&self, hash: &Blake3Hash) -> Result<bool, BlobStoreError> {
        self.inner.exists(hash).await
    }

    async fn persist(&self) -> Result<(), BlobStoreError> {
        self.inner.persist().await
    }

    async fn iter(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<Blake3Hash, BlobStoreError>> + Send>, BlobStoreError>
    {
        self.inner.iter().await
    }
}

/// Claim: a fault at any put of an invited genesis leaves either no
/// principal (whatever the token) or the principal and its token spent,
/// never the principal with the token unspent, whether the principal is
/// read from the index or rebuilt from the blobs.
#[tokio::test]
async fn a_fault_at_any_write_never_leaves_a_principal_with_an_unspent_token() {
    for n in 1..=8 {
        let (id, g, bundle) = principal().await;
        let e = StorageEngine::new(
            FailNth {
                inner: MemoryBlobStore::new(),
                puts: AtomicUsize::new(0),
                n,
            },
            MemoryIndexer::new(),
        );
        let _ = e.submit_invited_commit(&id, Some(g), &bundle, &TOKEN).await;
        e.rebuild_index_from_scratch().await.expect("rebuild");
        let admitted = e.get_tip(&id).await.expect("tip").is_some();
        let spent = e.is_invite_spent(&TOKEN).await.expect("read");
        assert!(
            !admitted || spent,
            "a fault at put {n} left a principal with an unspent token"
        );
    }
}
