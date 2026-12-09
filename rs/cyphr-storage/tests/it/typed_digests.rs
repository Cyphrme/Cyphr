//! `IndexableCommit` carries typed digests, a commit has at least one
//! commit id and PR by type, and a commit past genesis with no CR is
//! refused by every indexer instead of being stored under an empty string
//! (REWEIGH 6: the `first().cloned().unwrap_or_default()` sites).
//!
//! Frame divergence, flagged: red test 8 requires the CR, but a genesis
//! commit has none yet (`IndexableCommit::crs` is documented empty
//! there, and the engine writes it empty). The CR is therefore required
//! here from sequence 1 on; if genesis is meant too, the genesis
//! CR needs a design answer first.
//!
//! "The conformance suite passes for both indexers" is the existing
//! `index::conformance` suite, which `memory.rs` and `cyphr-index-fjall`
//! already run; it builds commits from strings and so moves with the
//! typed fields. This file adds what that suite cannot say: the refusal
//! of a missing CR, for both indexers, and of an empty id list.

use cyphr::state::{HashAlg, TaggedDigest};
use cyphr_index_fjall::FjallIndexer;
use cyphr_storage::blob::Blake3Hash;
use cyphr_storage::index::{
    DeriveToken, IndexableCommit, IndexableCoz, Indexer, IndexerWrite, MemoryIndexer, NonEmpty,
};

fn digest(seed: &str) -> TaggedDigest {
    let mut bytes = vec![0u8; 32];
    blake3::Hasher::new()
        .update(seed.as_bytes())
        .finalize_xof()
        .fill(&mut bytes);
    TaggedDigest::new(HashAlg::Sha256, bytes).expect("32 bytes is a SHA-256 digest")
}

fn commit(name: &str, sequence: u64) -> IndexableCommit {
    let id = cyphr::PrincipalGenesis::from_digest(HashAlg::Sha256, vec![7; 32]).expect("id");
    let blob =
        Blake3Hash::from_bytes(*blake3::hash(format!("{name}{sequence}").as_bytes()).as_bytes());
    let tag = |what: &str| digest(&format!("{what}-{name}-{sequence}"));
    IndexableCommit {
        principal_id: id,
        commit_ids: NonEmpty::one(tag("commit")),
        sequence,
        pre: None,
        prs: NonEmpty::one(tag("pr")),
        srs: vec![tag("sr")],
        ars: vec![tag("ar")],
        crs: vec![tag("cr")],
        blob_hashes: vec![blob],
        cozies: vec![IndexableCoz {
            blob_hash: blob,
            czd: tag("czd"),
            typ: "cyphr.me/cyphr/key/create".to_string(),
            tmb: coz::Thumbprint::from_bytes(b"thumbprint".to_vec()),
            alg: coz::Alg::Ed25519,
            now: 1_000,
            payload: None,
        }],
        timestamp: 1_000,
        keys: Vec::new(),
        pg: Vec::new(),
        manifest: None,
    }
}

async fn holds_typed_digests_and_refuses_a_missing_cr<I: Indexer + IndexerWrite>(
    make: impl Fn() -> I,
) {
    let token = DeriveToken::for_conformance_tests();

    let indexer = make();
    let ok = commit("a", 0);
    indexer
        .index_commit(&ok, &token)
        .await
        .expect("a whole commit");
    let tip = indexer
        .get_tip(&ok.principal_id)
        .await
        .expect("tip")
        .expect("a tip");
    assert_eq!(tip.pr, *ok.prs.first());

    let indexer = make();
    indexer
        .index_commit(&commit("c", 0), &token)
        .await
        .expect("genesis");
    let mut next = commit("c", 1);
    next.crs.clear();
    assert!(
        indexer.index_commit(&next, &token).await.is_err(),
        "a commit past genesis with no CR was indexed"
    );
}

#[tokio::test]
async fn the_memory_indexer_holds_typed_digests_and_refuses_a_missing_cr() {
    holds_typed_digests_and_refuses_a_missing_cr(MemoryIndexer::new).await;
}

#[tokio::test]
async fn the_fjall_indexer_holds_typed_digests_and_refuses_a_missing_cr() {
    let dirs = std::sync::Mutex::new(Vec::new());
    holds_typed_digests_and_refuses_a_missing_cr(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let indexer = FjallIndexer::open(dir.path()).expect("indexer");
        dirs.lock().expect("lock").push(dir);
        indexer
    })
    .await;
}

/// A commit's id and PR lists cannot be empty: not to construct, and not
/// from a stored record, whose JSON array is the list's whole form.
#[test]
fn a_commit_id_list_cannot_be_empty() {
    assert!(NonEmpty::<TaggedDigest>::new(Vec::new()).is_err());
    assert!(serde_json::from_str::<NonEmpty<TaggedDigest>>("[]").is_err());
}
