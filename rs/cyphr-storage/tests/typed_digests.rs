//! `IndexableCommit` carries typed digests, and a commit with no commit
//! id, PR or CR is refused by every indexer instead of being stored under
//! an empty string (REWEIGH 6: the `first().cloned().unwrap_or_default()`
//! sites).
//!
//! Red at eefca3e8: does not compile. `IndexableCommit`'s `commit_ids`,
//! `prs`, `srs`, `ars` and `crs` are `Vec<String>` there and must be
//! `Vec<cyphr::state::TaggedDigest>`; `pre` and the coz `czd` are left
//! as they are by this file (`pre: None`, `czd` a string), so typing them
//! too costs it at most the `czd` line.
//!
//! Frame divergence, flagged: red test 8 requires the CR, but a genesis
//! commit has none yet (`IndexableCommit::crs` is documented empty
//! there, and the engine writes it empty). The CR is therefore required
//! here from sequence 1 on; if the frame means genesis too, the genesis
//! CR needs a design answer first.
//!
//! "The conformance suite passes for both indexers" is the existing
//! `index::conformance` suite, which `memory.rs` and `cyphr-index-fjall`
//! already run; it builds commits from strings and so moves with the
//! typed fields. This file adds what that suite cannot say: the refusal
//! of a missing digest, for both indexers.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::state::{HashAlg, TaggedDigest};
use cyphr_index_fjall::FjallIndexer;
use cyphr_storage::blob::Blake3Hash;
use cyphr_storage::index::{
    DeriveToken, IndexableCommit, IndexableCoz, Indexer, IndexerWrite, MemoryIndexer,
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
        commit_ids: vec![tag("commit")],
        sequence,
        pre: None,
        prs: vec![tag("pr")],
        srs: vec![tag("sr")],
        ars: vec![tag("ar")],
        crs: vec![tag("cr")],
        blob_hashes: vec![blob],
        cozies: vec![IndexableCoz {
            blob_hash: blob,
            czd: format!(
                "SHA-256:{}",
                Base64UrlUnpadded::encode_string(tag("czd").as_bytes())
            ),
            typ: "cyphr.me/cyphr/key/create".to_string(),
            tmb: "thumbprint".to_string(),
            alg: "Ed25519".to_string(),
            now: 1_000,
            payload: None,
        }],
        timestamp: 1_000,
        keys: Vec::new(),
        pg: Vec::new(),
        manifest: None,
    }
}

async fn holds_typed_digests_and_refuses_missing_ones<I: Indexer + IndexerWrite>(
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
    assert_eq!(tip.pr, ok.prs[0].to_string());

    for (what, edit) in [
        (
            "commit id",
            (|c: &mut IndexableCommit| c.commit_ids.clear()) as fn(&mut _),
        ),
        ("PR", |c| c.prs.clear()),
    ] {
        let indexer = make();
        let mut c = commit("b", 0);
        edit(&mut c);
        assert!(
            indexer.index_commit(&c, &token).await.is_err(),
            "a commit with no {what} was indexed"
        );
        assert!(
            indexer
                .get_tip(&c.principal_id)
                .await
                .expect("tip")
                .is_none(),
            "a refused commit left a tip"
        );
    }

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
async fn the_memory_indexer_holds_typed_digests_and_refuses_missing_ones() {
    holds_typed_digests_and_refuses_missing_ones(MemoryIndexer::new).await;
}

#[tokio::test]
async fn the_fjall_indexer_holds_typed_digests_and_refuses_missing_ones() {
    let dirs = std::sync::Mutex::new(Vec::new());
    holds_typed_digests_and_refuses_missing_ones(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let indexer = FjallIndexer::open(dir.path()).expect("indexer");
        dirs.lock().expect("lock").push(dir);
        indexer
    })
    .await;
}
