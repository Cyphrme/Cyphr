//! Stored formats are versioned, and an incompatible one is refused with a
//! typed error rather than read as if it were current.
//!
//! Conventions pinned here: a JSON document carries a top-level integer `v`;
//! a refusal is a typed `UnsupportedVersion` variant of the format's own
//! error enum, pinned by `matches!` on the variant and its offending number
//! (only the plain-serde path flattens it to a message). An index is a
//! rebuildable cache (I1), so an OLD or MISSING index version is discarded
//! and rebuilt from the blob store, never refused; only the blob store's
//! own legacy layout is refused, naming the offline re-ingest.
//!
//! Each test states the claim it backs and the defect that turns it red.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_blob_fjall::FjallBlobStore;
use cyphr_index_fjall::FjallIndexer;
use cyphr_storage::blob::{Blake3Hash, BlobStore, MemoryBlobStore};
use cyphr_storage::engine::{QuarantineReason, StorageEngine};
use cyphr_storage::index::{IndexableCommit, IndexableCoz, Indexer, MemoryIndexer, NonEmpty};
use cyphr_storage::{BundleError, CommitEntry, Genesis};
use fjall::{Database, KeyspaceCreateOptions, PersistMode};
use test_fixtures::PushWire as _;

type Durable =
    StorageEngine<FjallBlobStore, FjallIndexer, cyphr_blob_fjall::storage_fjall::FjallStorage>;

/// A bundle line as the CLI's `export` writes it.
fn entry() -> CommitEntry {
    CommitEntry {
        commit_id: Some(test_fixtures::td("c")),
        auth_root: Some(test_fixtures::td("a")),
        sr: Some(test_fixtures::td("s")),
        pr: Some(test_fixtures::td("p")),
        ..CommitEntry::default()
    }
}

/// Claim: an exported bundle line states the format version it was written
/// at, and a reader refuses a line from a version it does not know -- both
/// through `from_json` and through the plain `serde_json::from_str` the CLI
/// `import` uses. Turns red on a writer that stamps nothing, or a reader that
/// accepts any `v` (including the unknown 0 and 99).
#[test]
fn version_bundle_unknown_is_refused() {
    let line = entry().to_json().expect("serialize");
    let mut doc: serde_json::Value = serde_json::from_str(&line).expect("json");
    assert!(
        doc["v"].is_u64(),
        "a bundle line must be stamped with a numeric `v`: {line}"
    );
    CommitEntry::from_json(&line).expect("the current version round-trips");
    for unknown in [0u64, 99] {
        doc["v"] = unknown.into();
        let text = doc.to_string();
        let via_json = CommitEntry::from_json(&text).err();
        assert!(
            matches!(via_json, Some(BundleError::UnsupportedVersion { found, .. }) if found == unknown),
            "bundle v={unknown} must be refused as UnsupportedVersion: {via_json:?}"
        );
        // Through plain serde the typed error is flattened to its message,
        // which names the variant (no typed path exists across serde).
        let via_serde = format!("{:?}", serde_json::from_str::<CommitEntry>(&text).err());
        assert!(
            via_serde.contains("UnsupportedVersion") && via_serde.contains(&unknown.to_string()),
            "bundle v={unknown} must be refused as UnsupportedVersion: {via_serde}"
        );
    }
}

// ---- legacy index: discarded and rebuilt from blobs ----------------------

fn golden(name: &str) -> serde_json::Value {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("repo root")
        .join("tests/golden/lifecycle")
        .join(format!("{name}.json"));
    serde_json::from_str(&std::fs::read_to_string(&path).expect("golden")).expect("json")
}

fn genesis_of(fx: &serde_json::Value) -> Genesis {
    let k = &fx["genesis_keys"][0];
    let b = |f: &str| Base64UrlUnpadded::decode_vec(k[f].as_str().unwrap()).unwrap();
    Genesis::Implicit(
        cyphr::Key::new(
            k["alg"].as_str().unwrap().to_string(),
            coz::Thumbprint::from_bytes(b("tmb")),
            b("pub"),
        )
        .expect("key binds its tmb"),
    )
}

/// Wire blobs for a fixture commit: each key-introducing coz carries its key.
fn wire_blobs(commit: &serde_json::Value) -> cyphr::replay::WireBundle {
    CommitEntry::from_json(&commit.to_string())
        .expect("fixture line")
        .bundle()
}

/// An id no principal owns, whose row stands in for one an old build wrote.
fn stale_id() -> cyphr::PrincipalGenesis {
    cyphr::PrincipalGenesis::from_digest(cyphr::HashAlg::Sha256, vec![9; 32]).expect("valid id")
}

fn open_durable(dir: &std::path::Path) -> Durable {
    let db = Database::builder(dir.join("db")).open().expect("open db");
    let blobs = FjallBlobStore::from_database(db.clone()).expect("blob store");
    let index =
        FjallIndexer::open(&dir.join("index")).expect("an index of ANY older version opens");
    StorageEngine::with_log_factory(
        blobs,
        index,
        cyphr_blob_fjall::EmlLogs::new(db.clone()).expect("logs"),
    )
}

/// Rewrite the index's meta record to `version` (`None` removes it, as a
/// store from before versions were recorded would look) and plant a derived
/// row only an old build could have written.
fn age_index(index_dir: &std::path::Path, version: Option<u64>) {
    let db = Database::builder(index_dir).open().expect("raw open");
    let open = |n: &str| db.keyspace(n, KeyspaceCreateOptions::default).expect(n);
    let meta = open("index_meta");
    match version {
        Some(v) => {
            let raw = meta.get(b"index-meta").unwrap().expect("a stamped record");
            let mut rec: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            rec["version"] = v.into();
            meta.insert(b"index-meta", serde_json::to_vec(&rec).unwrap())
                .unwrap();
        },
        None => meta.remove(b"index-meta").unwrap(),
    }
    open("index_tips")
        .insert(
            stale_id().to_string().as_bytes(),
            b"written by an older schema",
        )
        .unwrap();
    db.persist(PersistMode::SyncAll).expect("persist");
}

/// Claim: an index written by an older schema (version 1 or 2, or no version
/// at all) is a stale cache: opening it discards its derived rows -- none is
/// served -- and rebuilding from the blob store brings back the identical
/// tip, which then survives a reopen at the current version. Turns red on an
/// `open` that serves the old rows (no version check) or refuses the store
/// instead of rebuilding it. End-to-end over real durable backends.
#[tokio::test]
async fn legacy_store_index_is_rebuilt_from_blobs() {
    let fx = golden("freeze_create_transitions_to_frozen");
    let genesis = genesis_of(&fx);
    let pid = cyphr_storage::engine::genesis_pg(&genesis).expect("id");
    let dir = tempfile::tempdir().expect("tempdir");

    let engine = open_durable(dir.path());
    for commit in fx["commits"].as_array().unwrap() {
        let blobs = wire_blobs(commit);
        engine
            .push_wire(&pid, Some(genesis.clone()), &blobs)
            .await
            .expect("ingest");
    }
    let tip = engine
        .get_tip(&pid)
        .await
        .unwrap()
        .expect("tip after ingest");
    drop(engine);

    for aged in [Some(1), Some(2), Some(3), None] {
        age_index(&dir.path().join("index"), aged);
        {
            let index = FjallIndexer::open(&dir.path().join("index")).expect("opens");
            let stale = index.get_tip(&stale_id()).await;
            assert!(
                matches!(stale, Ok(None)),
                "version {aged:?}: a row from an old schema was served: {stale:?}"
            );
        }
        let engine = open_durable(dir.path());
        engine
            .rebuild_index_from_scratch()
            .await
            .expect("rebuild from blobs");
        assert_eq!(
            engine.get_tip(&pid).await.unwrap(),
            Some(tip.clone()),
            "version {aged:?}"
        );
        drop(engine);
        let reopened = open_durable(dir.path());
        assert_eq!(
            reopened.get_tip(&pid).await.unwrap(),
            Some(tip.clone()),
            "after reopen"
        );
    }
}

// ---- legacy blob store: refused ------------------------------------------

fn digest(tag: u8) -> cyphr::state::TaggedDigest {
    format!(
        "SHA-256:{}",
        char::from(b'A' + tag % 26).to_string().repeat(42) + "A"
    )
    .parse()
    .expect("a labelled digest")
}

/// Claim: a blob store still in the pre-H1F shared-manifest layout (a
/// manifest posing as a wire blob) is never read as a manifest: it is
/// quarantined and the rebuild continues, so a blob pushed in that shape
/// cannot halt every rebuild.
#[tokio::test]
async fn a_manifest_posing_as_a_wire_blob_is_quarantined_not_read() {
    let hash = Blake3Hash::from_bytes([7; 32]);
    let commit = IndexableCommit {
        pg: cyphr::PrincipalGenesis::from_digest(cyphr::HashAlg::Sha256, vec![1; 32])
            .expect("valid id"),
        commit_ids: NonEmpty::one(digest(2)),
        sequence: 0,
        pre: None,
        prs: NonEmpty::one(digest(3)),
        srs: vec![digest(4)],
        ars: vec![digest(5)],
        crs: vec![digest(6)],
        blob_hashes: vec![hash],
        cozies: vec![IndexableCoz {
            blob_hash: hash,
            czd: digest(7),
            typ: "cyphr.me/cyphr/key/create".into(),
            tmb: coz::Thumbprint::from_bytes(b"thumbprint".to_vec()),
            alg: coz::Alg::Ed25519,
            now: 1,
            payload: None,
        }],
        timestamp: 1,
        keys: Vec::new(),
        pg_variants: Vec::new(),
        manifest: None,
    };
    let engine = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    let legacy = serde_json::json!({"kind": "cyphr-storage/commit-manifest/v2", "commit": commit});
    BlobStore::put(engine.blob_store(), &serde_json::to_vec(&legacy).unwrap())
        .await
        .unwrap();

    let report = engine
        .rebuild_index_with_report()
        .await
        .expect("a manifest-shaped blob does not fail the rebuild");
    assert_eq!(report.indexed, 0, "it was read as a manifest");
    assert!(
        report
            .quarantined
            .iter()
            .any(|q| matches!(q.reason, QuarantineReason::Malformed(_))),
        "it is quarantined: {:?}",
        report.quarantined
    );
}

// ---- unknown engine blob version: reported, never skipped -----------------

/// A blob in the engine's own keyspace whose version this build
/// does not know (a newer engine's `commit-manifest/v2`, `action-manifest/v2`
/// and so on) is not a wire blob. A rebuild that skipped it would report a
/// clean store with those principals missing (R6), so each is quarantined
/// as `Unsupported`, naming itself, while the rest of the store is indexed.
/// Turns red if any is silently skipped.
#[tokio::test]
async fn unknown_engine_blob_version_is_quarantined() {
    use cyphr_storage::engine::QuarantineReason;

    let fx = golden("freeze_create_transitions_to_frozen");
    let genesis = genesis_of(&fx);
    let pid = cyphr_storage::engine::genesis_pg(&genesis).expect("id");
    let engine = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
    for commit in fx["commits"].as_array().unwrap() {
        engine
            .push_wire(&pid, Some(genesis.clone()), &wire_blobs(commit))
            .await
            .expect("ingest");
    }
    let tip = engine.get_tip(&pid).await.unwrap().expect("tip");

    let mut planted = Vec::new();
    for kind in [
        "commit-manifest",
        "branch-manifest",
        "action-manifest",
        "revoke-record",
    ] {
        let mut blob = format!("\0cyphr-storage/{kind}/v9\0").into_bytes();
        blob.extend_from_slice(b"{}");
        planted.push(engine.blob_store().put(&blob).await.expect("put"));
    }

    let report = engine.rebuild_index_with_report().await.expect("rebuild");
    for hash in &planted {
        assert!(
            report.quarantined.iter().any(
                |q| q.manifest == *hash && matches!(q.reason, QuarantineReason::Unsupported(_))
            ),
            "{hash} of an unknown version was not quarantined: {:?}",
            report.quarantined
        );
    }
    assert_eq!(
        engine.get_tip(&pid).await.unwrap(),
        Some(tip),
        "the honest principal still rebuilds"
    );
}

// ---- the manifest's bytes ------------------------------------------------

/// Claim (I1): a commit as the engine embeds it in its durable manifest
/// encodes to fixed bytes, whatever types its members are held as: the
/// manifests already stored must keep reading, and a rebuild must write what
/// the first ingest wrote.
///
/// Turns red if a member is renamed, reordered, or serialises in another
/// form (a digest not as its labelled string, an algorithm not by name, a
/// thumbprint not as base64url).
#[tokio::test]
async fn an_indexable_commit_keeps_its_stored_bytes() {
    let hash = Blake3Hash::from_bytes([7; 32]);
    let commit = IndexableCommit {
        pg: cyphr::PrincipalGenesis::from_digest(cyphr::HashAlg::Sha256, vec![1; 32])
            .expect("valid id"),
        commit_ids: NonEmpty::one(digest(2)),
        sequence: 1,
        pre: Some(digest(8)),
        prs: NonEmpty::one(digest(3)),
        srs: vec![digest(4)],
        ars: vec![digest(5)],
        crs: vec![digest(6)],
        blob_hashes: vec![hash],
        cozies: vec![IndexableCoz {
            blob_hash: hash,
            czd: digest(7),
            typ: "cyphr.me/cyphr/key/create".into(),
            tmb: serde_json::from_str("\"dGh1bWJwcmludGRHaHRZbkJ5YVc1MFpHaHQ\"")
                .expect("base64url"),
            alg: coz::Alg::Ed25519,
            now: 1,
            payload: None,
        }],
        timestamp: 1,
        keys: Vec::new(),
        pg_variants: Vec::new(),
        manifest: None,
    };
    assert_eq!(
        serde_json::to_string(&commit).expect("json"),
        r#"{"principal_id":"SHA-256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","commit_ids":["SHA-256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA"],"sequence":1,"pre":"SHA-256:IIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIA","prs":["SHA-256:DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDA"],"srs":["SHA-256:EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEA"],"ars":["SHA-256:FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA"],"crs":["SHA-256:GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGA"],"blob_hashes":[[7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7]],"cozies":[{"blob_hash":[7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7],"czd":"SHA-256:HHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHA","typ":"cyphr.me/cyphr/key/create","tmb":"dGh1bWJwcmludGRHaHRZbkJ5YVc1MFpHaHQ","alg":"Ed25519","now":1,"payload":null}],"timestamp":1,"keys":[],"pg":[]}"#
    );
}

/// Reading `stored` as a `T` and writing it back gives `stored`, byte for
/// byte: the record keeps reading as written and a rebuild writes what the
/// first ingest wrote, whatever types the fields are held as.
fn assert_keeps_its_stored_bytes<T>(stored: &str)
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    let read: T = serde_json::from_str(stored).expect("the stored bytes read");
    assert_eq!(serde_json::to_string(&read).expect("write"), stored);
}

/// Claim (I1): the pins a commit's manifest embeds, nested through `via`,
/// encode to the bytes manifests already stored hold: a member and a `b`
/// as labelled digest strings, `via` an array of the same.
///
/// Turns red if a member is renamed or reordered, a digest is written in
/// another spelling, or `via` is dropped when empty.
#[test]
fn an_embedded_pin_keeps_its_stored_bytes() {
    assert_keeps_its_stored_bytes::<cyphr_storage::engine::EmbeddedPin>(
        r#"{"member":"SHA-256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","b":"SHA-256:AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI","via":[{"member":"SHA-256:AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM","b":"SHA-256:BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ","via":[]}]}"#,
    );
}

/// Claim (I1): a manifest's `kind` is written as the string it always was,
/// for a chain commit, a retained branch and a batch of actions, so a store
/// written by one build rebuilds under the next.
///
/// Turns red if a kind is renamed, or written as another shape than the
/// bare string.
#[test]
fn a_manifest_kind_keeps_its_stored_bytes() {
    let commit = r#"{"principal_id":"SHA-256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","commit_ids":["SHA-256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA"],"sequence":1,"pre":"SHA-256:IIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIA","prs":["SHA-256:DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDA"],"srs":["SHA-256:EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEA"],"ars":["SHA-256:FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA"],"crs":["SHA-256:GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGA"],"blob_hashes":[[7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7]],"cozies":[{"blob_hash":[7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7],"czd":"SHA-256:HHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHA","typ":"cyphr.me/cyphr/key/create","tmb":"dGh1bWJwcmludGRHaHRZbkJ5YVc1MFpHaHQ","alg":"Ed25519","now":1,"payload":null}],"timestamp":1,"keys":[],"pg":[]}"#;
    for kind in ["commit-manifest", "branch-manifest"] {
        assert_keeps_its_stored_bytes::<cyphr_storage::engine::CommitManifest>(&format!(
            r#"{{"kind":"cyphr-storage/{kind}/v2","commit":{commit},"shape":{{"actions":0,"txs":[1]}},"seen":1}}"#
        ));
    }
    assert_keeps_its_stored_bytes::<cyphr_storage::engine::ActionManifest>(
        r#"{"kind":"cyphr-storage/action-manifest/v2","principal_id":"SHA-256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","blob_hashes":[]}"#,
    );
}

/// Claim (I1): a pin record encodes to fixed bytes in both of its states: a
/// pinned URL (its principal and the evidence it rests on) and a
/// forgetting (a `null` principal and an empty evidence string).
///
/// Turns red if the two states are written as a different shape, or a
/// field is renamed, reordered or dropped.
#[test]
fn a_pin_record_keeps_its_stored_bytes() {
    assert_keeps_its_stored_bytes::<cyphr_storage::engine::PinRecord>(
        r#"{"url":"https://a.example","seq":3,"pg":"SHA-256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","evidence":"eyJwYXkiOnt9fQ"}"#,
    );
    assert_keeps_its_stored_bytes::<cyphr_storage::engine::PinRecord>(
        r#"{"url":"https://a.example","seq":4,"pg":null,"evidence":""}"#,
    );
}

/// Claim: an exported bundle line encodes to fixed bytes, a line with every
/// root and a line that records none (a Dead commit's `null` roots, no PR as
/// the empty string), so a file exported by one build imports into the next.
///
/// Turns red if a member is renamed, reordered or re-typed, or a missing
/// root is written other than as `null` (AR, SR) or `""` (PR).
#[test]
fn an_exported_commit_line_keeps_its_stored_bytes() {
    let digest = |n: u8| format!("SHA-256:{}", Base64UrlUnpadded::encode_string(&[n; 32]));
    let line = |ar: Option<u8>, sr: Option<u8>, pr: Option<u8>| {
        let root = |d: Option<u8>| d.map_or("null".to_owned(), |n| format!("\"{}\"", digest(n)));
        format!(
            r#"{{"v":2,"txs":[],"keys":[],"commit_id":"{}","ar":{},"sr":{},"pr":"{}"}}"#,
            digest(9),
            root(ar),
            root(sr),
            pr.map_or(String::new(), digest)
        )
    };
    for stored in [line(Some(1), Some(2), Some(3)), line(None, None, None)] {
        let read = CommitEntry::from_json(&stored).expect("the stored line reads");
        assert_eq!(read.to_json().expect("write"), stored);
    }
}
