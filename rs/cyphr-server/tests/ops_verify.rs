//! verify-all: an operator proves the store whole.

use std::process::Output;

mod common;
use common::ops::*;

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// Claim: verify-all passes on a whole store and counts its principals.
/// Red when: a whole store fails, or a principal goes uncounted. End to end:
/// real binary and the admission path.
#[tokio::test]
async fn a_whole_store_verifies() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("data");
    let (_, first, second) = golden_chain().await;
    let (_, alice) = alice_chain().await;
    push_all(&data, vec![first, second, alice]).await;

    let out = server(&data, &["verify-all"], &[]);
    assert!(out.status.success(), "{} {:?}", stdout(&out), out);
    assert!(stdout(&out).contains("2 principal(s) replayed, 0 failure(s)"));
}

/// Claim: verify-all names a chain whose stored blob was damaged and
/// exits non-zero, while an untouched chain is not blamed.
/// Red when: a damaged store passes. End to end: real binary on a store
/// whose blob is overwritten in place.
#[tokio::test]
async fn verify_all_names_a_corrupted_chain() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("data");
    let (golden, first, second) = golden_chain().await;
    let (alice_id, alice) = alice_chain().await;
    push_all(&data, vec![first, second, alice]).await;

    // Damage one coz blob of the golden principal's chain: overwrite the
    // first stored blob that is not a manifest.
    {
        let db = fjall::Database::builder(data.join("record").join("blobs"))
            .open()
            .expect("open blobs");
        let blobs = db
            .keyspace("blobs", fjall::KeyspaceCreateOptions::default)
            .expect("blobs keyspace");
        let mut hit = None;
        for guard in blobs.iter() {
            let (k, v) = guard.into_inner().expect("entry");
            if v.first() != Some(&0)
                && String::from_utf8_lossy(&v)
                    .contains(golden.to_string().split_once(':').expect("labelled id").1)
            {
                hit = Some(k);
                break;
            }
        }
        let key = hit.expect("a coz blob of the golden principal");
        blobs.insert(key, b"not a coz".to_vec()).expect("overwrite");
        db.persist(fjall::PersistMode::SyncAll).expect("persist");
    }

    let out = server(&data, &["verify-all"], &[]);
    assert!(
        !out.status.success(),
        "damage must fail verify-all: {}",
        stdout(&out)
    );
    let report = stdout(&out);
    assert!(report.contains("FAIL"), "{report}");
    assert!(!report.contains(&format!("FAIL {alice_id}")), "{report}");
}
