//! A save interrupted after its temp file was written must not block the
//! next save. Before 645bb23f the temp name was the process id alone and
//! created exclusively, so a file left by a crash under a recycled pid
//! refused every later save.
//!
//! The stale file is left under that old name, which is the one a recycled
//! pid reproduces. Observed red with 645bb23f's change reverted in a
//! scratch copy: the second `generate` fails creating the temp file.

use cyphr_keystore::{JsonKeyStore, KeyBackend};

#[test]
fn a_stale_temp_file_does_not_block_the_next_save() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let mut ks = JsonKeyStore::open(&path).unwrap();
    let first = ks.generate("Ed25519", None).unwrap().tmb;

    let stale = dir
        .path()
        .join(format!(".keys.json.tmp{}", std::process::id()));
    std::fs::write(&stale, b"{ torn").unwrap();

    let second = ks
        .generate("Ed25519", None)
        .expect("a stale temp file must not refuse the save")
        .tmb;

    let reopened = JsonKeyStore::open(&path).unwrap();
    reopened.public(&first).expect("the earlier key survives");
    reopened.public(&second).expect("the new key was saved");

    // Whatever the save did with the stale file, it left none of its own.
    let leftovers = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp") && dir.path().join(n) != stale)
        .collect::<Vec<_>>();
    assert!(leftovers.is_empty(), "save left temp files: {leftovers:?}");
}
