//! The staged rotation key (`<signing_key_path>.next`): its directory entry
//! is durable before the chain commits to it, and a boot discards it only
//! when its content is torn, never because it could not be read.

use std::path::{Path, PathBuf};

use cyphr_server::auth::next_key_path;
use cyphr_server::auth::principal::{KeyReconciliation, ServerPrincipal, ServerPrincipalError};

mod common;

/// A well-formed key file's bytes.
fn valid_key_bytes() -> Vec<u8> {
    let scratch = tempfile::tempdir().expect("tempdir");
    let path = common::write_signing_key(scratch.path());
    std::fs::read(path).expect("read key")
}

async fn reconcile(
    state: &cyphr_server::AppState,
    key: &Path,
) -> Result<KeyReconciliation, ServerPrincipalError> {
    ServerPrincipal::reconcile_key_file(&state.engine, key).await
}

/// Claim: `rotate-key` fsyncs the directory holding `<key>.next` after it
/// creates the file and before it renames it over the live key, so the
/// staged key's entry is durable before the chain commits to it. Red when:
/// the only directory sync of the key's directory comes after the rename.
/// Integration: real binary under strace.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "RED(staged-key-entry-is-synced): the staged key file is fsynced but the directory \
            entry of the .next file is not, before the chain commits"]
async fn rotate_key_syncs_the_directory_of_the_staged_key_before_promoting_it() {
    use common::ops::{fd_path, traced};

    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("data");
    let keys = dir.path().join("keys");
    std::fs::create_dir_all(&keys).expect("keys dir");
    let key = common::write_signing_key(&keys);
    let mut state = common::keyed_appstate(&data, &key);
    common::establish_server_principal(&mut state, &key).await;
    drop(state);

    let (out, trace) = traced(
        &data,
        &["rotate-key"],
        &["--signing-key-path", key.to_str().expect("utf8")],
        "fsync,fdatasync,openat,rename,renameat,renameat2",
    );
    assert!(
        out.status.success(),
        "rotate-key: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let created = trace
        .iter()
        .position(|l| {
            l.starts_with("openat(")
                && l.contains("signing-key.json.next\"")
                && l.contains("O_CREAT")
        })
        .expect("the staged key is created");
    let promoted = trace
        .iter()
        .position(|l| l.starts_with("rename") && l.contains(".next\""))
        .expect("the staged key is renamed over the live one");
    let keys_dir = keys
        .canonicalize()
        .expect("canonicalize")
        .to_string_lossy()
        .into_owned();
    let synced = trace.iter().enumerate().any(|(i, l)| {
        l.starts_with("fsync(")
            && fd_path(l) == Some(keys_dir.as_str())
            && i > created
            && i < promoted
    });
    assert!(
        synced,
        "no fsync of {keys_dir} between creating .next and renaming it\n{:#?}",
        trace
            .iter()
            .filter(|l| l.contains("signing-key") || l.starts_with("fsync("))
            .collect::<Vec<_>>()
    );
}

/// Claim: a `.next` whose bytes are a torn write (every proper prefix of a
/// valid key file, the empty one included) is discarded and the boot goes
/// on. Regression pin: this holds today and guards the fix against turning
/// every load failure into a refusal.
#[tokio::test]
async fn a_torn_staged_key_is_discarded_at_every_truncation_length() {
    let (state, _guard) = common::keyless_server();
    let dir = tempfile::tempdir().expect("tempdir");
    let key = dir.path().join("signing-key.json");
    let next = next_key_path(&key);
    let valid = valid_key_bytes();

    for len in 0..valid.len() {
        std::fs::write(&next, &valid[..len]).expect("stage a torn key");
        let got = reconcile(&state, &key).await;
        assert!(
            matches!(got, Ok(KeyReconciliation::Discarded)),
            "truncated to {len}: {got:?}"
        );
        assert!(!next.exists(), "the torn .next survived at length {len}");
    }
}

/// Claim: a `.next` that cannot be read (here a directory of that name, so
/// the read fails with an I/O error whoever runs the test) is reported and
/// kept, never discarded as torn. Regression pin: today the discard itself
/// fails on a directory, so this holds; it guards the fix's error path.
#[tokio::test]
async fn a_staged_key_that_cannot_be_read_as_a_file_is_reported_and_kept() {
    let (state, _guard) = common::keyless_server();
    let dir = tempfile::tempdir().expect("tempdir");
    let key = dir.path().join("signing-key.json");
    let next: PathBuf = next_key_path(&key);
    std::fs::create_dir(&next).expect("a directory named .next");

    let got = reconcile(&state, &key).await;

    assert!(
        matches!(
            got,
            Err(ServerPrincipalError::KeyFile(_) | ServerPrincipalError::Io(_))
        ),
        "{got:?}"
    );
    assert!(next.is_dir(), "the unreadable .next was removed");
}

/// Claim: a `.next` that exists but cannot be read (mode 0) is reported and
/// kept: the chain may already hold the key it carries. Red when: the load
/// error is taken for a torn write and the file is deleted. Skipped when the
/// test runs as a user that ignores file modes (the directory case above
/// covers root).
#[cfg(unix)]
#[tokio::test]
#[ignore = "RED(unreadable-staged-key-is-kept): any load error, an I/O failure included, discards \
            the staged key"]
async fn a_staged_key_with_no_read_permission_is_reported_and_kept() {
    use std::os::unix::fs::PermissionsExt;

    let (state, _guard) = common::keyless_server();
    let dir = tempfile::tempdir().expect("tempdir");
    let key = dir.path().join("signing-key.json");
    let next = next_key_path(&key);
    std::fs::write(&next, valid_key_bytes()).expect("stage a key");
    std::fs::set_permissions(&next, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    if std::fs::read(&next).is_ok() {
        return;
    }

    let got = reconcile(&state, &key).await;

    assert!(
        matches!(
            got,
            Err(ServerPrincipalError::KeyFile(_) | ServerPrincipalError::Io(_))
        ),
        "{got:?}"
    );
    assert!(next.exists(), "the unreadable .next was deleted");
}
