//! A restore never un-revokes a key. A naked revoke writes only a blob
//! record (the key death set), no commit, so a restore that returns the
//! store to an older state must carry the death rows of the store it
//! displaces, and a backup must notice a death row that changed during
//! its copy. The guide promises "there is no un-revoke".
//!
//! The dead key is refused on the live `/push` route (a signature by a
//! revoked key, dated at or after the cutoff, answers 401 "revoked"); the
//! same death-set lookup refuses its login, so the push refusal stands for
//! both.

use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;

use axum::http::StatusCode;
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_server::build_router;
use test_fixtures::{Pool, PoolKey};

mod common;
use common::ops::*;

/// A minute ahead of the wall clock: inside the push window, and after the
/// cutoff the revoke this server receives now will carry.
static NOW: std::sync::LazyLock<i64> = std::sync::LazyLock::new(|| {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
        + 60
});

fn prv(k: &PoolKey) -> Vec<u8> {
    Base64UrlUnpadded::decode_vec(k.prv.as_ref().expect("prv")).expect("prv b64")
}

fn pubk(k: &PoolKey) -> Vec<u8> {
    Base64UrlUnpadded::decode_vec(&k.pub_key).expect("pub b64")
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// Naked-revoke pool key `name` through the live route of the store at
/// `data`; the store is closed again on return.
async fn naked_revoke(data: &Path, key_file: &Path, pool: &Pool, name: &str) {
    let state = Arc::new(common::keyed_appstate(data, key_file));
    let k = pool.get(name).expect("pool key");
    let pay = serde_json::json!({
        "alg": k.alg, "now": *NOW, "rvk": *NOW, "tmb": k.compute_tmb_b64().expect("tmb"),
        "typ": "cyphr.me/cyphr/key/revoke",
    });
    let (sig, _) = coz::sign_json(
        &serde_json::to_vec(&pay).expect("pay"),
        &k.alg,
        &prv(k),
        &pubk(k),
    )
    .expect("sign revoke");
    let revoke = serde_json::json!({
        "pay": pay,
        "sig": Base64UrlUnpadded::encode_string(&sig),
        "keys": [{"alg": k.alg, "pub": k.pub_key}],
    });
    let (status, json) =
        common::post_json(build_router(state), "/revoke", revoke.to_string()).await;
    assert!(
        status.is_success(),
        "naked revoke of {name}: {status} {json:?}"
    );
}

/// The status and refusal text of a push to the store at `data`.
async fn push_answer(data: &Path, key_file: &Path, body: String) -> (StatusCode, String) {
    let state = Arc::new(common::keyed_appstate(data, key_file));
    let (status, json) = common::post_json(build_router(state), "/push", body).await;
    let said = json["payload"]["error"]
        .as_str()
        .or_else(|| json["error"].as_str())
        .unwrap_or_default()
        .to_string();
    (status, said)
}

fn assert_dead_key_refusal(answer: &(StatusCode, String), when: &str) {
    assert_eq!(answer.0, StatusCode::UNAUTHORIZED, "{when}: {answer:?}");
    assert!(
        answer.1.contains("revoked"),
        "{when}: not the revoked-key refusal: {answer:?}"
    );
}

/// Whether the engine of the store at `data` holds a death row for `tmb`.
async fn is_dead(data: &Path, key_file: &Path, tmb: &str) -> bool {
    let state = common::keyed_appstate(data, key_file);
    state.engine.is_revoked(tmb).await.expect("is_revoked")
}

async fn dead_count(data: &Path, key_file: &Path) -> usize {
    let state = common::keyed_appstate(data, key_file);
    state.engine.revoked_count().await.expect("revoked_count")
}

struct Scenario {
    _dir: tempfile::TempDir,
    data: PathBuf,
    key: PathBuf,
    pool: Pool,
    pr: cyphr::PrincipalGenesis,
    tmb: String,
}

impl Scenario {
    /// The golden principal's genesis pushed to a fresh store.
    async fn genesis() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("data");
        let key = common::write_signing_key(dir.path());
        let pool = common::load_pool();
        let pr = common::golden_principal_id(&pool).await;
        let first = common::build_genesis_push_body(&pool, &pr, 1_700_000_000).await;
        push_all(&data, vec![first]).await;
        let tmb = pool
            .get("golden")
            .expect("golden")
            .compute_tmb_b64()
            .expect("tmb");
        Self {
            _dir: dir,
            data,
            key,
            pool,
            pr,
            tmb,
        }
    }

    fn backup_dir(&self) -> PathBuf {
        self.data.parent().expect("parent").join("snap")
    }

    fn backup(&self) {
        let dest = self.backup_dir();
        let out = server(&self.data, &["backup"], &[dest.to_str().expect("utf8")]);
        assert!(out.status.success(), "backup: {}", text(&out));
    }

    fn restore(&self) -> Output {
        let from = self.backup_dir();
        let out = server(&self.data, &["restore"], &[from.to_str().expect("utf8")]);
        assert!(out.status.success(), "restore: {}", text(&out));
        out
    }

    async fn revoke(&self, name: &str) {
        naked_revoke(&self.data, &self.key, &self.pool, name).await;
    }

    /// A second commit signed by the golden key (the revoked one), dated
    /// after the cutoff.
    async fn dead_signers_commit(&self) -> String {
        common::build_second_commit_push_body(&self.pool, &self.pr, 1_700_000_000, *NOW).await
    }

    async fn push_dead_signers_commit(&self) -> (StatusCode, String) {
        push_answer(&self.data, &self.key, self.dead_signers_commit().await).await
    }
}

/// Claim: a key this store recorded as naked-revoked stays refused after a
/// restore of a backup taken before the revoke, and the restored store
/// keeps every commit of the backup. Red when: the restore drops the death
/// row (the key is live again and its commit is admitted). End to end: real
/// binary, live routes.
#[tokio::test]
#[ignore = "RED(restore-keeps-the-death-set): restore replaces record/ and the revoke rows of the \
            displaced store are lost, so the revoked key signs again"]
async fn restore_of_an_older_backup_keeps_a_revoked_key_dead() {
    let s = Scenario::genesis().await;
    s.backup();
    s.revoke("golden").await;
    assert_dead_key_refusal(&s.push_dead_signers_commit().await, "before the restore");

    s.restore();

    assert!(
        is_dead(&s.data, &s.key, &s.tmb).await,
        "the restore dropped the death row"
    );
    assert_dead_key_refusal(&s.push_dead_signers_commit().await, "after the restore");
    assert_eq!(
        tips(&s.data).await[0].1,
        1,
        "every commit of the backup is kept"
    );
}

/// Claim: a restore of a backup taken after the revoke also keeps the key
/// dead (no displaced row is newer). Regression pin: this holds today and
/// guards the fix against dropping the backup's own rows.
#[tokio::test]
async fn restore_of_a_backup_taken_after_the_revoke_keeps_the_key_dead() {
    let s = Scenario::genesis().await;
    s.revoke("golden").await;
    s.backup();
    s.restore();

    assert!(is_dead(&s.data, &s.key, &s.tmb).await);
    assert_dead_key_refusal(&s.push_dead_signers_commit().await, "after the restore");
}

/// Claim: the death set after a restore is the union of the backup's and
/// the displaced store's rows. Red when: only the backup's rows survive
/// (the revoke of `key_a` made after the backup is lost).
#[tokio::test]
#[ignore = "RED(restore-unions-the-death-sets): restore keeps only the backup's death rows, \
            dropping those the displaced store held"]
async fn restore_leaves_the_union_of_both_death_sets() {
    let s = Scenario::genesis().await;
    s.revoke("golden").await;
    s.backup();
    s.revoke("key_a").await;
    assert_eq!(dead_count(&s.data, &s.key).await, 2, "setup: two keys dead");

    s.restore();

    let key_a = s
        .pool
        .get("key_a")
        .expect("key_a")
        .compute_tmb_b64()
        .expect("tmb");
    assert!(is_dead(&s.data, &s.key, &s.tmb).await, "the backup's row");
    assert!(
        is_dead(&s.data, &s.key, &key_a).await,
        "the displaced store's row"
    );
    assert_eq!(dead_count(&s.data, &s.key).await, 2);
}

/// Claim: a restore that carried death rows over says so, naming the keys,
/// and does not claim "no commits lost". The wording is not pinned beyond
/// "death" and the key's thumbprint.
#[tokio::test]
#[ignore = "RED(restore-report-names-carried-deaths): the report says 'restored; no commits lost' \
            and mentions no carried death row"]
async fn restore_report_names_the_death_rows_it_carried() {
    let s = Scenario::genesis().await;
    s.backup();
    s.revoke("golden").await;

    let out = s.restore();
    let said = text(&out);

    assert!(!said.contains("no commits lost"), "{said}");
    assert!(said.to_lowercase().contains("death"), "{said}");
    assert!(said.contains(&s.tmb), "the carried key is named: {said}");
}

/// Claim: a backup whose copy holds a death row the pre-copy tally did not
/// (a naked revoke adds no commit) is refused as torn, and nothing is
/// published. Red when: only commit counts are compared and the backup is
/// published. Library-level: the window cannot be hit through the binary;
/// the real backup code runs. The opposite direction (the copy missing a
/// row the source held) cannot be built without private API; the tally
/// the fix keeps covers both.
#[tokio::test]
#[ignore = "RED(backup-checks-the-death-set): the copy is verified against commit counts only, so \
            a death row written during the copy goes unnoticed"]
async fn backup_whose_death_set_changes_during_the_copy_is_refused() {
    let s = Scenario::genesis().await;
    let dest = s.data.parent().expect("parent").join("torn");

    let result =
        cyphr_server::ops::snapshot::backup_with(&config_at(&s.data), &dest, s.revoke("key_a"))
            .await;

    assert!(
        result.is_err(),
        "a torn backup was published: {:?}",
        result.as_ref().ok()
    );
    let err = result.expect_err("refused");
    assert!(
        err.to_string().contains("changed while it was copied"),
        "{err}"
    );
    assert!(!dest.exists());
}
