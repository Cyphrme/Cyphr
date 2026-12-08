//! `CommitBundle::new` (through `WireBundle::decode_commit`): the one place
//! the shape rules of a commit are tested on raw cozies (SPEC 4.1, 4.3, 4.6.2): at least one
//! mutation transaction (`EmptyCommit`); one `typ` per transaction
//! (`MixedTransactionTyp`); exactly one coz carrying `arrow`, alone in the
//! last transaction (`CommitNotLast`, `MissingCommit`).
//!
//! The honest bundles are real commits (a genesis, a key add, a commit of
//! two mutation transactions) and every golden-corpus commit; each refusal
//! is the honest bundle with one rule broken, so the verdict is the one
//! rule's and not an accident of a hand-made fixture.

use std::path::{Path, PathBuf};

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::replay::{WireBundle, WireError};
use cyphr::signer::SoftwareSigner;
use cyphr::{Error, Key, Principal};
use serde_json::{Value, json};

const T: i64 = 1_700_000_000;
const AUTHORITY: &str = "cyphr.me";

struct Kp {
    alg: String,
    pubb: Vec<u8>,
    prv: Vec<u8>,
    tmb: coz::Thumbprint,
}

fn kp() -> Kp {
    let k = coz::Alg::ES256.generate_keypair();
    let tmb = k.alg.compute_thumbprint(&k.pub_bytes).expect("thumbprint");
    Kp {
        alg: k.alg.name().to_string(),
        pubb: k.pub_bytes,
        prv: k.prv_bytes,
        tmb,
    }
}

fn key_of(k: &Kp) -> Key {
    Key::new(k.alg.clone(), k.tmb.clone(), k.pubb.clone()).expect("key binds its tmb")
}

fn signer(k: &Kp) -> SoftwareSigner {
    SoftwareSigner::new(&k.alg, &k.prv, &k.pubb, &k.tmb)
}

fn b64(b: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(b)
}

/// `by` signs `typ` (`create` or `delete`) of `id` into the open commit.
fn stage_key(scope: &mut cyphr::CommitScope<'_>, by: &Kp, typ: &str, id: &Kp, now: i64) {
    let mut pay = json!({"alg": by.alg, "id": b64(id.tmb.as_bytes()), "now": now,
        "tmb": b64(by.tmb.as_bytes()), "typ": format!("{AUTHORITY}/cyphr/key/{typ}")});
    pay.as_object_mut().expect("object").sort_keys();
    let v = serde_json::to_vec(&pay).expect("pay");
    let (sig, cad) = coz::sign_json(&v, &by.alg, &by.prv, &by.pubb).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &by.alg).expect("czd");
    let new_key = (typ == "create").then(|| key_of(id));
    scope
        .verify_and_apply(&v, &sig, czd, new_key)
        .expect("stage");
}

/// A principal with three commits: the genesis; a key add (one mutation
/// transaction); a key add then a key delete (two mutation transactions of
/// different `typ`).
async fn honest_bundles() -> Vec<WireBundle> {
    let (alice, bob, carol) = (kp(), kp(), kp());
    let mut p = Principal::implicit(key_of(&alice))
        .await
        .expect("principal");
    p.commit_genesis(&signer(&alice), &[], T, AUTHORITY)
        .await
        .expect("genesis");
    let mut scope = p.begin_commit();
    stage_key(&mut scope, &alice, "create", &bob, T + 10);
    scope
        .finalize_with_software(&signer(&alice), T + 11, AUTHORITY)
        .await
        .expect("commit 1");
    let mut scope = p.begin_commit();
    stage_key(&mut scope, &alice, "create", &carol, T + 20);
    stage_key(&mut scope, &alice, "delete", &bob, T + 21);
    scope
        .finalize_with_software(&signer(&alice), T + 22, AUTHORITY)
        .await
        .expect("commit 2");
    (0..p.commit_count())
        .map(|i| WireBundle::of_commit(p.commit_at(i).expect("commit")))
        .collect()
}

/// The core error the shape refusal of `b` is, as its replay named it.
fn refusal(b: &WireBundle) -> Option<Error> {
    b.decode_commit().err().map(|e| match e.error {
        WireError::Shape(shape) => shape.into(),
        // No transaction at all is the empty commit.
        WireError::EmptyBundle => Error::EmptyCommit,
        WireError::Protocol(e) | WireError::Header(e) => e,
        _ => Error::MalformedPayload,
    })
}

// ---------------------------------------------------------------------------
// Accepts
// ---------------------------------------------------------------------------

/// Every generated commit is shaped like a commit, whatever its number of
/// transactions.
#[tokio::test]
async fn every_generated_commit_has_the_shape() {
    let bundles = honest_bundles().await;
    assert_eq!(bundles.len(), 3, "setup");
    assert_eq!(
        bundles[2].txs.len(),
        3,
        "setup: two mutation txs and the commit tx"
    );
    for (i, b) in bundles.iter().enumerate() {
        assert!(refusal(b).is_none(), "commit {i} refused: {:?}", refusal(b));
    }
}

fn collect_json(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).expect("read golden dir") {
        let p = e.expect("entry").path();
        if p.is_dir() {
            collect_json(&p, out);
        } else if p.extension().is_some_and(|x| x == "json") {
            out.push(p);
        }
    }
}

fn bundle_of_fixture_commit(commit: &Value) -> WireBundle {
    let txs = commit["txs"]
        .as_array()
        .expect("txs array")
        .iter()
        .map(|tx| {
            tx.as_array()
                .expect("tx array")
                .iter()
                .map(|c| serde_json::to_vec(c).expect("coz"))
                .collect()
        })
        .collect();
    WireBundle {
        txs,
        keys: vec![],
        actions: vec![],
    }
}

/// Every commit in the golden corpus whose fixture is a valid history has
/// the shape (an entry with no transactions is an action-only step and is
/// not a commit); the corpus's one empty-commit vector is refused as
/// `EmptyCommit`, the rule it is the vector for
/// (`structural_constraints/err_empty_commit.json`, `[commit-one-or-more]`).
#[test]
fn every_corpus_commit_has_the_shape() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden");
    let mut files = Vec::new();
    collect_json(&root, &mut files);
    assert!(files.len() > 40, "setup: the corpus was found");
    let mut checked = 0;
    for f in files {
        let fixture: Value =
            serde_json::from_slice(&std::fs::read(&f).expect("read")).expect("json");
        let invalid = fixture["expected"]["error"].as_str().is_some();
        let name = f.file_name().expect("name").to_string_lossy().into_owned();
        for (i, commit) in fixture["commits"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            if commit["txs"].as_array().is_some_and(Vec::is_empty) {
                if name == "err_empty_commit.json" {
                    assert!(
                        matches!(
                            refusal(&bundle_of_fixture_commit(commit)),
                            Some(Error::EmptyCommit)
                        ),
                        "{name}: the empty commit is not refused as EmptyCommit"
                    );
                    checked += 1;
                }
                continue;
            }
            if invalid {
                continue;
            }
            let refused = refusal(&bundle_of_fixture_commit(commit));
            assert!(
                refused.is_none(),
                "{name}: commit {i} is refused: {refused:?}"
            );
            checked += 1;
        }
    }
    assert!(checked > 100, "setup: {checked} corpus commits were read");
}

// ---------------------------------------------------------------------------
// Refusals: an honest commit with one rule broken.
// ---------------------------------------------------------------------------

/// No mutation transaction: the commit transaction alone, and nothing.
#[tokio::test]
async fn a_commit_with_no_mutation_is_refused() {
    for (i, mut b) in honest_bundles().await.into_iter().enumerate() {
        let commit_tx = b.txs.pop().expect("commit tx");
        b.txs = vec![commit_tx];
        assert!(
            matches!(refusal(&b), Some(Error::EmptyCommit)),
            "commit {i} with only its commit transaction: {:?}",
            refusal(&b)
        );
    }
    assert!(matches!(
        refusal(&WireBundle::default()),
        Some(Error::EmptyCommit)
    ));
}

/// A transaction of two `typ`s: the two mutation transactions of the last
/// commit, joined into one.
#[tokio::test]
async fn a_transaction_of_two_typs_is_refused() {
    let mut b = honest_bundles().await.pop().expect("commit 2");
    let second = b.txs.remove(1);
    b.txs[0].extend(second);
    assert!(
        matches!(refusal(&b), Some(Error::MixedTransactionTyp)),
        "{:?}",
        refusal(&b)
    );
}

/// The arrow coz joined to the last mutation transaction is not alone in
/// the last transaction: the transaction then holds two `typ`s.
#[tokio::test]
async fn an_arrow_coz_beside_a_mutation_is_refused() {
    for (i, mut b) in honest_bundles().await.into_iter().enumerate() {
        let commit_tx = b.txs.pop().expect("commit tx");
        b.txs.last_mut().expect("a mutation tx").extend(commit_tx);
        assert!(
            matches!(refusal(&b), Some(Error::MixedTransactionTyp)),
            "commit {i}: {:?}",
            refusal(&b)
        );
    }
}

/// Two `arrow` cozies: the commit transaction twice.
#[tokio::test]
async fn two_arrow_cozies_are_refused() {
    for (i, mut b) in honest_bundles().await.into_iter().enumerate() {
        let commit_tx = b.txs.last().expect("commit tx").clone();
        b.txs.push(commit_tx);
        assert!(
            matches!(refusal(&b), Some(Error::CommitNotLast)),
            "commit {i}: {:?}",
            refusal(&b)
        );
    }
}

/// An `arrow` coz that is not last: the commit transaction put first. The
/// bundle then also ends without one, so either named refusal is right; a
/// bundle that passes is not.
#[tokio::test]
async fn an_arrow_coz_that_is_not_last_is_refused() {
    for (i, mut b) in honest_bundles().await.into_iter().enumerate() {
        let commit_tx = b.txs.pop().expect("commit tx");
        b.txs.insert(0, commit_tx);
        assert!(
            matches!(
                refusal(&b),
                Some(Error::CommitNotLast | Error::MissingCommit)
            ),
            "commit {i}: {:?}",
            refusal(&b)
        );
    }
}

/// No `arrow` coz: the commit transaction dropped.
#[tokio::test]
async fn a_commit_with_no_arrow_is_refused() {
    for (i, mut b) in honest_bundles().await.into_iter().enumerate() {
        b.txs.pop();
        assert!(
            matches!(refusal(&b), Some(Error::MissingCommit)),
            "commit {i}: {:?}",
            refusal(&b)
        );
    }
}
