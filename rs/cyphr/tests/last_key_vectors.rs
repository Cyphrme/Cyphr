//! Last-key corpus: the vectors of `tests/intents/last_key.toml` as the
//! golden files must state them. `golden_fixtures.rs` replays each vector
//! and compares its `expected`; this file pins what a vector must say that
//! a replay of a wrongly generated one would still accept: which key
//! finalizes the commit, which refusal it expects, and the Key Root it
//! expects, computed here from the pool's thumbprints and not read back from
//! the principal.
//!
//! Red until the corpus is regenerated: the vectors do not exist, and the generator has no
//! `finalizer` yet (the refusing vectors need a closing `commit/create` signed by a key the
//! commit retired).

use std::path::PathBuf;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::Value;
use test_fixtures::Pool;

fn tests_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("repository root")
        .join("tests")
}

fn pool() -> Pool {
    Pool::load(&tests_dir().join("keys").join("pool.toml")).expect("pool")
}

fn vector(name: &str) -> Value {
    let path = tests_dir()
        .join("golden/last_key")
        .join(format!("{name}.json"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "vector {name} is missing ({e}): regenerate with `fixture-gen generate -r \
             tests/intents tests/golden`"
        )
    });
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name}: not JSON: {e}"))
}

fn tmb_of(pool: &Pool, key: &str) -> String {
    pool.get(key)
        .unwrap_or_else(|| panic!("pool key {key}"))
        .compute_tmb_b64()
        .expect("tmb")
}

/// The last coz of the last line of `v`: the one a replay judges last.
fn closing_coz(name: &str, v: &Value) -> Value {
    v["commits"]
        .as_array()
        .and_then(|c| c.last())
        .and_then(|line| line["txs"].as_array())
        .and_then(|txs| txs.last())
        .and_then(|tx| tx.as_array())
        .and_then(|tx| tx.last())
        .cloned()
        .unwrap_or_else(|| panic!("{name}: the last line has no closing coz"))
}

/// `(vector, finalizer, expected error)`: the finalizer's `commit/create`
/// closes the last line; a `Some` error is the refusal the vector pins.
const FINALIZERS: &[(&str, &str, Option<&str>)] = &[
    (
        "replaced_key_finalizing_is_refused",
        "golden",
        Some("UnknownKey"),
    ),
    ("replaced_key_new_key_finalizes", "key_a", None),
    (
        "self_revoked_key_finalizing_is_refused",
        "key_a",
        Some("KeyRevoked"),
    ),
    ("self_revoked_key_other_key_finalizes", "golden", None),
    (
        "self_deleted_key_finalizing_is_refused",
        "key_a",
        Some("UnknownKey"),
    ),
    (
        "delete_other_and_self_then_other_finalizing_is_refused",
        "key_a",
        Some("UnknownKey"),
    ),
    (
        "only_key_self_revoke_is_refused",
        "golden",
        Some("KeyRevoked"),
    ),
    (
        "only_key_self_delete_is_refused",
        "golden",
        Some("UnknownKey"),
    ),
    ("revoked_key_stays_in_key_root", "golden", None),
    ("deleted_key_leaves_key_root", "golden", None),
];

/// Each vector closes its last line with a `commit/create` signed by the key
/// its intent names, and states the refusal (or none) the rule gives. A
/// vector the generator closed with its own choice of finalizer, or with no
/// `commit/create`, fails here though a replay might accept it.
#[test]
fn every_vector_is_closed_by_its_named_finalizer_and_states_its_refusal() {
    let pool = pool();
    for &(name, finalizer, error) in FINALIZERS {
        let v = vector(name);
        let coz = closing_coz(name, &v);
        let pay = &coz["pay"];
        assert!(
            pay["typ"]
                .as_str()
                .is_some_and(|t| t.ends_with("/commit/create")),
            "{name}: the last coz is {:?}, not a commit/create",
            pay["typ"]
        );
        assert_eq!(
            pay["tmb"].as_str(),
            Some(tmb_of(&pool, finalizer).as_str()),
            "{name}: the commit/create is not signed by {finalizer}"
        );
        assert_eq!(
            v["expected"]["error"].as_str(),
            error,
            "{name}: the expected refusal"
        );
    }
}

/// The Key Root a vector expects, over the pool keys `names`, as the
/// protocol builds it from thumbprints.
fn expected_kr(pool: &Pool, names: &[&str]) -> String {
    let keys: Vec<cyphr::Key> = names
        .iter()
        .map(|n| pool.get(n).expect("pool key").key().expect("key"))
        .collect();
    let alg = keys[0].hash_alg();
    // SPEC 3.7: sort, promote a lone digest, otherwise hash the concatenation.
    let mut leaves: Vec<Vec<u8>> = keys.iter().map(|k| k.tmb().as_bytes().to_vec()).collect();
    leaves.sort();
    let root = match leaves.as_slice() {
        [only] => only.clone(),
        _ => alg.hash_bytes(&leaves.concat()).to_vec(),
    };
    format!("{alg}:{}", Base64UrlUnpadded::encode_string(&root))
}

/// After a revoke the Key Root still contains the revoked key's thumbprint:
/// it is the root over both keys. After a delete it is the root over the
/// held key alone. The two differ.
#[test]
fn a_revoke_keeps_the_thumbprint_in_the_key_root_and_a_delete_drops_it() {
    let pool = pool();
    let revoked = vector("revoked_key_stays_in_key_root");
    let deleted = vector("deleted_key_leaves_key_root");
    let (kept, dropped) = (
        expected_kr(&pool, &["golden", "key_a"]),
        expected_kr(&pool, &["golden"]),
    );
    assert_ne!(kept, dropped);
    assert_eq!(
        revoked["expected"]["kr"].as_str(),
        Some(kept.as_str()),
        "revoked_key_stays_in_key_root: expected kr"
    );
    assert_eq!(
        deleted["expected"]["kr"].as_str(),
        Some(dropped.as_str()),
        "deleted_key_leaves_key_root: expected kr"
    );
}
