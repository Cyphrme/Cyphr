//! What core decode owns of a commit's wire form: a stated `cad` is the
//! pay's or the coz is refused, and the unsigned labels of a `keys` entry
//! (`tag`, `now`) never reach the key a decoded commit introduces; a key no
//! coz introduces, and a key given twice, are refused.

use cyphr::Principal;
use cyphr::replay::{KeyEntry, StoredCoz, WireBundle};
use test_fixtures::kit::Kp;

/// A commit's wire bundle (genesis of `a`, introducing `b`).
async fn commit() -> (WireBundle, Kp) {
    let (a, b) = (
        Kp::generate_alg(coz::Alg::Ed25519),
        Kp::generate_alg(coz::Alg::Ed25519),
    );
    let mut p = Principal::implicit(a.key()).await.expect("implicit");
    p.commit_genesis(&a.signer(), &[b.key()], 1, "cyphr.me")
        .await
        .expect("genesis commit");
    (
        WireBundle::of_commit(p.commits().last().expect("a commit")),
        b,
    )
}

/// The first coz of `bundle` as its wire object, with `member` set.
fn coz_with(bundle: &WireBundle, member: &str, value: serde_json::Value) -> Vec<u8> {
    let mut coz: serde_json::Value = serde_json::from_slice(&bundle.txs[0][0]).expect("coz");
    coz[member] = value;
    serde_json::to_vec(&coz).expect("json")
}

/// Claim: a coz whose stated `cad` is not its pay's is refused by core
/// decode, as its stated `czd` already is; the right `cad` is accepted.
///
/// Turns red while only the storage engine checks `cad`.
#[tokio::test]
async fn a_wrong_stated_cad_is_refused_in_core() {
    let (bundle, _) = commit().await;
    let plain = StoredCoz::from_wire(&bundle.txs[0][0]).expect("the plain coz decodes");
    let cad = cyphr::parsed_coz::compute_cad(plain.pay_json(), plain.alg()).expect("cad");
    let right = coz_with(&bundle, "cad", cad.to_b64().into());
    assert!(
        StoredCoz::from_wire(&right).is_ok(),
        "control: the right cad"
    );

    let wrong = coz_with(&bundle, "cad", "AAAA".into());
    assert!(
        StoredCoz::from_wire(&wrong).is_err(),
        "from_wire took a stated cad that is not the pay's"
    );
    let mut riding = bundle.clone();
    riding.txs[0][0] = wrong;
    assert!(
        riding.decode().is_err(),
        "WireBundle::decode took a stated cad that is not the pay's"
    );
}

/// Claim: the key a decoded commit introduces carries none of its entry's
/// unsigned labels: no `tag`, and a first-seen that is not the wire `now`.
/// Turns red if the labels flow through to the key.
#[tokio::test]
async fn wire_labels_do_not_reach_the_introduced_key() {
    let (mut bundle, b) = commit().await;
    const LABEL_NOW: i64 = 4_242_424_242;
    let entry = bundle
        .keys
        .iter_mut()
        .find(|k| k.tmb == b.tmb.to_b64())
        .expect("b's entry");
    entry.tag = Some("label".into());
    entry.now = Some(LABEL_NOW);

    let commit = bundle.decode_commit().expect("decodes");
    let key = commit
        .introduced_keys()
        .find(|k| k.tmb().to_b64() == b.tmb.to_b64())
        .expect("b is introduced");
    assert_eq!(key.tag(), None, "the wire tag reached the key");
    assert_ne!(
        key.first_seen(),
        LABEL_NOW,
        "the wire now became first_seen"
    );
}

/// Claim: a key entry no coz introduces, and a key entry given twice, make
/// the commit undecodable.
/// Turns red while the decode keeps entries nothing names.
#[tokio::test]
async fn a_key_no_coz_introduces_and_a_repeated_key_are_refused_in_core() {
    let (bundle, _) = commit().await;
    assert!(bundle.decode_commit().is_ok(), "control");

    let mut stray = bundle.clone();
    stray
        .keys
        .push(KeyEntry::of(&Kp::generate_alg(coz::Alg::Ed25519).key()));
    assert!(stray.decode_commit().is_err(), "a key no coz introduces");

    let mut twice = bundle.clone();
    twice.keys.push(twice.keys[0].clone());
    assert!(twice.decode_commit().is_err(), "a key entry repeated");
}
