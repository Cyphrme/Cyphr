//! What core decode owns of a commit's wire form: a stated `cad` is the
//! pay's or the coz is refused, and the unsigned labels of a `keys` entry
//! (`tag`, `now`) never reach the key a decoded commit introduces; a key no
//! coz introduces, and a key given twice, are refused.

use cyphr::Principal;
use cyphr::replay::{KeyEntry, StoredCoz, WireBundle, WireError};
use proptest::prelude::*;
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
        matches!(StoredCoz::from_wire(&wrong), Err(WireError::CadMismatch)),
        "from_wire took a stated cad that is not the pay's"
    );
    let mut riding = bundle.clone();
    riding.txs[0][0] = wrong;
    let refused = riding.decode().expect_err("a cad that is not the pay's");
    assert!(
        matches!(
            (refused.coz, refused.error),
            (Some(0), WireError::CadMismatch)
        ),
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
    assert_eq!(
        key.first_seen(),
        0,
        "a decoded key has no first-seen: the signed `now` of its coz sets it at replay"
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
    let foreign = KeyEntry::of(&Kp::generate_alg(coz::Alg::Ed25519).key());
    stray.keys.push(foreign.clone());
    let refused = stray.decode_commit().expect_err("a key no coz introduces");
    assert!(
        matches!(&refused.error, WireError::StrayKey { tmb } if *tmb == foreign.tmb),
        "{refused:?}"
    );

    let mut twice = bundle.clone();
    twice.keys.push(twice.keys[0].clone());
    let refused = twice.decode_commit().expect_err("a key entry repeated");
    assert!(
        matches!(&refused.error, WireError::DuplicateKeyEntry { tmb } if *tmb == twice.keys[0].tmb),
        "{refused:?}"
    );
}

/// `blob` (a wire coz) with `extras` added as members, its members rotated
/// by `turn` and, when `spaced`, whitespace between the pay's tokens. The
/// pay's members are never re-ordered or re-spelled.
fn reshaped(blob: &[u8], extras: &[(&str, String)], turn: usize, spaced: bool) -> Vec<u8> {
    use serde_json::value::RawValue;
    let members: std::collections::HashMap<String, Box<RawValue>> =
        serde_json::from_slice(blob).expect("a coz object");
    let mut all: Vec<(String, String)> = ["pay", "sig"]
        .iter()
        .map(|k| ((*k).to_owned(), members[*k].get().to_owned()))
        .collect();
    if spaced {
        // Whitespace between the pay's tokens: Coz's `cad` hashes the
        // compacted pay, so this is the same signed coz.
        all[0].1 = all[0].1.replace(",\"", " , \"").replace("\":", "\" : ");
    }
    all.extend(extras.iter().map(|(k, v)| ((*k).to_owned(), v.clone())));
    let len = all.len();
    all.rotate_left(turn % len);
    let body: Vec<String> = all.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
    format!("{{{}}}", body.join(",")).into_bytes()
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Claim: a commit has one stored form whatever unsigned material travels
    /// with it. The key entries' `tag` and `now`, a coz's extra members (a
    /// `key` sidecar, a correct `cad` or `czd`, an application member) and
    /// the order of a coz's members, and whitespace in its pay, never reach `to_wire`: decoding the
    /// variant and writing it gives the bytes the plain commit writes.
    ///
    /// Turns red if `to_wire` carries any of them (a stated `czd`, a
    /// sidecar, a label).
    #[test]
    fn the_stored_form_does_not_depend_on_unsigned_material(
        with_key in any::<bool>(),
        with_cad in any::<bool>(),
        with_czd in any::<bool>(),
        with_app in any::<bool>(),
        spaced in any::<bool>(),
        turn in 0usize..6,
        tag in proptest::option::of("[a-z]{0,8}"),
        now in proptest::option::of(any::<i64>()),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread().build().expect("runtime");
        let (bundle, _) = rt.block_on(commit());
        let plain = bundle.decode_commit().expect("plain decodes").to_wire();
        let sidecar = serde_json::to_string(&bundle.keys[0]).expect("key json");

        let mut varied = bundle.clone();
        for tx in &mut varied.txs {
            for blob in tx {
                let coz = StoredCoz::from_wire(blob).expect("a coz");
                let cad = cyphr::parsed_coz::compute_cad(coz.pay_json(), coz.alg()).expect("cad");
                let mut extras: Vec<(&str, String)> = Vec::new();
                if with_key { extras.push(("key", sidecar.clone())); }
                if with_cad { extras.push(("cad", format!("\"{}\"", cad.to_b64()))); }
                if with_czd { extras.push(("czd", format!("\"{}\"", coz.czd().to_b64()))); }
                if with_app { extras.push(("x-note", "\"hello\"".to_owned())); }
                *blob = reshaped(blob, &extras, turn, spaced);
            }
        }
        for entry in &mut varied.keys {
            entry.tag = tag.clone();
            entry.now = now;
        }
        let stored = varied.decode_commit().expect("the variant decodes").to_wire();
        prop_assert_eq!(stored, plain);
    }
}
