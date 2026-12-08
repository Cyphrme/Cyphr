//! The bundle wire form (SPEC 4.6.1, 4.6.2): the singular labels `tx` and
//! `key` are prohibited ("`tx` - Use `txs`", "`key` - Use `keys`") and are
//! refused where a decoder would otherwise ignore them, while a sibling the
//! spec allows (`txs_meta`) stays accepted, so a blanket "refuse every
//! unknown member" is wrong. And `Bundle::new`'s placement checks, which no
//! other test reaches: a transaction of no coz, and a coz in the wrong part
//! of the bundle, each with the coz index the refusal names.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::replay::{BundleWireError, WireBundle, WireError};
use cyphr::signer::SoftwareSigner;
use cyphr::{Key, Principal};
use serde_json::{Value, json};

const T: i64 = 1_700_000_000;

/// The bundle of a real genesis commit, as the JSON a peer would send.
fn genesis_json() -> Value {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(async {
            let kp = coz::Alg::Ed25519.generate_keypair();
            let tmb = kp.alg.compute_thumbprint(&kp.pub_bytes).expect("tmb");
            let key = Key::new(kp.alg.name().to_string(), tmb.clone(), kp.pub_bytes.clone())
                .expect("key");
            let mut p = Principal::implicit(key).await.expect("implicit");
            let signer = SoftwareSigner::new(kp.alg.name(), &kp.prv_bytes, &kp.pub_bytes, &tmb);
            p.commit_genesis(&signer, &[], T, "cyphr.me")
                .await
                .expect("genesis commit");
            let commit = p.commits().next().expect("a commit");
            serde_json::to_value(WireBundle::of_commit(commit)).expect("encode")
        })
}

/// Catches: a decoder that reads only the names it knows and drops a
/// prohibited singular label, so a bundle carrying `tx` or `key` (alone, or
/// beside the plural it was meant to be) is accepted as though well formed.
/// The controls keep the unmodified bundle, a `txs_meta` sibling (SPEC
/// 4.6.2) and an action-only bundle decoding, so a decoder that refuses
/// everything cannot pass.
#[test]
fn the_singular_tx_and_key_labels_are_refused() {
    let base = genesis_json();
    let txs = base["txs"].clone();
    let key = base["keys"][0].clone();
    assert!(
        txs.is_array() && key.is_object(),
        "fixture has no txs or keys"
    );

    let mut with_meta = base.clone();
    with_meta["txs_meta"] = json!([[{"note": "ok"}]]);
    let actions_only = json!({"actions": base["txs"][0]});
    for (name, ok) in [
        ("unmodified", &base),
        ("txs_meta sibling", &with_meta),
        ("actions", &actions_only),
    ] {
        let got = serde_json::from_value::<WireBundle>(ok.clone());
        assert!(got.is_ok(), "{name} was refused: {:?}", got.err());
    }

    let cases = [
        ("tx", "txs", txs.clone(), false),
        ("tx", "txs", txs, true),
        ("key", "keys", json!(key), false),
        ("key", "keys", json!(key), true),
    ];
    for (label, plural, value, alone) in cases {
        let mut bundle = base.clone();
        if alone {
            bundle.as_object_mut().expect("object").remove(plural);
        }
        bundle[label] = value;
        let got = serde_json::from_value::<WireBundle>(bundle);
        match got {
            Ok(_) => panic!(
                "`{label}` ({}) was accepted",
                if alone { "alone" } else { "beside the plural" }
            ),
            Err(e) => assert!(
                e.to_string()
                    .contains(&format!("`{label}` is a prohibited label")),
                "the refusal does not name `{label}` as prohibited: {e}"
            ),
        }
    }
}

/// A signed coz of `typ` as the SPEC 4.6.2 object, bytes as received.
fn coz_of(typ: &str, now: i64) -> Vec<u8> {
    let kp = coz::Alg::Ed25519.generate_keypair();
    let tmb = kp.alg.compute_thumbprint(&kp.pub_bytes).expect("tmb");
    let mut pay = json!({"alg": kp.alg.name(), "now": now, "typ": typ,
        "tmb": Base64UrlUnpadded::encode_string(tmb.as_bytes()),
        "id": Base64UrlUnpadded::encode_string(tmb.as_bytes())});
    if typ.ends_with("commit/create") {
        pay["arrow"] = json!(format!("SHA-256:{}", "A".repeat(43)));
    }
    pay.as_object_mut().expect("pay object").sort_keys();
    let v = serde_json::to_vec(&pay).expect("pay bytes");
    let (sig, _) = coz::sign_json(&v, kp.alg.name(), &kp.prv_bytes, &kp.pub_bytes).expect("sign");
    serde_json::to_vec(&json!({"pay": pay, "sig": Base64UrlUnpadded::encode_string(&sig)}))
        .expect("blob")
}

fn action(now: i64) -> Vec<u8> {
    coz_of("cyphr.me/comment/create", now)
}

fn transaction(now: i64) -> Vec<u8> {
    coz_of("cyphr.me/cyphr/key/create", now)
}

fn closer(now: i64) -> Vec<u8> {
    coz_of("cyphr.me/cyphr/commit/create", now)
}

fn refusal(b: WireBundle) -> BundleWireError {
    match b.decode() {
        Err(e) => e,
        Ok(_) => panic!("the bundle decoded"),
    }
}

/// Pin for `CommitBundle::new`'s empty-transaction arm: a transaction of
/// no coz (SPEC 4.1: one or more) is refused, at the index of the coz that
/// would have followed the cozies before it. Red if the arm is removed.
#[test]
fn an_empty_transaction_is_refused_at_its_coz_index() {
    let e = refusal(WireBundle {
        txs: vec![vec![transaction(T)], vec![]],
        ..WireBundle::default()
    });
    assert!(
        matches!(
            e,
            BundleWireError {
                coz: Some(1),
                error: WireError::EmptyTransaction
            }
        ),
        "{e:?}"
    );
}

/// Pin for the misplacement arms of `ActionBundle::new` and
/// `CommitBundle::new`: a data action in `txs` and a transaction in
/// `actions` are each refused with the index of the coz in bundle order.
/// Red if either arm is removed or the index is not the bundle position.
#[test]
fn a_coz_in_the_wrong_part_is_refused_at_its_bundle_index() {
    let in_actions = refusal(WireBundle {
        actions: vec![action(T), transaction(T)],
        ..WireBundle::default()
    });
    assert!(
        matches!(
            in_actions,
            BundleWireError {
                coz: Some(1),
                error: WireError::Misplaced
            }
        ),
        "transaction in actions: {in_actions:?}"
    );
    let in_txs = refusal(WireBundle {
        txs: vec![vec![transaction(T)], vec![action(T + 1)]],
        ..WireBundle::default()
    });
    assert!(
        matches!(
            in_txs,
            BundleWireError {
                coz: Some(1),
                error: WireError::Misplaced
            }
        ),
        "action in txs: {in_txs:?}"
    );
}

/// Pin for the kinds a bundle can be: nothing at all and actions beside
/// transactions (a rider) are no bundle, actions alone decode to
/// `Bundle::Actions`, and only transactions decode as a commit. Red if
/// `Bundle::new` admits a rider or an empty bundle, or `decode_commit`
/// admits actions.
#[test]
fn a_bundle_is_a_commit_or_actions_and_nothing_else() {
    use cyphr::replay::Bundle;
    let empty = refusal(WireBundle::default());
    assert!(matches!(empty.error, WireError::EmptyBundle), "{empty:?}");

    let actions = WireBundle::actions(vec![action(T)]);
    assert!(matches!(actions.decode(), Ok(Bundle::Actions(_))));
    let as_commit = actions.decode_commit().expect_err("actions are no commit");
    assert!(matches!(as_commit.error, WireError::Rider), "{as_commit:?}");

    let commit = WireBundle {
        txs: vec![vec![transaction(T)], vec![closer(T)]],
        ..WireBundle::default()
    };
    assert!(matches!(commit.decode(), Ok(Bundle::Commit(_))));
    assert!(commit.decode_commit().is_ok());

    let rider = WireBundle {
        actions: vec![action(T)],
        ..commit
    };
    let e = refusal(rider.clone());
    assert!(matches!(e.error, WireError::Rider), "{e:?}");
    assert!(matches!(
        rider.decode_commit().expect_err("rider").error,
        WireError::Rider
    ));
}

/// Pin for `CommitWire`: it deserializes only a commit, so a rider, actions
/// alone and an empty bundle are refused when read, and a commit
/// round-trips as the bytes it was read from. Red if `CommitWire` admits
/// any non-commit bundle.
#[test]
fn a_commit_wire_is_only_ever_a_commit() {
    use cyphr::replay::CommitWire;
    let commit = WireBundle {
        txs: vec![vec![transaction(T)], vec![closer(T)]],
        ..WireBundle::default()
    };
    let json = serde_json::to_value(&commit).expect("wire");
    let read: CommitWire = serde_json::from_value(json.clone()).expect("a commit reads");
    assert_eq!(serde_json::to_value(&read).expect("wire"), json);

    let rider = WireBundle {
        actions: vec![action(T)],
        ..commit
    };
    for not_a_commit in [
        rider,
        WireBundle::actions(vec![action(T)]),
        WireBundle::default(),
    ] {
        let json = serde_json::to_value(&not_a_commit).expect("wire");
        assert!(
            serde_json::from_value::<CommitWire>(json).is_err(),
            "{not_a_commit:?} was read as a commit"
        );
    }
}

/// Pin for `CommitBundle::new`'s shape rules (SPEC 4.1, 4.3, 4.6.2): a
/// bundle that is no commit is refused when decoded, with the `Error` its
/// replay named before the shape was typed. Each case has exactly one
/// defect, and the control commit decodes. Red if a rule is dropped from
/// the constructor.
#[test]
fn a_bundle_that_is_no_commit_is_refused_with_the_error_replay_named() {
    let shape = |txs: Vec<Vec<Vec<u8>>>| match refusal(WireBundle {
        txs,
        ..WireBundle::default()
    }) {
        BundleWireError {
            error: WireError::Shape(e),
            ..
        } => e,
        other => panic!("not a shape refusal: {other:?}"),
    };
    let ok = || {
        WireBundle {
            txs: vec![vec![transaction(T)], vec![closer(T + 1)]],
            ..WireBundle::default()
        }
        .decode_commit()
    };
    assert!(ok().is_ok(), "control: a mutation then the closer");
    assert!(
        !ok().expect("commit").commit_signer().as_bytes().is_empty(),
        "the signer is the closer's"
    );

    use cyphr::replay::ShapeError as E;
    assert!(matches!(
        shape(vec![vec![transaction(T)]]),
        E::MissingCommit
    ));
    assert!(matches!(shape(vec![vec![closer(T)]]), E::EmptyCommit));
    assert!(matches!(
        shape(vec![vec![closer(T)], vec![transaction(T)]]),
        E::CommitNotLast
    ));
    assert!(matches!(
        shape(vec![
            vec![transaction(T), coz_of("cyphr.me/cyphr/key/delete", T)],
            vec![closer(T)],
        ]),
        E::MixedTransactionTyp
    ));
    assert!(matches!(
        shape(vec![vec![transaction(T)], vec![closer(T), closer(T)]]),
        E::CommitNotLast
    ));
}
