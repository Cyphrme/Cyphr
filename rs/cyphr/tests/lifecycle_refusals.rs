//! Typed refusals at the principal's lifecycle gates (SPEC 10.1, 11.2, 11.4),
//! driven by signed cozies. The golden vectors pin the legal transitions and
//! `freeze/create` after a delete; the refusals below have no vector.

mod inclusion_support;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::{Error, Principal};
use inclusion_support::{AUTH, Kp, Spec, T, world};
use serde_json::json;

type Signed = (Vec<u8>, Vec<u8>, coz::Czd);

fn sign(by: &Kp, mut pay: serde_json::Value) -> Signed {
    let o = pay.as_object_mut().expect("object");
    o.insert("alg".into(), json!(by.alg));
    o.insert(
        "tmb".into(),
        json!(Base64UrlUnpadded::encode_string(by.tmb.as_bytes())),
    );
    o.sort_keys();
    let v = serde_json::to_vec(&pay).expect("pay");
    let (sig, cad) = test_fixtures::sign_unchecked(&by.alg, by.prv(), &v).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &by.alg).expect("czd");
    (v, sig, czd)
}

/// A lifecycle coz over the principal's own root.
fn lifecycle(p: &Principal, by: &Kp, suffix: &str, now: i64) -> Signed {
    sign(
        by,
        json!({"id": p.pr_tagged().expect("pr"), "now": now,
               "typ": format!("{AUTH}/cyphr/{suffix}")}),
    )
}

/// Apply `coz` as its own commit, closed by `fin`.
async fn commit(p: &mut Principal, fin: &Kp, coz: Signed, now: i64) -> Result<(), Error> {
    let mut scope = p.begin_commit();
    scope.verify_and_apply(&coz.0, &coz.1, coz.2, None)?;
    scope
        .finalize_with_software(&fin.signer(), now, AUTH)
        .await
        .map(|_| ())
}

async fn principal(keys: usize) -> (Principal, Vec<Kp>) {
    let w = world(Spec {
        keys,
        kt_nonces: 0,
        at_nonces: 0,
        pr_nonces: 0,
        data: false,
    })
    .await;
    (w.p, w.ks)
}

/// `freeze/delete` on a principal that is not frozen is `NotFrozen`; the
/// golden vector covers only the legal thaw.
#[tokio::test]
async fn freeze_delete_on_non_frozen_is_rejected() {
    let (mut p, ks) = principal(1).await;
    assert!(!p.is_frozen());
    let thaw = lifecycle(&p, &ks[0], "freeze/delete", T + 10);
    let r = commit(&mut p, &ks[0], thaw, T + 10).await;
    assert!(matches!(r, Err(Error::NotFrozen)), "{r:?}");
}

/// `principal/delete` is allowed on a frozen principal and clears the freeze
/// (Deleted and Frozen are mutually exclusive, SPEC 11.2).
#[tokio::test]
async fn principal_delete_from_frozen_succeeds_and_clears_frozen() {
    let (mut p, ks) = principal(1).await;
    let freeze = lifecycle(&p, &ks[0], "freeze/create", T + 10);
    commit(&mut p, &ks[0], freeze, T + 10)
        .await
        .expect("freeze");
    assert!(p.is_frozen());

    let delete = lifecycle(&p, &ks[0], "principal/delete", T + 20);
    commit(&mut p, &ks[0], delete, T + 20)
        .await
        .expect("delete");
    assert!(p.is_deleted());
    assert!(!p.is_frozen(), "delete must clear frozen");
    assert_eq!(
        p.lifecycle_state(),
        cyphr::lifecycle::LifecycleState::Deleted
    );
}

/// Once a principal is deleted in an earlier commit, every later transaction
/// is refused with `AlreadyDeleted` (SPEC 11.4: no further transactions),
/// including a freeze that would break the exclusivity, and the refused
/// attempt leaves the principal Deleted. Turns red if a kind is exempted
/// from the gate.
#[tokio::test]
async fn a_deleted_principal_refuses_every_later_transaction() {
    let (mut p, ks) = principal(2).await;
    let delete = lifecycle(&p, &ks[0], "principal/delete", T + 10);
    commit(&mut p, &ks[0], delete, T + 10)
        .await
        .expect("delete");
    assert!(p.is_deleted());

    let b64 = |k: &Kp| Base64UrlUnpadded::encode_string(k.tmb.as_bytes());
    let refused = [
        (
            "key/create",
            sign(
                &ks[0],
                json!({"id": b64(&ks[1]), "now": T + 20,
            "typ": format!("{AUTH}/cyphr/key/create")}),
            ),
        ),
        (
            "key/delete",
            sign(
                &ks[0],
                json!({"id": b64(&ks[1]), "now": T + 20,
            "typ": format!("{AUTH}/cyphr/key/delete")}),
            ),
        ),
        (
            "key/revoke",
            sign(
                &ks[1],
                json!({"now": T + 20, "rvk": T + 20,
            "typ": format!("{AUTH}/cyphr/key/revoke")}),
            ),
        ),
        (
            "freeze/create",
            lifecycle(&p, &ks[0], "freeze/create", T + 20),
        ),
    ];
    for (name, coz) in refused {
        let r = commit(&mut p, &ks[0], coz, T + 20).await;
        assert!(matches!(r, Err(Error::AlreadyDeleted)), "{name}: {r:?}");
        assert!(!p.is_frozen(), "{name}");
        assert_eq!(
            p.lifecycle_state(),
            cyphr::lifecycle::LifecycleState::Deleted
        );
    }
}

/// SPEC 10.1: deleting a nonce that is absent is `UnknownNonce`. The nonce
/// scenarios pin the duplicate create, not this refusal.
#[tokio::test]
async fn absent_nonce_delete_is_a_typed_refusal() {
    let (mut p, ks) = principal(1).await;
    let nonce = format!("SHA-256:{}", Base64UrlUnpadded::encode_string(&[0xEE; 32]));
    let delete = sign(
        &ks[0],
        json!({"id": nonce, "now": T + 10, "typ": format!("{AUTH}/cyphr/AT/KT/nonce/delete")}),
    );
    let r = commit(&mut p, &ks[0], delete, T + 10).await;
    assert!(matches!(r, Err(Error::UnknownNonce)), "{r:?}");
}

/// The gate table's rows the tests above leave unpinned, under Deleted: the
/// kinds exempt from the deleted gate answer from their own arm
/// (`principal/delete` is `AlreadyDeleted`, `freeze/delete` is `NotFrozen`
/// because Deleted clears Frozen). The delete's own finalizer is accepted
/// by the delete commit itself, and a bare finalizer in a later commit is
/// pinned in the crate's lifecycle unit tests, which alone can reach one.
#[tokio::test]
async fn a_deleted_principal_answers_exempt_kinds_from_their_own_arm() {
    let (mut p, ks) = principal(1).await;
    let delete = lifecycle(&p, &ks[0], "principal/delete", T + 10);
    commit(&mut p, &ks[0], delete, T + 10)
        .await
        .expect("delete");

    let again = lifecycle(&p, &ks[0], "principal/delete", T + 20);
    let r = commit(&mut p, &ks[0], again, T + 20).await;
    assert!(matches!(r, Err(Error::AlreadyDeleted)), "delete: {r:?}");

    let thaw = lifecycle(&p, &ks[0], "freeze/delete", T + 20);
    let r = commit(&mut p, &ks[0], thaw, T + 20).await;
    assert!(matches!(r, Err(Error::NotFrozen)), "thaw: {r:?}");
}

/// The Frozen rows no other test pins through signed cozies: a nonce, a
/// merge, a data root and a key replace are each refused `Frozen` (SPEC
/// 2.3.2); the refusal leaves the principal frozen.
#[tokio::test]
async fn a_frozen_principal_refuses_nonce_merge_data_root_and_replace() {
    let (mut p, ks) = principal(1).await;
    let freeze = lifecycle(&p, &ks[0], "freeze/create", T + 10);
    commit(&mut p, &ks[0], freeze, T + 10)
        .await
        .expect("freeze");

    let pr = p.pr_tagged().expect("pr");
    let successor = Kp::generate();
    let digest = format!("SHA-256:{}", Base64UrlUnpadded::encode_string(&[0xDD; 32]));
    let refused = [
        (
            "nonce/create",
            sign(
                &ks[0],
                json!({"id": digest, "now": T + 20,
                       "typ": format!("{AUTH}/cyphr/AT/KT/nonce/create")}),
            ),
            None,
        ),
        (
            "merge",
            sign(
                &ks[0],
                json!({"merge_from": [pr], "merge_to_pr": pr, "now": T + 20,
                       "typ": format!("{AUTH}/cyphr/principal/merge")}),
            ),
            None,
        ),
        (
            "ds/create",
            sign(
                &ks[0],
                json!({"id": digest, "now": T + 20,
                       "typ": format!("{AUTH}/cyphr/ds/create")}),
            ),
            None,
        ),
        (
            "key/replace",
            sign(
                &ks[0],
                json!({"id": Base64UrlUnpadded::encode_string(successor.tmb.as_bytes()),
                       "now": T + 20, "typ": format!("{AUTH}/cyphr/key/replace")}),
            ),
            Some(successor.key()),
        ),
    ];
    for (name, coz, key) in refused {
        let mut scope = p.begin_commit();
        let r = scope.verify_and_apply(&coz.0, &coz.1, coz.2, key);
        assert!(matches!(r, Err(Error::Frozen)), "{name}: {r:?}");
        drop(scope);
        assert!(p.is_frozen(), "{name}");
    }
}
