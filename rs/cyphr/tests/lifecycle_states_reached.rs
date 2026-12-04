//! Lifecycle states the other tests do not reach through a real chain.
//! `lifecycle_gate.rs` says Nuked is "not reached"; `lifecycle_matrix.rs`
//! checks the derivation table over booleans, not a principal; and
//! `last_key.rs::all_keys_revoked_is_dead_and_keeps_its_state_root` pins Dead
//! and its `NoActiveKeys` gate, so Dead's gate is not repeated here.
//!
//! SPEC 11.2: Nuked is a deleted principal with "all keys revoked or
//! deleted"; a principal that is deleted while any key may still sign is
//! Deleted. Both refuse the lifecycle gate with `AlreadyDeleted`. A commit
//! cannot revoke a key once the principal is deleted (no transactions on a
//! deleted principal), nor can a commit close without an active signer, so
//! the only real chain to Nuked is `principal/delete` followed by naked
//! revokes of every key (`Principal::pre_revoke_key`). There is no chain that
//! revokes every key and then deletes: nothing could sign the delete.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::lifecycle::LifecycleState;
use cyphr::signer::SoftwareSigner;
use cyphr::{Error, Key, Principal};
use serde_json::json;

const T: i64 = 1_700_000_000;

struct Kp {
    alg: String,
    pubb: Vec<u8>,
    prv: Vec<u8>,
    tmb: coz::Thumbprint,
}

fn kp() -> Kp {
    let k = coz::Alg::Ed25519.generate_keypair();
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

fn software(k: &Kp) -> SoftwareSigner {
    SoftwareSigner::new(&k.alg, &k.prv, &k.pubb, &k.tmb)
}

fn b64(t: &coz::Thumbprint) -> String {
    Base64UrlUnpadded::encode_string(t.as_bytes())
}

type Signed = (Vec<u8>, Vec<u8>, coz::Czd);

fn sign(k: &Kp, mut pay: serde_json::Value) -> Signed {
    pay.as_object_mut().expect("pay object").sort_keys();
    let v = serde_json::to_vec(&pay).expect("serialize pay");
    let (sig, cad) = coz::sign_json(&v, &k.alg, &k.prv, &k.pubb).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &k.alg).expect("czd");
    (v, sig, czd)
}

/// A principal over `keys[0]`'s genesis, which creates the rest.
async fn principal_of(keys: &[Kp]) -> Principal {
    let others: Vec<Key> = keys[1..].iter().map(key_of).collect();
    let mut p = Principal::implicit(key_of(&keys[0]))
        .await
        .expect("implicit");
    p.commit_genesis(&software(&keys[0]), &others, 1, "cyphr.me")
        .await
        .expect("genesis commit");
    p
}

/// `by` signs one commit of one coz.
async fn commit_one(
    p: &mut Principal,
    by: &Kp,
    coz: Signed,
    sidecar: Option<Key>,
    now: i64,
) -> Result<(), Error> {
    let (pay, sig, czd) = coz;
    let mut scope = p.begin_commit();
    scope.verify_and_apply(&pay, &sig, czd, sidecar)?;
    scope
        .finalize_with_software(&software(by), now, "cyphr.me")
        .await
        .map(|_| ())
}

async fn delete_principal(p: &mut Principal, by: &Kp, now: i64) {
    let pay = json!({"alg": by.alg, "id": p.pr_tagged().expect("pr"), "now": now,
                     "tmb": b64(&by.tmb), "typ": "cyphr.me/cyphr/principal/delete"});
    commit_one(p, by, sign(by, pay), None, now + 1)
        .await
        .expect("principal/delete");
}

/// Claim: a principal deleted through a real chain and then stripped of
/// every key, each by a naked revoke, is Nuked, and the gate refuses it with
/// `AlreadyDeleted`; with a key still left it is Deleted and refuses the same.
/// Walks the transition, so a table that mapped "deleted, none left" to Dead
/// or Deleted is caught.
///
/// Pin for the Nuked arm of `lifecycle_state` and `require_active`
/// (`accessors.rs`): red if the arm returns `Ok`, `NoActiveKeys` or
/// `Frozen`, or if a revoked-and-deleted principal derives Deleted or Dead.
#[tokio::test]
async fn a_deleted_principal_with_every_key_revoked_is_nuked() {
    let ks = [kp(), kp()];
    let mut p = principal_of(&ks).await;
    assert_eq!(p.lifecycle_state(), LifecycleState::Active);

    delete_principal(&mut p, &ks[0], T).await;
    assert_eq!(p.lifecycle_state(), LifecycleState::Deleted);
    assert!(matches!(p.require_active(), Err(Error::AlreadyDeleted)));

    p.pre_revoke_key(&ks[1].tmb, T + 10)
        .expect("revoke one key");
    assert_eq!(
        p.lifecycle_state(),
        LifecycleState::Deleted,
        "a key may still sign: not Nuked"
    );

    p.pre_revoke_key(&ks[0].tmb, T + 11)
        .expect("revoke the last key");
    assert_eq!(p.lifecycle_state(), LifecycleState::Nuked);
    assert!(matches!(p.require_active(), Err(Error::AlreadyDeleted)));
}

/// Claim: on a Dead principal (its only key revoked ahead of any commit) a
/// `key/create` and a data action by the revoked key are each refused with
/// exactly `KeyRevoked`, not a lifecycle error, and change nothing. The
/// existing Dead-principal tests assert only `is_err()`, and the last-key
/// tests accept `UnknownKey` or `KeyRevoked`, so a gate that answered
/// `NoActiveKeys` or `UnknownKey` for a revoked key would pass them. The
/// refusal names the revoke (SPEC 6.4: the key "should never be trusted
/// again"), as it does for the engine's death gate.
///
/// Pin for the order of the Dead gate against the signer check: red if the
/// gate answers before the signer is judged.
#[tokio::test]
async fn a_dead_principal_refuses_its_revoked_key_with_key_revoked() {
    let (g, other) = (kp(), kp());
    let mut p = principal_of(std::slice::from_ref(&g)).await;
    p.pre_revoke_key(&g.tmb, T).expect("revoke the only key");
    assert_eq!(p.lifecycle_state(), LifecycleState::Dead);
    let before = (p.pr().clone(), p.active_key_count(), p.commits().count());

    let create = sign(
        &g,
        json!({"alg": g.alg, "id": b64(&other.tmb), "now": T + 1,
               "tmb": b64(&g.tmb), "typ": "cyphr.me/cyphr/key/create"}),
    );
    let r = commit_one(&mut p, &g, create, Some(key_of(&other)), T + 2).await;
    assert!(
        matches!(r, Err(Error::KeyRevoked)),
        "key/create by the revoked key of a Dead principal: {r:?}"
    );

    let (pay, sig, czd) = sign(
        &g,
        json!({"alg": g.alg, "now": T + 3, "tmb": b64(&g.tmb), "typ": "cyphr.me/data/x"}),
    );
    let r = p
        .verify_and_record_action(&pay, &sig, czd)
        .await
        .map(|_| ());
    assert!(
        matches!(r, Err(Error::KeyRevoked)),
        "a data action by the revoked key of a Dead principal: {r:?}"
    );
    assert_eq!(
        before,
        (p.pr().clone(), p.active_key_count(), p.commits().count()),
        "a refused operation changed state"
    );
}
