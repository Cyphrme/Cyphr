//! Signing, commit and pay builders shared by the conformance scenarios.

use cyphr::{Key, Principal};
use serde_json::json;
use test_fixtures::kit::Kp;

pub(crate) const T: i64 = 1_700_000_000;

/// 2^53 - 1, the largest integer in range for `rvk` and `now`.
pub(crate) const MAX_SAFE: i64 = 9_007_199_254_740_991;

/// `p` with its genesis committed (SPEC 5.1: a commit chain begins with the
/// genesis key's `key/create` of itself, the `principal/create` and the
/// `commit/create`), signed by its genesis key `k`, which creates
/// each of `others` after itself.
pub(crate) async fn genesis_of(mut p: Principal, k: &Kp, others: &[Key]) -> Principal {
    p.commit_genesis(&k.signer(), others, 1, "cyphr.me")
        .await
        .expect("genesis commit");
    p
}

pub(crate) type Signed = (Vec<u8>, Vec<u8>, coz::Czd);

/// Sign `pay` (keys sorted) with `k`, below the range-checked coz signer: it refuses a
/// `now` or `rvk` outside the safe-integer range, and these tests put such
/// pays to the verifier on purpose. The refusal they pin is the verifier's
/// (`coz::verify_json` applies the same range rule), not the signer's.
pub(crate) fn sign(k: &Kp, mut pay: serde_json::Value) -> Signed {
    pay.as_object_mut().expect("pay object").sort_keys();
    let v = serde_json::to_vec(&pay).expect("serialize pay");
    let (sig, cad) = test_fixtures::sign_unchecked(&k.alg, k.prv(), &v).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &k.alg).expect("czd");
    (v, sig, czd)
}

pub(crate) fn key_create_pay(signer: &Kp, id: &coz::Thumbprint, now: i64) -> serde_json::Value {
    json!({"alg": signer.alg, "id": id.to_b64(), "now": now, "tmb": signer.tmb.to_b64(),
           "typ": "cyphr.me/cyphr/key/create"})
}

pub(crate) fn key_delete_pay(signer: &Kp, id: &coz::Thumbprint, now: i64) -> serde_json::Value {
    json!({"alg": signer.alg, "id": id.to_b64(), "now": now, "tmb": signer.tmb.to_b64(),
           "typ": "cyphr.me/cyphr/key/delete"})
}

pub(crate) fn revoke_pay(k: &Kp, now: i64, rvk: serde_json::Value) -> serde_json::Value {
    json!({"alg": k.alg, "now": now, "rvk": rvk, "tmb": k.tmb.to_b64(),
           "typ": "cyphr.me/cyphr/key/revoke"})
}

/// Observable principal state: a rejected operation must leave all of it
/// untouched.
pub(crate) fn snapshot(p: &Principal) -> (cyphr::PrincipalRoot, usize, usize, usize) {
    (
        p.pr().clone(),
        p.active_key_count(),
        p.action_count(),
        p.commits().count(),
    )
}

/// One finalized commit by `signer` applying a single signed coz plus an
/// optional sidecar key.
pub(crate) async fn commit_one(
    p: &mut Principal,
    signer: &Kp,
    coz_parts: Signed,
    sidecar: Option<Key>,
    now: i64,
) -> cyphr::error::Result<()> {
    let (pay, sig, czd) = coz_parts;
    let mut scope = p.begin_commit();
    scope.verify_and_apply(&pay, &sig, czd, sidecar)?;
    scope
        .finalize_with_software(&signer.signer(), now, "cyphr.me")
        .await
        .map(|_| ())
}

/// [`commit_one`] with `closer` signing the `commit/create`: a key the
/// commit's coz retires (its own revoke or replace) cannot close it, so
/// another key that is still active does.
pub(crate) async fn commit_one_closed_by(
    p: &mut Principal,
    closer: &Kp,
    coz_parts: Signed,
    sidecar: Option<Key>,
    now: i64,
) -> cyphr::error::Result<()> {
    let (pay, sig, czd) = coz_parts;
    let mut scope = p.begin_commit();
    scope.verify_and_apply(&pay, &sig, czd, sidecar)?;
    scope
        .finalize_with_software(&closer.signer(), now, "cyphr.me")
        .await
        .map(|_| ())
}

/// Two-key principal `{a, b}` (a two-key genesis), the shape every
/// lifecycle and revoke scenario below starts from.
pub(crate) async fn two_key_principal() -> (Principal, Kp, Kp) {
    let (a, b) = (Kp::generate(), Kp::generate());
    let p = genesis_of(
        Principal::implicit(a.key()).await.expect("genesis"),
        &a,
        &[b.key()],
    )
    .await;
    (p, a, b)
}
