//! Refusals of key and lifecycle transactions that no other test reaches by
//! variant. Each is a one-defect regression pin and says which line's removal
//! turns it red.
//!
//! The delete of the genesis key by a non-genesis key is not repeated here:
//! `last_key.rs::commit_create_and_every_coz_need_an_active_signer` generates
//! `Delete { by: 1, t: 0 }` over a two-key genesis and asserts the core
//! accepts a coz exactly when its signer is active. Only the corpus vector for
//! it is missing, and that is a golden-corpus change.

use cyphr::{Error, Key, Principal};
use serde_json::json;
use test_fixtures::kit::Kp;

const T: i64 = 1_700_000_000;

type Signed = (Vec<u8>, Vec<u8>, coz::Czd);

fn sign(k: &Kp, mut pay: serde_json::Value) -> Signed {
    pay.as_object_mut().expect("pay object").sort_keys();
    let v = serde_json::to_vec(&pay).expect("serialize pay");
    let (sig, cad) = test_fixtures::sign_unchecked(&k.alg, k.prv(), &v).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &k.alg).expect("czd");
    (v, sig, czd)
}

/// A principal over `keys[0]`'s genesis, which creates the rest.
async fn principal_of(keys: &[&Kp]) -> Principal {
    let others: Vec<Key> = keys[1..].iter().map(|k| k.key()).collect();
    let mut p = Principal::implicit(keys[0].key()).await.expect("implicit");
    p.commit_genesis(&keys[0].signer(), &others, 1, "cyphr.me")
        .await
        .expect("genesis commit");
    p
}

/// One commit of one coz, closed by `closer`.
async fn commit_one(
    p: &mut Principal,
    closer: &Kp,
    coz: Signed,
    sidecar: Option<Key>,
    now: i64,
) -> Result<(), Error> {
    let (pay, sig, czd) = coz;
    let mut scope = p.begin_commit();
    scope.verify_and_apply(&pay, &sig, czd, sidecar)?;
    scope
        .finalize_with_software(&closer.signer(), now, "cyphr.me")
        .await
        .map(|_| ())
}

type Snapshot = (cyphr::PrincipalRoot, usize, usize, bool);

fn snapshot(p: &Principal) -> Snapshot {
    (
        p.pr().clone(),
        p.active_key_count(),
        p.commits().count(),
        p.is_deleted(),
    )
}

/// Claim: a `key/replace` whose signed `id` is not the thumbprint of the key
/// the bundle introduces is `MalformedPayload`, though the introduced key is
/// itself well-formed and the commit is closed by an active key (so the
/// retired signer's inability to close is not the reason). The sidecar is
/// unsigned: only `id` binds which key is introduced. Control: the same
/// replace with `id` naming the introduced key succeeds.
///
/// Pin for the `tmb_of_new != id` comparison in the `KeyReplace` arm of
/// `apply.rs`: red if it is removed (the swap then adds the sidecar key
/// under an `id` that names another).
#[tokio::test]
async fn a_replace_naming_a_key_other_than_the_sidecar_is_refused() {
    let (a, b, c, victim) = (
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
        Kp::generate(),
    );
    let mut p = principal_of(&[&a, &b]).await;
    let before = snapshot(&p);

    let r = commit_one(
        &mut p,
        &a,
        sign(
            &b,
            json!({"alg": b.alg, "id": victim.tmb.to_b64(), "now": T,
                   "tmb": b.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/replace"}),
        ),
        Some(c.key()),
        T + 1,
    )
    .await;
    assert!(
        matches!(r, Err(Error::MalformedPayload)),
        "id names one key, the sidecar is another: {r:?}"
    );
    assert_eq!(before, snapshot(&p), "a refused replace changed state");

    commit_one(
        &mut p,
        &a,
        sign(
            &b,
            json!({"alg": b.alg, "id": c.tmb.to_b64(), "now": T,
                   "tmb": b.tmb.to_b64(), "typ": "cyphr.me/cyphr/key/replace"}),
        ),
        Some(c.key()),
        T + 1,
    )
    .await
    .expect("control: id names the introduced key");
    assert!(p.is_key_active(&c.tmb) && !p.is_key_active(&b.tmb));
}

/// `by` signs one commit of one coz over `typ`, naming `id`, closed by `by`.
async fn id_coz(p: &mut Principal, by: &Kp, typ: &str, id: String, now: i64) -> Result<(), Error> {
    let pay = json!({"alg": by.alg, "id": id, "now": now, "tmb": by.tmb.to_b64(),
                     "typ": format!("cyphr.me/cyphr/{typ}")});
    commit_one(p, by, sign(by, pay), None, now + 1).await
}

/// Claim: `principal/delete` names the principal's own PR in `id` (SPEC
/// 11.4); a well-formed tagged PR that is not this principal's is
/// `StateMismatch` and the principal is not deleted. Control: its own PR
/// deletes it.
///
/// Pin for the `id.matches(self.pr)` check in the `PrincipalDelete` arm of
/// `apply.rs`: red if it is removed (any PR then closes the principal).
#[tokio::test]
async fn a_principal_delete_naming_another_pr_is_refused() {
    let (a, other) = (Kp::generate(), Kp::generate());
    let stranger = principal_of(&[&other]).await;
    let mut p = principal_of(&[&a]).await;
    let before = snapshot(&p);

    let r = id_coz(
        &mut p,
        &a,
        "principal/delete",
        stranger.pr_tagged().expect("pr"),
        T,
    )
    .await;
    assert!(
        matches!(r, Err(Error::StateMismatch)),
        "principal/delete naming another principal's PR: {r:?}"
    );
    assert_eq!(before, snapshot(&p), "a refused delete changed state");

    let own = p.pr_tagged().expect("pr");
    id_coz(&mut p, &a, "principal/delete", own, T)
        .await
        .expect("control: its own PR deletes it");
    assert!(p.is_deleted());
}

/// Claim: a signed `principal/fork/create` transaction whose pay is
/// well-formed (it carries a real tagged PR in `id`, the field every
/// principal-state transaction names) is `MalformedPayload` for its `typ`,
/// not for a missing field. SPEC 7.7 Example 2: it does not create a principal,
/// and the core implements no fork transaction. Control: the pay that
/// differs only in `typ` (`principal/delete`) is accepted, so the pay parses.
///
/// Pin for the unknown-`typ` refusal in `parsed_coz`: red if `fork/create`
/// is accepted as a state change. `spec_conformance.rs` offers a pay with no
/// `id`, which any known `typ`'s parse would refuse too.
#[tokio::test]
async fn a_well_formed_fork_create_transaction_is_refused_for_its_typ() {
    for (typ, accepted) in [("principal/fork/create", false), ("principal/delete", true)] {
        let a = Kp::generate();
        let mut p = principal_of(&[&a]).await;
        let before = snapshot(&p);
        let id = p.pr_tagged().expect("pr");
        let r = id_coz(&mut p, &a, typ, id, T).await;
        if accepted {
            r.unwrap_or_else(|e| panic!("control {typ}: {e:?}"));
        } else {
            assert!(
                matches!(r, Err(Error::MalformedPayload)),
                "{typ} with a well-formed id: {r:?}"
            );
            assert_eq!(before, snapshot(&p), "a refused {typ} changed state");
        }
    }
}

/// Claim: a `key/create` and a `key/replace` whose introduced key carries a
/// revocation mark are each refused with exactly `KeyRevoked` and change
/// nothing. The mark rides the unsigned sidecar; admitting it would put a
/// revoked key into the key set without it being in `auth.revoked`, so roots
/// diverge from a replay that never sees the mark. Both arms refuse it today
/// (through `add_key`); this pins that across extracting one introduce-key
/// validator.
///
/// Pin for the revocation-mark refusal reached by the `KeyCreate` and
/// `KeyReplace` arms of `apply.rs`: red if either arm stops refusing it.
#[tokio::test]
async fn an_introduced_key_marked_revoked_is_refused_by_create_and_replace() {
    let (a, b, new) = (Kp::generate(), Kp::generate(), Kp::generate());
    let marked = new
        .key()
        .with_revocation(cyphr::key::Revocation { rvk: T, by: None });

    let b64 = new.tmb.to_b64();
    let create = |now| {
        sign(
            &a,
            json!({"alg": a.alg, "id": b64, "now": now, "tmb": a.tmb.to_b64(),
                   "typ": "cyphr.me/cyphr/key/create"}),
        )
    };
    let replace = |now| {
        sign(
            &b,
            json!({"alg": b.alg, "id": b64, "now": now, "tmb": b.tmb.to_b64(),
                   "typ": "cyphr.me/cyphr/key/replace"}),
        )
    };

    for (name, coz) in [
        ("key/create", create(T + 1)),
        ("key/replace", replace(T + 1)),
    ] {
        let mut p = principal_of(&[&a, &b]).await;
        let before = snapshot(&p);
        let r = commit_one(&mut p, &a, coz, Some(marked.clone()), T + 2).await;
        assert!(
            matches!(r, Err(Error::KeyRevoked)),
            "{name} of a revocation-marked key: expected KeyRevoked, got {r:?}"
        );
        assert_eq!(
            before,
            snapshot(&p),
            "{name}: a refused commit changed state"
        );
    }
}
