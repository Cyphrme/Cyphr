//! Refusals that keep the key set well-formed.
//!
//! SPEC 6.3: `key/replace` "removes the signing key and adds a new key
//! atomically". Naming a key the principal already holds either empties the
//! set (the signer) or acts as a silent delete (another held key); SPEC 7.6
//! makes a `create` of an existing item `DUPLICATE`.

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

fn replace(signer: &Kp, id: &coz::Thumbprint, now: i64) -> Signed {
    sign(
        signer,
        json!({"alg": signer.alg, "id": id.to_b64(), "now": now, "tmb": signer.tmb.to_b64(),
               "typ": "cyphr.me/cyphr/key/replace"}),
    )
}

/// A principal over `keys[0]`'s genesis, which creates the rest.
async fn principal_of(keys: &[Kp]) -> Principal {
    let others: Vec<Key> = keys[1..].iter().map(Kp::key).collect();
    let mut p = Principal::implicit(keys[0].key()).await.expect("implicit");
    p.commit_genesis(&keys[0].signer(), &others, 1, "cyphr.me")
        .await
        .expect("genesis commit");
    p
}

fn state(p: &Principal) -> (cyphr::PrincipalRoot, usize, usize) {
    (p.pr().clone(), p.active_key_count(), p.commits().count())
}

/// Regression: `key/replace` naming the signer left no keys, and naming
/// another held key deleted the signer without adding anything. For every
/// key a principal holds, replacing onto it is refused as a duplicate and
/// leaves the principal untouched; replacing onto a fresh key still swaps.
#[tokio::test]
async fn replace_onto_a_held_key_is_refused_and_a_fresh_key_swaps() {
    let keys = [Kp::generate(), Kp::generate(), Kp::generate()];
    let fresh = Kp::generate();
    for named in &keys {
        let mut p = principal_of(&keys).await;
        let before = state(&p);
        let mut scope = p.begin_commit();
        let (pay, sig, czd) = replace(&keys[0], &named.tmb, T);
        let refused = scope.verify_and_apply(&pay, &sig, czd, Some(named.key()));
        assert!(
            matches!(refused, Err(Error::DuplicateKey)),
            "naming a held key: {refused:?}"
        );
        drop(scope);
        assert_eq!(before, state(&p), "a refused replace changed state");
    }

    let mut p = principal_of(&keys).await;
    let mut scope = p.begin_commit();
    let (pay, sig, czd) = replace(&keys[0], &fresh.tmb, T);
    scope
        .verify_and_apply(&pay, &sig, czd, Some(fresh.key()))
        .expect("replace onto a fresh key");
    scope
        .finalize_with_software(&fresh.signer(), T + 1, "cyphr.me")
        .await
        .expect("finalize");
    assert_eq!(p.active_key_count(), keys.len());
    assert!(!p.is_key_active(&keys[0].tmb));
    assert!(p.is_key_active(&fresh.tmb));
}
