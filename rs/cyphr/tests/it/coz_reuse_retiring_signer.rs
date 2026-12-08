//! SPEC 7.6: re-including a transaction coz the principal already holds is
//! `COZ_REUSE`, even when that coz retired its own signer (`key/replace`,
//! `key/revoke`, `key/delete` of the signer). The reuse check must not
//! depend on the signer still being active, or a re-push of a held
//! signer-retiring commit is refused as `UnknownKey` instead.

use cyphr::{Error, Principal};
use test_fixtures::kit::Kp;

const T: i64 = 1_700_000_000;

fn pool() -> test_fixtures::Pool {
    test_fixtures::Pool::load_default()
}

struct Signed {
    pay: Vec<u8>,
    sig: Vec<u8>,
    czd: coz::Czd,
}

/// `signer` signs `typ` over `target`.
fn sign(signer: &Kp, typ: &str, target: &Kp) -> Signed {
    let pay = serde_json::to_vec(&serde_json::json!({
        "alg": signer.alg,
        "id": target.tmb.to_b64(),
        "now": T,
        "tmb": signer.tmb.to_b64(),
        "typ": typ,
    }))
    .expect("pay");
    let prv = signer.prv();
    let pubb = &signer.pubb;
    let (sig, cad) = coz::sign_json(&pay, &signer.alg, prv, pubb).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &signer.alg).expect("czd");
    Signed { pay, sig, czd }
}

/// Backs SPEC 7.6 (`COZ_REUSE`, "the first inclusion ... is authoritative"): `golden` replaces
/// itself with `key_a` in commit 1; presenting that same coz again, now that its signer is gone, is
/// `CozReuse` and the chain is unchanged.
#[tokio::test]
async fn reinclusion_of_a_signer_retiring_coz_is_coz_reuse() {
    let pool = pool();
    let golden = Kp::of(&pool, "golden");
    let key_a = Kp::of(&pool, "key_a");
    let mut p = Principal::implicit(golden.key()).await.expect("genesis");
    test_fixtures::bundle::genesis_bundle(&mut p, &golden, &[], T)
        .await
        .expect("genesis commit");

    let replace = sign(&golden, "cyphr.me/cyphr/key/replace", &key_a);
    let sidecar = key_a.key().with_first_seen(T);
    let mut scope = p.begin_commit();
    scope
        .verify_and_apply(
            &replace.pay,
            &replace.sig,
            replace.czd.clone(),
            Some(sidecar.clone()),
        )
        .expect("first inclusion");
    scope
        .finalize_with_software(&key_a.signer(), T, "cyphr.me")
        .await
        .expect("finalize");
    let (pr, count) = (p.pr().clone(), p.commits().count());

    let scope = p.begin_commit();
    let refused = scope
        .verify(
            &replace.pay,
            &replace.sig,
            replace.czd.clone(),
            Some(sidecar),
        )
        .expect_err("re-inclusion must be refused");
    assert!(matches!(refused, Error::CozReuse), "got {refused:?}");
    drop(scope);
    assert_eq!((p.pr().clone(), p.commits().count()), (pr.clone(), count));

    // The one-call entry point answers the same way: it resolved the
    // signer before the reuse check, so it said `UnknownKey`.
    let refused = p
        .verify_and_apply_transaction(
            &replace.pay,
            &replace.sig,
            replace.czd.clone(),
            Some(key_a.key().with_first_seen(T)),
        )
        .await
        .expect_err("re-inclusion must be refused");
    assert!(matches!(refused, Error::CozReuse), "got {refused:?}");
    assert_eq!((p.pr().clone(), p.commits().count()), (pr, count));
}
