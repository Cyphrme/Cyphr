//! The principal's trees and roots across algorithm changes and abandoned
//! commits. A principal registers every hash family its keys can use; the
//! roots it reports must follow the keys that are active now.

mod inclusion_support;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::HashAlg;
use cyphr::state::StateDigest;
use inclusion_support::{AUTH, Spec, T, add_key, hold_action, kp_for, revoke_key, world};
use serde_json::json;
use test_fixtures::kit::Kp;

fn spec(keys: usize) -> Spec {
    Spec {
        keys,
        kt_nonces: 0,
        at_nonces: 0,
        pr_nonces: 0,
        data: false,
    }
}

/// With two or more registered algorithms, the Principal Genesis (frozen at
/// `principal/create`, while the commit log is still empty) equals the State
/// Root byte for byte for every algorithm. A single-algorithm principal
/// cannot tell a tree's per-family root from a root folding every family in;
/// the ES256 (SHA-256) and Ed25519 (SHA-512) keys here can. Turns red if a
/// combined root leaks into a per-algorithm one.
#[tokio::test]
async fn multi_alg_genesis_pg_equals_sr_for_every_algorithm() {
    let p = world(spec(2)).await.p;
    let pg = p.pg().expect("principal/create establishes PG");
    let sr = p.sr().expect("SR exists after genesis");
    for alg in [HashAlg::Sha256, HashAlg::Sha512] {
        assert!(pg.get(alg).is_some(), "{alg:?}");
        assert_eq!(pg.get(alg), sr.get(alg), "{alg:?}");
    }
}

/// When the only key of an algorithm is revoked, that algorithm leaves the
/// active set and every root loses its variant: PR, and KR, AR and SR, which
/// are rebuilt from the live keys on every mutation, not masked. A tree's
/// cumulative registry still names the family, so a root assembled from it
/// would keep a stale variant forever.
#[tokio::test]
async fn revoked_key_algorithm_drops_from_every_root() {
    let mut w = world(spec(2)).await;
    let roots = |p: &cyphr::Principal, alg| {
        [
            p.pr().get(alg).is_some(),
            p.key_root().expect("KR").get(alg).is_some(),
            p.auth_root().expect("AR").get(alg).is_some(),
            p.sr().expect("SR").get(alg).is_some(),
        ]
    };
    assert_eq!(w.p.active_algs(), vec![HashAlg::Sha256, HashAlg::Sha512]);
    assert_eq!(roots(&w.p, HashAlg::Sha512), [true; 4]);

    // The Ed25519 key revokes itself; the ES256 key remains and closes the
    // commit, so this is not a last-active-key revoke.
    revoke_key(&mut w, 1, 0, T + 10).await;

    assert!(!w.p.is_key_active(&w.ks[1].tmb));
    assert_eq!(w.p.active_algs(), vec![HashAlg::Sha256]);
    assert_eq!(roots(&w.p, HashAlg::Sha512), [false; 4], "stale SHA-512");
    assert_eq!(roots(&w.p, HashAlg::Sha256), [true; 4]);
}

/// A Data Root cached from a recorded action under a narrower active
/// algorithm set is not reused unrefreshed once a key of a new algorithm
/// widens the set. Found by a property run: the stale root lacked a variant
/// for the new algorithm, and a fallback substituted a wrong-width digest.
#[tokio::test]
async fn adding_new_algorithm_key_after_action_recorded_is_accepted() {
    let mut w = world(spec(1)).await;
    hold_action(&mut w, T + 10, "hello").await;
    assert_eq!(w.p.active_algs(), vec![HashAlg::Sha256]);

    add_key(&mut w.p, &w.ks[0], &kp_for(1), 0, T + 20).await;

    assert_eq!(w.p.active_algs(), vec![HashAlg::Sha256, HashAlg::Sha512]);
    assert!(w.p.sr().expect("SR").get(HashAlg::Sha512).is_some());
}

/// A `CommitScope` dropped without `finalize` leaves nothing in the live
/// principal: not its PR or SR, whose roots live in shared trees, and not
/// its key set.
#[tokio::test]
async fn abandoned_commit_scope_does_not_leak_state() {
    let mut w = world(spec(1)).await;
    let (pr, sr, keys) = (w.p.pr().clone(), w.p.sr().cloned(), w.p.active_key_count());

    {
        let new = Kp::generate_alg(coz::Alg::ES256);
        let by = &w.ks[0];
        let mut pay = json!({"alg": by.alg, "id": Base64UrlUnpadded::encode_string(new.tmb.as_bytes()),
                             "now": T + 10, "tmb": Base64UrlUnpadded::encode_string(by.tmb.as_bytes()),
                             "typ": format!("{AUTH}/cyphr/key/create")});
        pay.as_object_mut().expect("object").sort_keys();
        let v = serde_json::to_vec(&pay).expect("pay");
        let (sig, cad) = test_fixtures::sign_unchecked(&by.alg, by.prv(), &v).expect("sign");
        let czd = coz::czd_for_alg(&cad, &sig, &by.alg).expect("czd");
        let mut scope = w.p.begin_commit();
        scope
            .verify_and_apply(&v, &sig, czd, Some(new.key()))
            .expect("applies");
        // Dropped here, never finalized.
    }

    assert_eq!(w.p.pr(), &pr, "PR");
    assert_eq!(w.p.sr().cloned(), sr, "SR");
    assert_eq!(w.p.active_key_count(), keys, "key set");
}
