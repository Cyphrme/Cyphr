//! The Commit Root of each algorithm is the EML binding root under that
//! algorithm's hash (SPEC 12.2), not the algorithm's own member root. The
//! oracle is polydigest itself, reopened over a copy of the principal's
//! store, so no cyphr code sits on the expected side.

use cyphr::commit_root::{MaltHasher, commit_root_from_trees_at, hash_alg_to_u64};
use cyphr::proof::{Anchor, Cause, Certificate, Claim, verify};
use cyphr::{HashAlg, Principal};
use serde_json::Value;

use crate::inclusion_support::{Spec, T, add_key, kp_for, world};
use crate::log_size_support::bundle;

const ALGS: [HashAlg; 2] = [HashAlg::Sha256, HashAlg::Sha512];

const ONE_KEY: Spec = Spec {
    keys: 1,
    kt_nonces: 0,
    at_nonces: 0,
    pr_nonces: 0,
    data: false,
};

async fn oracle(
    p: &Principal,
    algs: &[HashAlg],
) -> cyphr::eml::NaryMerkleLog<cyphr::eml::MemoryStorage> {
    let hashers = algs
        .iter()
        .map(|&a| {
            let h: Box<dyn cyphr::eml::Hasher> = Box::new(MaltHasher::new(a));
            (hash_alg_to_u64(a), h)
        })
        .collect();
    cyphr::eml::from_storage(p.commit_trees().storage().clone(), hashers)
        .await
        .expect("reopen the store under polydigest")
}

/// An ES256 principal (SHA-256) that gains an Ed25519 key (SHA-512) at its
/// second commit, then a third key: SHA-512 is null at leaf 0, so the
/// activation is non-trivial at sizes 2 and 3.
async fn mixed() -> Principal {
    let mut w = world(ONE_KEY).await;
    let by = w.ks[0].clone();
    add_key(&mut w.p, &by, &kp_for(1), T + 100, T + 100).await;
    add_key(&mut w.p, &by, &kp_for(2), T + 110, T + 110).await;
    w.p
}

/// Closes: a mixed-algorithm principal's live CR, and its CR read back at
/// every historical size, each equal polydigest's binding root under that
/// algorithm. The live CR of a principal is the one its last commit staged
/// before writing, so this also pins the staged path to the committed one.
/// Red while CR is the member root.
#[tokio::test]
async fn commit_root_is_the_binding_root_per_algorithm() {
    let p = mixed().await;
    let log = oracle(&p, &ALGS).await;
    let n = p.commit_count() as u64;
    assert!(n >= 3, "setup: a commit per key");

    let live = p.cr().expect("a commit root");
    for alg in ALGS {
        let want = log
            .combined_root_for(hash_alg_to_u64(alg))
            .await
            .expect("binding root");
        assert_eq!(
            live.0.variants().get(&alg).map(|d| d.to_vec()),
            Some(want),
            "live (staged-derived) CR variant {alg}"
        );
    }

    for size in 1..=n {
        // SHA-512 is not yet active at size 1.
        let algs: &[HashAlg] = if size == 1 { &ALGS[..1] } else { &ALGS };
        let cr = commit_root_from_trees_at(p.commit_trees(), algs, size)
            .await
            .expect("historical CR");
        for &alg in algs {
            let want = log
                .combined_root_at(hash_alg_to_u64(alg), size)
                .await
                .expect("binding root at size");
            assert_eq!(
                cr.0.variants().get(&alg).map(|d| d.to_vec()),
                Some(want),
                "CR variant {alg} at size {size}"
            );
        }
    }
}

/// Closes: promotion collapse. A single-algorithm principal's CR is its
/// plain member root, because a lone member root folds to itself. Green at
/// the current tip and must stay green.
#[tokio::test]
async fn single_algorithm_commit_root_is_the_member_root() {
    let w = world(ONE_KEY).await;
    let log = oracle(&w.p, &ALGS[..1]).await;
    let id = hash_alg_to_u64(HashAlg::Sha256);
    let member = log.root_for(id).expect("member root");
    assert_eq!(
        member,
        log.combined_root_for(id).await.expect("binding root")
    );
    assert_eq!(
        w.p.cr()
            .expect("a commit root")
            .0
            .variants()
            .get(&HashAlg::Sha256)
            .map(|d| d.to_vec()),
        Some(member)
    );
}

/// Closes: fail closed on the binding step. A membership certificate of a
/// mixed principal verifies, and the same certificate with one member root
/// of the top binding changed is refused as `Binding`, because the pinned
/// Commit Root's binding root no longer recomputes from it.
#[tokio::test]
async fn a_member_root_the_commit_root_does_not_bind_is_refused() {
    let p = mixed().await;
    let n = p.commit_count() as u64;
    let claim = Claim::Member {
        index: 0,
        commit: bundle(&p, 0),
    };
    let anchor = Anchor::pin(p.root_at(n).expect("root"));
    let wire: Value = serde_json::to_value(p.prove(n, &claim).await.expect("prove")).expect("wire");
    let check = |w: &Value| {
        let cert: Certificate = serde_json::from_value(w.clone()).expect("parses");
        verify(&anchor, &cert, n, &claim)
    };
    assert!(check(&wire).is_ok(), "control: the honest certificate");

    let mut forged = wire.clone();
    let roots = forged["top"]["binding"]["member_roots"]
        .as_array_mut()
        .expect("member roots");
    assert!(
        roots.len() >= 2,
        "setup: a mixed log binds two member roots"
    );
    let mut root = roots[0][1].as_str().expect("digest").to_owned();
    root.replace_range(..1, if root.starts_with('A') { "B" } else { "A" });
    roots[0][1] = Value::String(root);
    let err = check(&forged).expect_err("a forged member root");
    assert_eq!(err.cause(), &Cause::Binding);
}
