//! A membership path is pinned to its skeleton's length. The spine verifier
//! checks only the trailing steps against the skeleton and hash-chains any
//! leading ones, so without the pin a genuine, well-shaped commit could be
//! shown at a false size and index by a leading prefix step: here genuine
//! commit 0 of a 4-commit log, claimed as index 0 of a log of 2, by one
//! prefix step plus the size-2 skeleton's step. The bundle is a real commit,
//! so the refusal is the path's, not a shape refusal.
use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::eml::Hasher as _;
use cyphr::proof::{Anchor, Cause, Certificate, Claim, ProofError, Root, verify};
use cyphr::signer::SoftwareSigner;
use cyphr::{HashAlg, Key, MaltHasher, Principal};
use serde_json::{Value, json};

const T: i64 = 1_700_000_000;
fn b64(b: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(b)
}

#[tokio::test]
async fn a_genuine_commit_at_a_false_size_by_a_prefix_step_is_refused() {
    let k = coz::Alg::ES256.generate_keypair();
    let tmb = k.alg.compute_thumbprint(&k.pub_bytes).unwrap();
    let key = Key::new(k.alg.name().to_string(), tmb.clone(), k.pub_bytes.clone()).unwrap();
    let s = SoftwareSigner::new(k.alg.name(), &k.prv_bytes, &k.pub_bytes, &tmb);
    let mut p = Principal::implicit(key).await.unwrap();
    p.commit_genesis(&s, &[], T, "cyphr.me").await.unwrap();
    for i in 1..4i64 {
        let n = coz::Alg::ES256.generate_keypair();
        let ntmb = n.alg.compute_thumbprint(&n.pub_bytes).unwrap();
        let nkey = Key::new(n.alg.name().to_string(), ntmb.clone(), n.pub_bytes.clone()).unwrap();
        let mut pay = json!({"alg": k.alg.name(), "id": b64(ntmb.as_bytes()), "now": T + 10 * i,
            "tmb": b64(tmb.as_bytes()), "typ": "cyphr.me/cyphr/key/create"});
        pay.as_object_mut().unwrap().sort_keys();
        let v = serde_json::to_vec(&pay).unwrap();
        let (sig, cad) = coz::sign_json(&v, k.alg.name(), &k.prv_bytes, &k.pub_bytes).unwrap();
        let czd = coz::czd_for_alg(&cad, &sig, k.alg.name()).unwrap();
        let mut scope = p.begin_commit();
        scope.verify_and_apply(&v, &sig, czd, Some(nkey)).unwrap();
        scope
            .finalize_with_software(&s, T + 10 * i + 1, "cyphr.me")
            .await
            .unwrap();
    }
    let n = p.commit_count() as u64;
    let h = MaltHasher::new(HashAlg::Sha256);
    let t: Vec<Vec<u8>> = (0..4)
        .map(|i| {
            p.commit_at(i)
                .unwrap()
                .tr()
                .get(HashAlg::Sha256)
                .unwrap()
                .to_vec()
        })
        .collect();
    let y = h.node(&[&t[2], &t[3]]);
    let real = p.root_at(n).unwrap();
    let c0 =
        cyphr::replay::CommitWire::of_commit(p.commit_at(0).unwrap()).expect("a commit bundle");
    let mut w: Value = serde_json::to_value(
        p.prove(
            n,
            &Claim::Member {
                index: 0,
                commit: c0.clone(),
            },
        )
        .await
        .unwrap(),
    )
    .unwrap();
    // Size 2 skeleton for index 0 is one step at position 0; prepend a prefix step.
    w["terminal"]["size"] = json!(2);
    w["terminal"]["index"] = json!(0);
    w["terminal"]["steps"] =
        json!([{"position": 0, "siblings": [b64(&t[1])]}, {"position": 0, "siblings": [b64(&y)]}]);
    let cert: Certificate = serde_json::from_value(w).unwrap();
    let r = verify(
        &Anchor::pin(Root {
            size: 2,
            pr: real.pr.clone(),
        }),
        &cert,
        2,
        &Claim::Member {
            index: 0,
            commit: c0,
        },
    );
    assert!(
        matches!(&r, Err(e @ ProofError::Refuted(_)) if matches!(e.cause(), Cause::Mismatch(_))),
        "a genuine commit at a false size by a prefix step: {r:?}"
    );
}
