//! Real principals and forged statements of size, shared by the log-size
//! tests. Not a test file itself.
#![allow(dead_code)]

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::proof::{Anchor, Certificate, Claim, ProofError, Root, verify};
use cyphr::replay::WireBundle;
use cyphr::signer::SoftwareSigner;
use cyphr::{Key, Principal};
use serde_json::{Value, json};

pub const T: i64 = 1_700_000_000;
pub const AUTHORITY: &str = "cyphr.me";

pub fn b64(b: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(b)
}

/// A principal of `n` commits: the genesis, then `n - 1` `key/create`
/// commits by the genesis key. Single-algorithm (ES256, SHA-256) unless
/// `multi`, when the genesis key is Ed25519 (SHA-512) and the keys created
/// alternate ES256 and Ed25519, so two hash families are active from
/// commit 1 on.
pub async fn principal(n: usize, multi: bool) -> Principal {
    let first = if multi {
        coz::Alg::Ed25519
    } else {
        coz::Alg::ES256
    };
    let k = first.generate_keypair();
    let tmb = k.alg.compute_thumbprint(&k.pub_bytes).expect("thumbprint");
    let key = Key::new(k.alg.name().to_string(), tmb.clone(), k.pub_bytes.clone()).expect("key");
    let s = SoftwareSigner::new(k.alg.name(), &k.prv_bytes, &k.pub_bytes, &tmb);
    let mut p = Principal::implicit(key).await.expect("principal");
    p.commit_genesis(&s, &[], T, AUTHORITY)
        .await
        .expect("genesis");
    for i in 1..n as i64 {
        let alg = if multi && i % 2 == 0 {
            coz::Alg::Ed25519
        } else {
            coz::Alg::ES256
        };
        let nk = alg.generate_keypair();
        let ntmb = nk
            .alg
            .compute_thumbprint(&nk.pub_bytes)
            .expect("thumbprint");
        let nkey = Key::new(
            nk.alg.name().to_string(),
            ntmb.clone(),
            nk.pub_bytes.clone(),
        )
        .expect("key");
        let mut pay = json!({"alg": k.alg.name(), "id": b64(ntmb.as_bytes()), "now": T + 10 * i,
            "tmb": b64(tmb.as_bytes()), "typ": format!("{AUTHORITY}/cyphr/key/create")});
        pay.as_object_mut().expect("object").sort_keys();
        let v = serde_json::to_vec(&pay).expect("pay");
        let (sig, cad) =
            coz::sign_json(&v, k.alg.name(), &k.prv_bytes, &k.pub_bytes).expect("sign");
        let czd = coz::czd_for_alg(&cad, &sig, k.alg.name()).expect("czd");
        let mut scope = p.begin_commit();
        scope
            .verify_and_apply(&v, &sig, czd, Some(nkey))
            .expect("stage");
        scope
            .finalize_with_software(&s, T + 10 * i + 1, AUTHORITY)
            .await
            .expect("commit");
    }
    assert_eq!(p.commit_count(), n, "setup");
    p
}

pub fn bundle(p: &Principal, i: usize) -> WireBundle {
    WireBundle::of_commit(p.commit_at(i).expect("commit")).expect("bundle")
}

/// The prover's honest certificate for commit `i` at the full size, as wire.
pub async fn honest(p: &Principal, i: usize) -> Value {
    let n = p.commit_count() as u64;
    let claim = Claim::Member {
        index: i as u64,
        commit: bundle(p, i),
    };
    serde_json::to_value(p.prove(n, &claim).await.expect("prove")).expect("wire")
}

/// `honest` with only the terminal's stated size and index replaced; every
/// sibling and every opening is untouched.
pub fn restated(honest: &Value, size: u64, index: u64) -> Certificate {
    let mut w = honest.clone();
    w["terminal"]["size"] = json!(size);
    w["terminal"]["index"] = json!(index);
    serde_json::from_value(w).expect("certificate")
}

/// Verify `commit` as `index` of a log of `size` under the true Principal
/// Root pinned at that size: the verifier is told the same lie the
/// certificate states.
pub fn at(
    real: &Root,
    cert: &Certificate,
    size: u64,
    index: u64,
    commit: &WireBundle,
) -> Result<(), ProofError> {
    let anchor = Anchor::pin(Root {
        size,
        pr: real.pr.clone(),
    });
    verify(
        &anchor,
        cert,
        size,
        &Claim::Member {
            index,
            commit: commit.clone(),
        },
    )
}

pub fn is_refusal(r: &Result<(), ProofError>) -> bool {
    matches!(r, Err(ProofError::Refuted(_) | ProofError::Malformed(_)))
}

pub struct Kp {
    pub alg: String,
    pub pubb: Vec<u8>,
    pub prv: Vec<u8>,
    pub tmb: coz::Thumbprint,
}

pub fn kp(alg: coz::Alg) -> Kp {
    let k = alg.generate_keypair();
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

fn signer(k: &Kp) -> SoftwareSigner {
    SoftwareSigner::new(&k.alg, &k.prv, &k.pubb, &k.tmb)
}

/// One commit by `by`: `typ` (`create` or `replace`) of `id`. A replace
/// retires its signer, so the key it introduced closes the commit.
async fn commit_key(p: &mut Principal, by: &Kp, typ: &str, id: &Kp, now: i64) {
    let t = |k: &Kp| b64(k.tmb.as_bytes());
    let mut pay = json!({"alg": by.alg, "id": t(id), "now": now, "tmb": t(by),
                         "typ": format!("{AUTHORITY}/cyphr/key/{typ}")});
    pay.as_object_mut().expect("object").sort_keys();
    let v = serde_json::to_vec(&pay).expect("pay");
    let (sig, cad) = coz::sign_json(&v, &by.alg, &by.prv, &by.pubb).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &by.alg).expect("czd");
    let mut scope = p.begin_commit();
    scope
        .verify_and_apply(&v, &sig, czd, Some(key_of(id)))
        .expect("stage");
    let closer = if typ == "replace" { id } else { by };
    scope
        .finalize_with_software(&signer(closer), now + 1, AUTHORITY)
        .await
        .expect("commit");
}

/// A PR-level nonce create by `by`, as its own commit: a commit that adds
/// no key, so no hash family opens or closes.
async fn commit_nonce(p: &mut Principal, by: &Kp, seed: u8, now: i64) {
    let id = format!("SHA-256:{}", b64(&[seed; 32]));
    let mut pay = json!({"alg": by.alg, "id": id, "now": now, "tmb": b64(by.tmb.as_bytes()),
                         "typ": format!("{AUTHORITY}/cyphr/nonce/create")});
    pay.as_object_mut().expect("object").sort_keys();
    let v = serde_json::to_vec(&pay).expect("pay");
    let (sig, cad) = coz::sign_json(&v, &by.alg, &by.prv, &by.pubb).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &by.alg).expect("czd");
    let mut scope = p.begin_commit();
    scope.verify_and_apply(&v, &sig, czd, None).expect("nonce");
    scope
        .finalize_with_software(&signer(by), now + 1, AUTHORITY)
        .await
        .expect("commit");
}

/// Genesis by an Ed25519 key (SHA-512), `pre` nonce commits, a
/// `key/replace` to an ES256 key (SHA-256) at index `pre + 1`, then `post`
/// nonce commits by the new key: `pre + post + 2` commits, so a commit of
/// the first era is a member only through a stitch across the replace.
pub async fn replaced(pre: usize, post: usize) -> Principal {
    let (a, b) = (kp(coz::Alg::Ed25519), kp(coz::Alg::ES256));
    let mut p = Principal::implicit(key_of(&a)).await.expect("principal");
    p.commit_genesis(&signer(&a), &[], T, AUTHORITY)
        .await
        .expect("genesis");
    let mut now = T;
    for k in 0..pre {
        now += 10;
        commit_nonce(&mut p, &a, k as u8 + 1, now).await;
    }
    now += 10;
    commit_key(&mut p, &a, "replace", &b, now).await;
    for k in 0..post {
        now += 10;
        commit_nonce(&mut p, &b, k as u8 + 101, now).await;
    }
    assert_eq!(p.commit_count(), pre + post + 2, "setup");
    p
}
