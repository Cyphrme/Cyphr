//! Real principals and forged statements of size, shared by the log-size
//! tests. Not a test file itself.
#![allow(dead_code)]

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::eml::Hasher as _;
use cyphr::proof::{Anchor, Certificate, Claim, ProofError, Root, verify};
use cyphr::signer::SoftwareSigner;
use cyphr::{HashAlg, Key, MaltHasher, Principal};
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

pub fn bundle(p: &Principal, i: usize) -> cyphr::replay::CommitWire {
    cyphr::replay::CommitWire::of_commit(p.commit_at(i).expect("commit")).expect("a commit bundle")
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
    commit: &cyphr::replay::CommitWire,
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

pub fn key_of(k: &Kp) -> Key {
    Key::new(k.alg.clone(), k.tmb.clone(), k.pubb.clone()).expect("key binds its tmb")
}

pub fn signer(k: &Kp) -> SoftwareSigner {
    SoftwareSigner::new(&k.alg, &k.prv, &k.pubb, &k.tmb)
}

/// One commit by `by`: `typ` (`create` or `replace`) of `id`. A replace
/// retires its signer, so the key it introduced closes the commit.
pub async fn commit_key(p: &mut Principal, by: &Kp, typ: &str, id: &Kp, now: i64) {
    let t = |k: &Kp| b64(k.tmb.as_bytes());
    let mut pay = json!({"alg": by.alg, "id": t(id), "now": now, "tmb": t(by),
                         "typ": format!("{AUTHORITY}/cyphr/key/{typ}")});
    pay.as_object_mut().expect("object").sort_keys();
    let v = serde_json::to_vec(&pay).expect("pay");
    let (sig, cad) = coz::sign_json(&v, &by.alg, &by.prv, &by.pubb).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &by.alg).expect("czd");
    let mut scope = p.begin_commit();
    scope
        .verify_and_apply(&v, &sig, czd, (typ != "delete").then(|| key_of(id)))
        .expect("stage");
    let closer = if typ == "replace" { id } else { by };
    scope
        .finalize_with_software(&signer(closer), now + 1, AUTHORITY)
        .await
        .expect("commit");
}

/// A PR-level nonce create by `by`, as its own commit: a commit that adds
/// no key, so no hash family opens or closes.
pub async fn commit_nonce(p: &mut Principal, by: &Kp, seed: u8, now: i64) {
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

/// A level's boundary openings with its leading null mountain of
/// `true_nulls` leaves (a power of two of at least 4, a whole mountain of
/// the level's tree) reshaped to `claimed_nulls`: every all-null subtree
/// collapses to the single null digest, so the mountain can be given any
/// height with the same sibling digest, and the openings after it keep
/// their own steps and move by the difference.
pub fn reshaped_bounds(bounds: &Value, true_nulls: u64, claimed_nulls: u64) -> Value {
    let nil = bounds[0]["steps"][0]["siblings"][0].clone();
    let shift = claimed_nulls.wrapping_sub(true_nulls);
    let true_levels = true_nulls.trailing_zeros() as usize;
    let levels = claimed_nulls.trailing_zeros() as usize;
    // The null mountain's bag step: the step past its levels in the honest
    // leaf-0 path.
    let bag = bounds[0]["steps"][true_levels].clone();
    let mut out = Vec::new();
    for (index, position) in [(0u64, 0), (claimed_nulls - 1, 1)] {
        let mut steps: Vec<Value> = (0..levels)
            .map(|_| json!({"position": position, "siblings": [nil.clone()]}))
            .collect();
        steps.push(bag.clone());
        out.push(json!({"index": index, "steps": steps}));
    }
    for b in bounds.as_array().expect("bounds") {
        let i = b["index"].as_u64().expect("index");
        if i >= true_nulls {
            let mut b = b.clone();
            b["index"] = json!(i.wrapping_add(shift));
            out.push(b);
        }
    }
    Value::Array(out)
}

/// `honest` (a membership certificate whose terminal tree begins with a
/// whole null mountain of `true_nulls` leaves) with that mountain reshaped
/// to `claimed_nulls`. Returns the certificate and the size and index it now
/// states for `member` (a commit after the nulls).
pub fn null_reshaped(
    honest: &Value,
    true_nulls: u64,
    claimed_nulls: u64,
    member: u64,
) -> (Certificate, u64, u64) {
    let mut w = honest.clone();
    let shift = claimed_nulls.wrapping_sub(true_nulls);
    w["bounds"] = reshaped_bounds(&honest["bounds"], true_nulls, claimed_nulls);
    let size = w["terminal"]["size"]
        .as_u64()
        .expect("a path terminal")
        .wrapping_add(shift);
    let index = member.wrapping_add(shift);
    w["terminal"]["size"] = json!(size);
    w["terminal"]["index"] = json!(index);
    (serde_json::from_value(w).expect("certificate"), size, index)
}

/// Genesis by an Ed25519 key (SHA-512), `pre` nonce commits, a `key/replace`
/// to an ES256 key (SHA-256) at index `pre + 1`, `mid` nonce commits, a
/// `key/replace` to an ES384 key (SHA-384) at index `pre + mid + 2`, then
/// `post` nonce commits: a commit of the middle era is a member of the tip
/// through one stitch, and the SHA-256 and SHA-384 trees each begin with a
/// run of nulls.
pub async fn replaced_twice(pre: usize, mid: usize, post: usize) -> Principal {
    let (a, b, c) = (
        kp(coz::Alg::Ed25519),
        kp(coz::Alg::ES256),
        kp(coz::Alg::ES384),
    );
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
    for k in 0..mid {
        now += 10;
        commit_nonce(&mut p, &b, k as u8 + 101, now).await;
    }
    now += 10;
    commit_key(&mut p, &b, "replace", &c, now).await;
    for k in 0..post {
        now += 10;
        commit_nonce(&mut p, &c, k as u8 + 201, now).await;
    }
    assert_eq!(p.commit_count(), pre + mid + post + 3, "setup");
    p
}

/// A level's boundary openings with the mountain that starts at leaf `first`
/// and is `2^h` leaves, whose first and last leaf are null, restretched to
/// `2^h2` leaves: a null leaf climbing from a null beside a null is a null,
/// so a step of that kind added under (or dropped from) both boundary paths
/// gives the mountain another height with the same peak. The openings after
/// it keep their own steps and move by the difference.
pub fn restretched_bounds(bounds: &Value, first: u64, h: u32, h2: u32) -> Value {
    let nil = b64(&MaltHasher::new(HashAlg::Sha256).leaf(&[]));
    let (last, last2) = (first + (1u64 << h) - 1, first + (1u64 << h2) - 1);
    let shift = (1u64 << h2).wrapping_sub(1u64 << h);
    let mut out = Vec::new();
    for b in bounds.as_array().expect("bounds") {
        let i = b["index"].as_u64().expect("index");
        let mut b = b.clone();
        if i == first || i == last {
            let position = if i == first { 0 } else { 1 };
            let mut steps: Vec<Value> = b["steps"].as_array().expect("steps").clone();
            if h2 >= h {
                for _ in h..h2 {
                    steps.insert(0, json!({"position": position, "siblings": [nil.clone()]}));
                }
            } else {
                steps.drain(0..(h - h2) as usize);
            }
            b["steps"] = Value::Array(steps);
            b["index"] = json!(if i == first { first } else { last2 });
        } else if i > last {
            b["index"] = json!(i.wrapping_add(shift));
        }
        out.push(b);
    }
    Value::Array(out)
}

/// `honest` with a mountain restretched (see [`restretched_bounds`]) and the
/// size and index it states for `member` (past the mountain) moved with it.
pub fn restretched(
    honest: &Value,
    first: u64,
    h: u32,
    h2: u32,
    member: u64,
) -> (Certificate, u64, u64) {
    let mut w = honest.clone();
    let shift = (1u64 << h2).wrapping_sub(1u64 << h);
    w["bounds"] = restretched_bounds(&honest["bounds"], first, h, h2);
    let size = w["terminal"]["size"]
        .as_u64()
        .expect("a path terminal")
        .wrapping_add(shift);
    let index = member.wrapping_add(shift);
    w["terminal"]["size"] = json!(size);
    w["terminal"]["index"] = json!(index);
    (serde_json::from_value(w).expect("certificate"), size, index)
}

/// Genesis by an ES256 key `a` (SHA-256), which creates an Ed25519 key `b`
/// (SHA-512), then nonce commits until `before` commits (a power of two) have
/// SHA-256 leaves; then `b` deletes `a`, so SHA-256 leaves are null until `b`
/// creates an ES256 key again. With `mixed` false the null run is `run`
/// commits (the delete and the nonces after it) and the log ends at the
/// re-adding commit; with `mixed` true the run is the shape null, real, real,
/// null (`run` is 4) and the log ends at a second re-adding commit.
pub async fn gapped(before: usize, run: usize, mixed: bool) -> Principal {
    let (a, b) = (kp(coz::Alg::ES256), kp(coz::Alg::Ed25519));
    let mut p = Principal::implicit(key_of(&a)).await.expect("principal");
    p.commit_genesis(&signer(&a), &[], T, AUTHORITY)
        .await
        .expect("genesis");
    let mut now = T;
    let mut tick = || {
        now += 10;
        now
    };
    commit_key(&mut p, &a, "create", &b, tick()).await;
    for k in 0..before - 2 {
        commit_nonce(&mut p, &a, k as u8 + 1, tick()).await;
    }
    commit_key(&mut p, &b, "delete", &a, tick()).await;
    if mixed {
        let a2 = kp(coz::Alg::ES256);
        commit_key(&mut p, &b, "create", &a2, tick()).await;
        commit_nonce(&mut p, &b, 150, tick()).await;
        commit_key(&mut p, &b, "delete", &a2, tick()).await;
        commit_key(&mut p, &b, "create", &kp(coz::Alg::ES256), tick()).await;
        assert_eq!(p.commit_count(), before + 5, "setup");
    } else {
        for k in 0..run - 1 {
            commit_nonce(&mut p, &b, k as u8 + 151, tick()).await;
        }
        commit_key(&mut p, &b, "create", &kp(coz::Alg::ES256), tick()).await;
        assert_eq!(p.commit_count(), before + run + 1, "setup");
    }
    p
}

pub fn alg_of(k: u8) -> coz::Alg {
    match k % 3 {
        0 => coz::Alg::ES256,
        1 => coz::Alg::ES384,
        _ => coz::Alg::Ed25519,
    }
}

/// The history `ops` names: each `(op, alg)` is a nonce, a key created, a
/// key replaced or the newest key deleted (a nonce when only one key is
/// held), by the oldest key held.
pub async fn history(ops: &[(u8, u8)]) -> Principal {
    let first = kp(alg_of(ops.first().map_or(0, |o| o.1)));
    let mut p = Principal::implicit(key_of(&first))
        .await
        .expect("principal");
    p.commit_genesis(&signer(&first), &[], T, AUTHORITY)
        .await
        .expect("genesis");
    let mut held: Vec<Kp> = vec![first];
    let mut now = T;
    for (seed, &(op, a)) in ops.iter().skip(1).enumerate() {
        now += 10;
        match op % 4 {
            1 => {
                let k = kp(alg_of(a));
                commit_key(&mut p, &held[0], "create", &k, now).await;
                held.push(k);
            },
            2 => {
                let k = kp(alg_of(a));
                commit_key(&mut p, &held[0], "replace", &k, now).await;
                held.remove(0);
                held.push(k);
            },
            3 if held.len() > 1 => {
                let gone = held.pop().expect("a second key");
                commit_key(&mut p, &held[0], "delete", &gone, now).await;
            },
            _ => commit_nonce(&mut p, &held[0], seed as u8, now).await,
        }
    }
    p
}

/// Genesis by an ES256 key `a` (SHA-256), which creates an Ed25519 key `b`;
/// SHA-256 leaves are real for 16 commits, null for 8 (`b` deletes `a`), real
/// for 4 (an ES256 key created again, which signs three of them), null for 2 (deleted again), then
/// real at the last of 31 commits: peaks 16, 8, 4, 2, 1, the nulls in two runs
/// (the second and the fourth), each ended by a commit that re-adds the family.
pub async fn gapped_twice() -> Principal {
    let (a, b) = (kp(coz::Alg::ES256), kp(coz::Alg::Ed25519));
    let mut p = Principal::implicit(key_of(&a)).await.expect("principal");
    p.commit_genesis(&signer(&a), &[], T, AUTHORITY)
        .await
        .expect("genesis");
    let mut now = T;
    let mut tick = || {
        now += 10;
        now
    };
    commit_key(&mut p, &a, "create", &b, tick()).await;
    for k in 0..14 {
        commit_nonce(&mut p, &a, k as u8 + 1, tick()).await;
    }
    commit_key(&mut p, &b, "delete", &a, tick()).await;
    for k in 0..7 {
        commit_nonce(&mut p, &b, k as u8 + 101, tick()).await;
    }
    let a2 = kp(coz::Alg::ES256);
    commit_key(&mut p, &b, "create", &a2, tick()).await;
    for k in 0..3 {
        commit_nonce(&mut p, &a2, k as u8 + 151, tick()).await;
    }
    commit_key(&mut p, &b, "delete", &a2, tick()).await;
    commit_nonce(&mut p, &b, 201, tick()).await;
    commit_key(&mut p, &b, "create", &kp(coz::Alg::ES256), tick()).await;
    assert_eq!(p.commit_count(), 31, "setup");
    p
}
