//! Principals to open and a way to edit an opening one digest at a time,
//! for the portable-verifier acceptance tests. Integration tests are
//! separate crates, so each pulls this in with `mod inclusion_support;`
//! and uses a subset.
#![allow(dead_code)]

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use coz::digest::Digest;
use coz::sha2::{Sha256, Sha384, Sha512};
use cyphr::signer::SoftwareSigner;
use cyphr::{HashAlg, Key, KeyOpening, Principal, PrincipalState};
use serde_json::json;

pub const T: i64 = 1_700_000_000;
pub const AUTH: &str = "cyphr.me";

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

/// The `i`th key of a generated principal. The genesis key is ES256
/// (SHA-256); every third key after it is Ed25519 (SHA-512), so a principal
/// of two or more keys carries two hash families.
pub fn kp_for(i: usize) -> Kp {
    kp(if i % 3 == 1 {
        coz::Alg::Ed25519
    } else {
        coz::Alg::ES256
    })
}

pub fn key_of(k: &Kp) -> Key {
    Key::new(k.alg.clone(), k.tmb.clone(), k.pubb.clone()).expect("key binds its tmb")
}

pub fn signer(k: &Kp) -> SoftwareSigner {
    SoftwareSigner::new(&k.alg, &k.prv, &k.pubb, &k.tmb)
}

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

type Signed = (Vec<u8>, Vec<u8>, coz::Czd);

fn sign(k: &Kp, mut pay: serde_json::Value) -> Signed {
    pay.as_object_mut().expect("pay object").sort_keys();
    let v = serde_json::to_vec(&pay).expect("serialize pay");
    let (sig, cad) = coz::sign_json(&v, &k.alg, &k.prv, &k.pubb).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &k.alg).expect("czd");
    (v, sig, czd)
}

/// One commit of `cozies`, closed by `fin`.
async fn commit(p: &mut Principal, fin: &Kp, cozies: Vec<(Signed, Option<Key>)>, now: i64) {
    let mut scope = p.begin_commit();
    for ((pay, sig, czd), key) in cozies {
        scope.verify_and_apply(&pay, &sig, czd, key).expect("apply");
    }
    scope
        .finalize_with_software(&signer(fin), now, AUTH)
        .await
        .expect("commit");
}

/// The shape of a generated principal: `keys` keys from its genesis commit,
/// then one commit of each level's nonces, then (with `data`) a data action
/// and the `ds/create` that names it.
#[derive(Clone, Copy, Debug)]
pub struct Spec {
    pub keys: usize,
    pub kt_nonces: usize,
    pub at_nonces: usize,
    pub pr_nonces: usize,
    pub data: bool,
}

pub struct World {
    pub p: Principal,
    pub ks: Vec<Kp>,
}

fn nonce_id(level: u8, i: usize) -> String {
    let mut bytes = vec![0xEE; 32];
    bytes[0] = level;
    bytes[1..3].copy_from_slice(&(i as u16).to_be_bytes());
    format!("SHA-256:{}", b64(&bytes))
}

pub async fn world(spec: Spec) -> World {
    let ks: Vec<Kp> = (0..spec.keys).map(kp_for).collect();
    let others: Vec<Key> = ks[1..].iter().map(key_of).collect();
    let mut p = Principal::implicit(key_of(&ks[0])).await.expect("implicit");
    p.commit_genesis(&signer(&ks[0]), &others, T, AUTH)
        .await
        .expect("genesis commit");
    let by = &ks[0];
    let mut now = T + 10;
    for (level, path, count) in [
        (1u8, "cyphr/AT/KT", spec.kt_nonces),
        (2, "cyphr/AT", spec.at_nonces),
        (3, "cyphr", spec.pr_nonces),
    ] {
        if count == 0 {
            continue;
        }
        let cozies = (0..count)
            .map(|i| {
                let pay = json!({"alg": by.alg, "id": nonce_id(level, i), "now": now,
                                 "tmb": b64(by.tmb.as_bytes()),
                                 "typ": format!("{AUTH}/{path}/nonce/create")});
                (sign(by, pay), None)
            })
            .collect();
        commit(&mut p, by, cozies, now).await;
        now += 10;
    }
    if spec.data {
        let tmb = b64(by.tmb.as_bytes());
        let pay = json!({"msg": "hello", "now": now, "tmb": tmb, "alg": by.alg,
                         "typ": format!("{AUTH}/comment/create")});
        let (v, sig, czd) = sign(by, pay);
        p.verify_and_record_action(&v, &sig, czd)
            .await
            .expect("record");
        let mut scope = p.begin_commit();
        let dr = scope
            .data_tree_id()
            .await
            .expect("dr")
            .expect("a data action");
        let pay = json!({"id": dr, "now": now + 1, "tmb": tmb, "alg": by.alg,
                         "typ": format!("{AUTH}/{}", cyphr::parsed_coz::typ::DS_CREATE)});
        let (v, sig, czd) = sign(by, pay);
        scope
            .verify_and_apply(&v, &sig, czd, None)
            .expect("ds/create");
        scope
            .finalize_with_software(&signer(by), now + 1, AUTH)
            .await
            .expect("commit");
    }
    World { p, ks }
}

/// `by` signs `key/create` of `new` dated `now` and closes the commit; the
/// key reaches the principal carrying `claimed_first_seen`.
pub async fn add_key(p: &mut Principal, by: &Kp, new: &Kp, claimed_first_seen: i64, now: i64) {
    let pay = json!({"alg": by.alg, "id": b64(new.tmb.as_bytes()), "now": now,
                     "tmb": b64(by.tmb.as_bytes()), "typ": format!("{AUTH}/cyphr/key/create")});
    let coz = sign(by, pay);
    let key = key_of(new).with_first_seen(claimed_first_seen);
    commit(p, by, vec![(coz, Some(key))], now).await;
}

/// Key 0 signs a data action dated `now` and the principal holds it: no
/// commit follows, so the Data Tree gains it between commits.
pub async fn hold_action(w: &mut World, now: i64, msg: &str) {
    let by = &w.ks[0];
    let pay = json!({"msg": msg, "now": now, "tmb": b64(by.tmb.as_bytes()), "alg": by.alg,
                     "typ": format!("{AUTH}/comment/create")});
    let (v, sig, czd) = sign(by, pay);
    w.p.verify_and_record_action(&v, &sig, czd)
        .await
        .expect("record");
}

/// `by` deletes the key `target` from the key tree, in one commit.
pub async fn delete_key(w: &mut World, by: usize, target: usize, now: i64) {
    let pay = json!({"alg": w.ks[by].alg, "id": b64(w.ks[target].tmb.as_bytes()), "now": now,
                     "tmb": b64(w.ks[by].tmb.as_bytes()), "typ": format!("{AUTH}/cyphr/key/delete")});
    let coz = sign(&w.ks[by], pay);
    commit(&mut w.p, &w.ks[by], vec![(coz, None)], now).await;
}

/// Key `who` revokes itself and `fin` closes the commit.
pub async fn revoke_key(w: &mut World, who: usize, fin: usize, now: i64) {
    let pay = json!({"alg": w.ks[who].alg, "now": now, "rvk": now,
                     "tmb": b64(w.ks[who].tmb.as_bytes()), "typ": format!("{AUTH}/cyphr/key/revoke")});
    let coz = sign(&w.ks[who], pay);
    commit(&mut w.p, &w.ks[fin], vec![(coz, None)], now).await;
}

/// The families a state's Principal Root carries.
pub fn families(state: &PrincipalState) -> Vec<HashAlg> {
    state.pr().0.algorithms().collect()
}

/// The opening of `tmb` in every family of the Principal Root.
pub async fn openings(p: &mut Principal, tmb: &coz::Thumbprint) -> Vec<KeyOpening> {
    let mut out = Vec::new();
    for alg in families(p) {
        out.push(
            p.key_opening(tmb, alg)
                .await
                .unwrap_or_else(|e| panic!("opening of {tmb:?} in {alg}: {e}")),
        );
    }
    out
}

pub fn hash(alg: HashAlg, data: &[u8]) -> Vec<u8> {
    match alg {
        HashAlg::Sha256 => Sha256::digest(data).to_vec(),
        HashAlg::Sha384 => Sha384::digest(data).to_vec(),
        HashAlg::Sha512 => Sha512::digest(data).to_vec(),
    }
}

/// A key's leaf in family `alg` (SPEC 14.2): its thumbprint in its own
/// family, the family's hash of it in any other.
pub fn leaf_of(key: &Key, alg: HashAlg) -> Vec<u8> {
    if key.hash_alg() == alg {
        key.tmb().as_bytes().to_vec()
    } else {
        hash(alg, key.tmb().as_bytes())
    }
}

// ---- single-digest edits ----

pub type List = Vec<Vec<u8>>;

fn constant(list: &[Vec<u8>]) -> bool {
    list.windows(2).all(|w| w[0] == w[1])
}

/// SPEC 3.7: equal digests collapse, so a list of one digest and a list of
/// that digest repeated fold alike. An edit between two such lists changes
/// no fold and is not an edit of what the list says.
fn same_fold_class(a: &[Vec<u8>], b: &[Vec<u8>]) -> bool {
    !a.is_empty() && !b.is_empty() && constant(a) && constant(b) && a[0] == b[0]
}

/// Every single-digest edit of `list`: one byte of a digest changed (its
/// first and its last), a digest removed, one repeated next to itself, two
/// neighbours exchanged. An edit that leaves the list folding as it did,
/// by the collapse rule above, is left out.
pub fn list_edits(list: &[Vec<u8>]) -> Vec<(String, List)> {
    let mut out: Vec<(String, List)> = Vec::new();
    let mut push = |name: String, edited: List| {
        if edited != list && !same_fold_class(list, &edited) {
            out.push((name, edited));
        }
    };
    for i in 0..list.len() {
        for byte in [0, list[i].len() - 1] {
            let mut e = list.to_vec();
            e[i][byte] ^= 0xFF;
            push(format!("byte {byte} of digest {i}"), e);
        }
        let mut e = list.to_vec();
        e.remove(i);
        push(format!("remove digest {i}"), e);
        let mut e = list.to_vec();
        e.insert(i, list[i].clone());
        push(format!("repeat digest {i}"), e);
        if i + 1 < list.len() {
            let mut e = list.to_vec();
            e.swap(i, i + 1);
            push(format!("exchange digests {i} and {}", i + 1), e);
        }
    }
    out
}

/// Every opening that differs from `op` by one single-digest edit of one of
/// its lists, named by the list and the edit.
pub fn single_edits(op: &KeyOpening) -> Vec<(String, KeyOpening)> {
    let mut out = Vec::new();
    for (l, list) in op.kt.iter().enumerate() {
        for (name, edited) in list_edits(list) {
            let mut o = op.clone();
            o.kt[l] = edited;
            out.push((format!("kt[{l}]: {name}"), o));
        }
    }
    type Pick = fn(&mut KeyOpening) -> &mut List;
    let parts: [(&str, &List, Pick); 3] = [
        ("at", &op.at, |o| &mut o.at),
        ("st", &op.st, |o| &mut o.st),
        ("pt", &op.pt, |o| &mut o.pt),
    ];
    for (which, list, pick) in parts {
        for (name, edited) in list_edits(list) {
            let mut o = op.clone();
            *pick(&mut o) = edited;
            out.push((format!("{which}: {name}"), o));
        }
    }
    out
}

// ---- certificates ----

pub fn encode(list: &[Vec<u8>]) -> serde_json::Value {
    list.iter().map(|d| b64(d)).collect::<Vec<_>>().into()
}

pub fn decode(value: &serde_json::Value) -> List {
    value
        .as_array()
        .expect("the per-family list of base64url digests: the children shape")
        .iter()
        .map(|d| {
            Base64UrlUnpadded::decode_vec(d.as_str().expect("a digest string"))
                .expect("base64url digest")
        })
        .collect()
}

/// The membership certificate for the last commit of `p`, in its wire form,
/// with the root it pins, its size and the commit's bundle.
pub async fn member_certificate(
    p: &Principal,
) -> (
    cyphr::proof::Root,
    u64,
    u64,
    cyphr::replay::CommitWire,
    serde_json::Value,
) {
    let size = p.commit_count() as u64;
    let index = size - 1;
    let commit = cyphr::replay::CommitWire::of_commit(p.commit_at(index as usize).expect("commit"))
        .expect("a commit bundle");
    let claim = cyphr::proof::Claim::Member {
        index,
        commit: commit.clone(),
    };
    let cert = p.prove(size, &claim).await.expect("prove");
    (
        p.root_at(size).expect("root"),
        size,
        index,
        commit,
        serde_json::to_value(&cert).expect("wire"),
    )
}

/// `verify` on a certificate given in its wire form: `Ok` only if it parses
/// and verifies.
pub fn accepted(
    root: &cyphr::proof::Root,
    size: u64,
    index: u64,
    commit: &cyphr::replay::CommitWire,
    wire: &serde_json::Value,
) -> bool {
    let Ok(cert) = serde_json::from_value::<cyphr::proof::Certificate>(wire.clone()) else {
        return false;
    };
    let claim = cyphr::proof::Claim::Member {
        index,
        commit: commit.clone(),
    };
    cyphr::proof::verify(
        &cyphr::proof::Anchor::pin(root.clone()),
        &cert,
        size,
        &claim,
    )
    .is_ok()
}
