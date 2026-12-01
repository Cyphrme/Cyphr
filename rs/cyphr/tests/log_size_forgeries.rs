//! A wrong log size, forged through the member alone: the three reproduced
//! cases that the two stand-alone log rules refuse without any boundary
//! opening (the commit-shape check and the no-collapse rule), run against
//! the real verifier and a real principal of four commits.
//!
//! * regrouped cozies read as a commit at a smaller size (`hacker-p-size.log`, true 4 claimed 2);
//! * a commit's own commit transaction read as a whole commit one level below the leaves
//!   (`architect-q3.log`, true 4 claimed 6, leaf 3);
//! * a path padded with self-sibling steps, so that genuine commits sit at a depth they do not have
//!   (`hacker-p11-collapse.log`, true 4 claimed 8).
//!
//! The cases that need a boundary opening to refuse (a genuine commit at
//! a false index: true 3 claimed 2, true 4 claimed 6 at index 4) are not
//! here; they belong with the openings.
//!
//! Every forgery is built from genuine commits and genuine siblings; the
//! controls first show the same material accepted at the true size.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::eml::Hasher as _;
use cyphr::proof::{Anchor, Certificate, Claim, ProofError, Root, verify};
use cyphr::replay::{StoredCoz, WireBundle};
use cyphr::signer::SoftwareSigner;
use cyphr::{HashAlg, Key, MaltHasher, Principal};
use serde_json::{Value, json};

const T: i64 = 1_700_000_000;
const AUTHORITY: &str = "cyphr.me";

fn b64(b: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(b)
}

/// An ES256 principal (so SHA-256 throughout) of four commits: the genesis,
/// then three `key/create` commits of one mutation transaction each.
async fn principal_of_four() -> Principal {
    let k = coz::Alg::ES256.generate_keypair();
    let tmb = k.alg.compute_thumbprint(&k.pub_bytes).expect("thumbprint");
    let key = Key::new(k.alg.name().to_string(), tmb.clone(), k.pub_bytes.clone()).expect("key");
    let s = SoftwareSigner::new(k.alg.name(), &k.prv_bytes, &k.pub_bytes, &tmb);
    let mut p = Principal::implicit(key).await.expect("principal");
    p.commit_genesis(&s, &[], T, AUTHORITY)
        .await
        .expect("genesis");
    for i in 1..4i64 {
        let n = coz::Alg::ES256.generate_keypair();
        let ntmb = n.alg.compute_thumbprint(&n.pub_bytes).expect("thumbprint");
        let nkey =
            Key::new(n.alg.name().to_string(), ntmb.clone(), n.pub_bytes.clone()).expect("key");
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
    assert_eq!(p.commit_count(), 4, "setup");
    p
}

fn bundle(p: &Principal, i: usize) -> WireBundle {
    WireBundle::of_commit(p.commit_at(i).expect("commit")).expect("bundle")
}

fn tr(p: &Principal, i: usize) -> Vec<u8> {
    p.commit_at(i)
        .expect("commit")
        .tr()
        .get(HashAlg::Sha256)
        .expect("a SHA-256 variant")
        .to_vec()
}

fn czd_of(blob: &[u8]) -> Vec<u8> {
    StoredCoz::from_wire(blob)
        .expect("coz")
        .czd()
        .as_bytes()
        .to_vec()
}

fn step(position: usize, sibling: &[u8]) -> Value {
    json!({"position": position, "siblings": [b64(sibling)]})
}

/// `honest` with its terminal path replaced.
fn with_terminal(honest: &Value, size: u64, index: u64, steps: Vec<Value>) -> Certificate {
    let mut w = honest.clone();
    w["terminal"]["size"] = json!(size);
    w["terminal"]["index"] = json!(index);
    w["terminal"]["steps"] = Value::Array(steps);
    serde_json::from_value(w).expect("certificate")
}

struct Setup {
    p: Principal,
    /// The genuine Principal Root of the four-commit log.
    root: Root,
    /// An honest certificate's wire form, to be edited.
    honest: Value,
}

async fn setup() -> Setup {
    let p = principal_of_four().await;
    let root = p.root_at(4).expect("root");
    let honest = serde_json::to_value(
        p.prove(
            4,
            &Claim::Member {
                index: 0,
                commit: bundle(&p, 0),
            },
        )
        .await
        .expect("prove"),
    )
    .expect("wire");
    Setup { p, root, honest }
}

fn lie(s: &Setup, size: u64) -> Anchor<'_> {
    Anchor::pin(Root {
        size,
        pr: s.root.pr.clone(),
    })
}

fn is_malformed(r: &Result<(), ProofError>) -> bool {
    matches!(r, Err(ProofError::Malformed(_)))
}

fn is_refuted(r: &Result<(), ProofError>) -> bool {
    matches!(r, Err(ProofError::Refuted(_)))
}

/// Control. Every commit of the log verifies at the true size and index
/// with the prover's own certificate: the rules refuse none of them.
#[tokio::test]
async fn control_every_honest_member_verifies() {
    let s = setup().await;
    let anchor = lie(&s, 4);
    for i in 0..4usize {
        let claim = Claim::Member {
            index: i as u64,
            commit: bundle(&s.p, i),
        };
        let cert = s.p.prove(4, &claim).await.expect("prove");
        assert_eq!(verify(&anchor, &cert, 4, &claim), Ok(()), "commit {i}");
    }
}

/// True 4 claimed 2: the cozies of commits 0 and 1 regrouped as two
/// transactions are one "commit 0" whose transaction root is the interior
/// node over the two. Its transactions each hold cozies of two `typ`s, so
/// it is not shaped like a commit and is refused before any hashing.
#[tokio::test]
async fn regrouped_cozies_are_not_a_commit() {
    let s = setup().await;
    let regroup = |a: usize, b: usize| WireBundle {
        actions: vec![],
        txs: vec![bundle(&s.p, a).txs.concat(), bundle(&s.p, b).txs.concat()],
        keys: vec![],
    };
    let forged = regroup(0, 1);
    let steps: Vec<Value> = s.honest["terminal"]["steps"]
        .as_array()
        .expect("steps")
        .iter()
        .skip(1)
        .cloned()
        .collect();
    assert_eq!(steps.len(), 1, "setup: the path above the interior node");
    let cert = with_terminal(&s.honest, 2, 0, steps);
    let claim = Claim::Member {
        index: 0,
        commit: forged,
    };
    let r = verify(&lie(&s, 2), &cert, 2, &claim);
    assert!(
        is_malformed(&r),
        "regrouped cozies of commits 0 and 1 not refused as malformed: {r:?}"
    );
}

/// True 4 claimed 6: commit 1's commit transaction alone, climbing through
/// its sibling mutation transaction, commit 0 and the other half, is
/// read as leaf 3 of a log of 6. A commit has a mutation transaction; this
/// bundle has none, and is refused before any hashing.
#[tokio::test]
async fn a_commit_transaction_alone_is_not_a_commit() {
    let s = setup().await;
    let c1 = bundle(&s.p, 1);
    assert_eq!(
        c1.txs.len(),
        2,
        "setup: one mutation transaction and the commit one"
    );
    let (czd_m, czd_c) = (czd_of(&c1.txs[0][0]), czd_of(&c1.txs[1][0]));
    let h = MaltHasher::new(HashAlg::Sha256);
    let m23 = h.node(&[&tr(&s.p, 2), &tr(&s.p, 3)]);
    let steps = vec![step(1, &czd_m), step(1, &tr(&s.p, 0)), step(0, &m23)];
    // The path is genuine: from the commit transaction alone it climbs to the
    // log's own Commit Root, so the bundle is the only thing wrong with it.
    let mut node = czd_c.clone();
    node = h.node(&[&czd_m, &node]);
    node = h.node(&[&tr(&s.p, 0), &node]);
    node = h.node(&[&node, &m23]);
    let cr =
        s.p.cr()
            .expect("cr")
            .as_multihash()
            .get(HashAlg::Sha256)
            .expect("variant")
            .to_vec();
    assert_eq!(node, cr, "setup: the forged path reaches the Commit Root");
    let cert = with_terminal(&s.honest, 6, 3, steps);
    let claim = Claim::Member {
        index: 3,
        commit: WireBundle {
            actions: vec![],
            txs: vec![c1.txs[1].clone()],
            keys: vec![],
        },
    };
    let r = verify(&lie(&s, 6), &cert, 6, &claim);
    assert!(
        is_malformed(&r),
        "a commit transaction alone accepted or refused for another reason: {r:?}"
    );
}

/// True 4 claimed 8: genuine commits 0 and 3 at leaves 0 and 7 of a log of
/// 8, each through a self-sibling step that the fold collapses. Both are
/// refused as paths, though every digest in them is genuine.
#[tokio::test]
async fn a_padded_path_does_not_reach_a_deeper_log() {
    let s = setup().await;
    let h = MaltHasher::new(HashAlg::Sha256);
    let t: Vec<Vec<u8>> = (0..4).map(|i| tr(&s.p, i)).collect();
    let (x, y) = (h.node(&[&t[0], &t[1]]), h.node(&[&t[2], &t[3]]));
    let anchor = lie(&s, 8);

    let at0 = with_terminal(
        &s.honest,
        8,
        0,
        vec![step(0, &t[0]), step(0, &t[1]), step(0, &y)],
    );
    let r0 = verify(
        &anchor,
        &at0,
        8,
        &Claim::Member {
            index: 0,
            commit: bundle(&s.p, 0),
        },
    );
    assert!(is_refuted(&r0), "genuine commit 0 at leaf 0 of 8: {r0:?}");

    let at7 = with_terminal(
        &s.honest,
        8,
        7,
        vec![step(1, &t[3]), step(1, &t[2]), step(1, &x)],
    );
    let r7 = verify(
        &anchor,
        &at7,
        8,
        &Claim::Member {
            index: 7,
            commit: bundle(&s.p, 3),
        },
    );
    assert!(is_refuted(&r7), "genuine commit 3 at leaf 7 of 8: {r7:?}");
}
