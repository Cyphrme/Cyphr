//! The portable verifiers (`docs/specs/proof-portability.md`, forge #19): a
//! third party holding only a trusted Principal Root checks a key or a
//! commit against it, from values alone. Every verifier call below takes a
//! `Key`, a `PrincipalRoot`, and an opening or a certificate; none takes a
//! `Principal`, a store, or a tree.
//!
//! An opening is the disclosed children of each node on the member's path,
//! bucket first and the root node last. The verifier recomputes each level
//! from them with the protocol's own fold and takes nothing else from the
//! prover: no shape, no index, no intermediate root. The first six tests
//! are the adversarial ones the positional trees' proofs had; the rest pin
//! the certificate's shape and the transaction verifier's agreement with
//! `proof::verify`.
//!
//! Red until the verifiers and `PrincipalState::key_opening` are
//! implemented: each test first asserts that the honest opening verifies,
//! so a refusal that is only the stub's refusal does not pass.

mod inclusion_support;

use cyphr::proof::{Anchor, Claim, verify};
use cyphr::{
    Error, HashAlg, MultihashDigest, Principal, PrincipalRoot, StateDigest, verify_key_inclusion,
    verify_transaction_inclusion,
};
use inclusion_support::*;
use serde_json::json;

const PLAIN: Spec = Spec {
    keys: 4,
    kt_nonces: 0,
    at_nonces: 0,
    pr_nonces: 0,
    data: false,
};

/// Every list of an opening longer than one digest: the AT, ST and PT
/// children all have a role cell at child 0.
const ROLES: Spec = Spec {
    keys: 3,
    kt_nonces: 1,
    at_nonces: 2,
    pr_nonces: 2,
    data: true,
};

fn assert_refused(what: &str, key: &cyphr::Key, pr: &PrincipalRoot, op: &cyphr::KeyOpening) {
    assert!(
        verify_key_inclusion(key, pr, op).is_err(),
        "{what} verified"
    );
}

/// Property: parts of two principals' openings, each of which folds by
/// itself to its own root, do not join. A level's list must have the level
/// below's fold at its fixed child, so a list from another principal is
/// refused wherever it is spliced, against either principal's root.
#[tokio::test]
async fn key_inclusion_bridge_rejects_spliced_hops_that_individually_verify() {
    let (mut a, mut b) = (world(ROLES).await, world(ROLES).await);
    let (key_a, key_b) = (key_of(&a.ks[1]), key_of(&b.ks[1]));
    let alg = HashAlg::Sha256;
    let (oa, ob) = (
        a.p.key_opening(&a.ks[1].tmb, alg).await,
        b.p.key_opening(&b.ks[1].tmb, alg).await,
    );
    let (oa, ob) = (oa.expect("opening a"), ob.expect("opening b"));
    assert_eq!(verify_key_inclusion(&key_a, a.p.pr(), &oa), Ok(()));
    assert_eq!(verify_key_inclusion(&key_b, b.p.pr(), &ob), Ok(()));

    for (kt_from, other, key, from_name) in [(&oa, &ob, &key_a, "a"), (&ob, &oa, &key_b, "b")] {
        for join in 1..=3 {
            let spliced = cyphr::KeyOpening {
                alg,
                kt: kt_from.kt.clone(),
                at: if join <= 1 { &other.at } else { &kt_from.at }.clone(),
                st: if join <= 2 { &other.st } else { &kt_from.st }.clone(),
                pt: other.pt.clone(),
            };
            for (pr, pr_name) in [(a.p.pr(), "a"), (b.p.pr(), "b")] {
                assert_refused(
                    &format!(
                        "opening of {from_name} spliced above level {join}, against {pr_name}"
                    ),
                    key,
                    pr,
                    &spliced,
                );
            }
        }
    }
}

/// Property: a leaf the principal does not hold at a member's real place
/// breaks the opening. With another key's leaf in the member's slot of the
/// first list the real key is refused, so is the key whose leaf was put
/// there, and so is a key that was never held.
#[tokio::test]
async fn key_inclusion_rejects_forged_leaf_at_real_position() {
    let mut w = world(PLAIN).await;
    let alg = HashAlg::Sha256;
    let (real, other, stranger) = (key_of(&w.ks[1]), key_of(&w.ks[2]), key_of(&kp_for(9)));
    let honest = w.p.key_opening(real.tmb(), alg).await.expect("opening");
    assert_eq!(verify_key_inclusion(&real, w.p.pr(), &honest), Ok(()));
    let at = honest.kt[0]
        .iter()
        .position(|d| *d == leaf_of(&real, alg))
        .expect("the member's leaf is in the first list");

    for (whose, leaf) in [("another key's", &other), ("a stranger's", &stranger)] {
        let mut forged = honest.clone();
        forged.kt[0][at] = leaf_of(leaf, alg);
        assert_refused(
            &format!("the real key with {whose} leaf in its slot"),
            &real,
            w.p.pr(),
            &forged,
        );
        assert_refused(
            &format!("the key whose leaf is {whose} in the slot"),
            leaf,
            w.p.pr(),
            &forged,
        );
    }
}

/// Property: an opening is for one family of the trusted root, and a family
/// the root has no variant of never verifies. Stripping the family from the
/// root, relabelling the opening, or presenting it to a principal that
/// never had the family are all refused.
#[tokio::test]
async fn stripped_variant_never_verifies() {
    let mut two = world(Spec { keys: 2, ..PLAIN }).await;
    let one = world(Spec { keys: 1, ..PLAIN }).await;
    let (sha256, sha512) = (HashAlg::Sha256, HashAlg::Sha512);
    let key = key_of(&two.ks[1]);
    let o512 = two
        .p
        .key_opening(key.tmb(), sha512)
        .await
        .expect("sha-512 opening");
    let o256 = two
        .p
        .key_opening(key.tmb(), sha256)
        .await
        .expect("sha-256 opening");
    assert_eq!(verify_key_inclusion(&key, two.p.pr(), &o512), Ok(()));
    assert_eq!(verify_key_inclusion(&key, two.p.pr(), &o256), Ok(()));

    let only_256 = PrincipalRoot(
        MultihashDigest::from_single(sha256, two.p.pr().0.get(sha256).expect("sha-256")).unwrap(),
    );
    let only_512 = PrincipalRoot(
        MultihashDigest::from_single(sha512, two.p.pr().0.get(sha512).expect("sha-512")).unwrap(),
    );
    assert_refused(
        "a SHA-512 opening, root stripped to SHA-256",
        &key,
        &only_256,
        &o512,
    );
    assert_refused(
        "a SHA-512 opening against a principal with no SHA-512",
        &key,
        one.p.pr(),
        &o512,
    );
    let relabelled = |from: &cyphr::KeyOpening, alg| cyphr::KeyOpening {
        alg,
        ..from.clone()
    };
    assert_refused(
        "a SHA-256 opening relabelled SHA-512",
        &key,
        two.p.pr(),
        &relabelled(&o256, sha512),
    );
    assert_refused(
        "a SHA-512 opening relabelled SHA-256, against the root stripped to SHA-512",
        &key,
        &only_512,
        &relabelled(&o512, sha256),
    );
}

/// Property: the Key Tree keeps a thumbprint until `key/delete` removes it
/// (SPEC 6.2) and keeps a revoked one (SPEC 6.4: it stays a leaf, and signs
/// nothing more). So a deleted key has no opening after the deletion, and
/// the opening it had before is refused against the later root; a revoked
/// key's opening still verifies, because the verifier proves a leaf and
/// not an active key.
#[tokio::test]
async fn key_inclusion_rejects_thumbprint_of_inactive_key() {
    let mut w = world(Spec { keys: 3, ..PLAIN }).await;
    let (gone, revoked) = (2, 1);
    let (key_gone, key_revoked) = (key_of(&w.ks[gone]), key_of(&w.ks[revoked]));
    let before = w.p.pr().clone();
    let held = openings(&mut w.p, key_gone.tmb()).await;
    for op in &held {
        assert_eq!(verify_key_inclusion(&key_gone, &before, op), Ok(()));
    }

    delete_key(&mut w, 0, gone, T + 100).await;
    let after = w.p.pr().clone();
    assert_ne!(before, after);
    for alg in families(&w.p) {
        let opened = w.p.key_opening(key_gone.tmb(), alg).await;
        assert!(
            matches!(opened, Err(Error::UnknownKey)),
            "a deleted key has no opening in {alg}: {opened:?}"
        );
    }
    for op in &held {
        assert_refused(
            "a deleted key's old opening, later root",
            &key_gone,
            &after,
            op,
        );
    }
    let other =
        w.p.key_opening(&w.ks[0].tmb, HashAlg::Sha256)
            .await
            .expect("opening");
    assert_refused(
        "a deleted key under another key's opening",
        &key_gone,
        &after,
        &other,
    );

    revoke_key(&mut w, revoked, 0, T + 200).await;
    for op in openings(&mut w.p, key_revoked.tmb()).await {
        assert_eq!(
            verify_key_inclusion(&key_revoked, w.p.pr(), &op),
            Ok(()),
            "a revoked key stays a leaf of the key tree"
        );
    }
}

/// Property: a role cell has one place in its node, fixed by the protocol
/// and not by the prover: KR is child 0 of AT, AR child 0 of ST, SR child 0
/// of PT. A list with the digest anywhere else is refused, wherever the
/// digest is moved to.
#[tokio::test]
async fn two_step_verification_rejects_wrong_index() {
    let mut w = world(ROLES).await;
    let key = key_of(&w.ks[1]);
    for op in openings(&mut w.p, key.tmb()).await {
        assert_eq!(verify_key_inclusion(&key, w.p.pr(), &op), Ok(()));
        type Pick = fn(&mut cyphr::KeyOpening) -> &mut List;
        let lists: [(&str, Pick); 3] = [
            ("at", |o| &mut o.at),
            ("st", |o| &mut o.st),
            ("pt", |o| &mut o.pt),
        ];
        for (name, pick) in lists {
            let honest = pick(&mut op.clone()).clone();
            assert!(
                honest.len() >= 2,
                "setup: {name} has a role cell and a sibling"
            );
            for to in 1..honest.len() {
                let mut moved = honest.clone();
                let role = moved.remove(0);
                moved.insert(to, role);
                let mut o = op.clone();
                *pick(&mut o) = moved;
                assert_refused(
                    &format!("{name} with its role cell at child {to}"),
                    &key,
                    w.p.pr(),
                    &o,
                );
            }
        }
    }
}

/// Property: a principal that has never committed has one key, and every
/// level is that key alone, promoted (SPEC 3.7): the thumbprint, KR, AR, SR
/// and PR are the same digest and every list holds one digest. The opening
/// verifies through that chain.
#[tokio::test]
async fn key_inclusion_verifies_through_genesis_promotion_chain() {
    let k = kp_for(0);
    let mut p = Principal::implicit(key_of(&k)).await.expect("implicit");
    let alg = HashAlg::Sha256;
    let tmb = k.tmb.as_bytes().to_vec();
    for root in [
        p.key_root().expect("KR").as_multihash(),
        p.auth_root().expect("AR").as_multihash(),
        &p.pr().0,
    ] {
        assert_eq!(
            root.get(alg),
            Some(tmb.as_slice()),
            "thumbprint == KR == AR == PR"
        );
    }

    let op = p.key_opening(&k.tmb, alg).await.expect("opening");
    let one = vec![tmb];
    assert_eq!(
        (op.kt.as_slice(), &op.at, &op.st, &op.pt),
        (std::slice::from_ref(&one), &one, &one, &one),
        "every list holds the one digest"
    );
    assert_eq!(verify_key_inclusion(&key_of(&k), p.pr(), &op), Ok(()));
}

/// Property: a certificate carries, for each family of the pinned Principal
/// Root, the Principal Tree root's child digests in fold order, with SR at
/// child 0 and CR at child 1, then the PR nonces; and a certificate so
/// shaped verifies. The expected digests are read from the state, not from
/// the certificate.
#[tokio::test]
async fn certificate_carries_principal_tree_children_in_fold_order() {
    let w = world(ROLES).await;
    let (root, size, index, commit, wire) = member_certificate(&w.p).await;
    assert!(
        accepted(&root, size, index, &commit, &wire),
        "the certificate verifies"
    );

    let (sr, cr) = (w.p.sr().expect("SR"), w.p.cr().expect("CR"));
    for alg in families(&w.p) {
        let list = decode(&wire["top"]["pt_children"][alg.to_string()]);
        assert_eq!(
            list.len(),
            2 + ROLES.pr_nonces,
            "{alg}: SR, CR, then the nonces"
        );
        assert_eq!(
            Some(list[0].as_slice()),
            sr.as_multihash().get(alg),
            "{alg}: SR is child 0"
        );
        assert_eq!(
            Some(list[1].as_slice()),
            cr.as_multihash().get(alg),
            "{alg}: CR is child 1"
        );
    }
}

/// Property: nothing but that shape verifies. Fewer than two children,
/// SR and CR exchanged, a family of the root missing, a family the root
/// does not have, a digest of the wrong width, more than 257 digests, the
/// one digest repeated (it collapses, SPEC 3.7), the old list of cells, and a swapped pair in an
/// opening of an earlier state, are each refused.
#[tokio::test]
async fn certificate_refuses_every_other_shape() {
    let w = world(ROLES).await;
    let (root, size, index, commit, wire) = member_certificate(&w.p).await;
    assert!(accepted(&root, size, index, &commit, &wire), "baseline");
    let fams: Vec<String> = families(&w.p).iter().map(ToString::to_string).collect();
    assert!(fams.len() >= 2, "setup: two families");
    let (f0, f1) = (fams[0].as_str(), fams[1].as_str());
    let list = |f: &str| decode(&wire["top"]["pt_children"][f]);

    let edit = |what: &str, change: &dyn Fn(&mut serde_json::Value)| {
        let mut bad = wire.clone();
        change(&mut bad["top"]["pt_children"]);
        assert!(
            !accepted(&root, size, index, &commit, &bad),
            "{what} verified"
        );
    };
    edit("SR alone", &|c| c[f0] = encode(&list(f0)[..1]));
    edit("SR and CR exchanged", &|c| {
        let mut l = list(f0);
        l.swap(0, 1);
        c[f0] = encode(&l);
    });
    edit("a family of the root missing", &|c| {
        c.as_object_mut().expect("map").remove(f1);
    });
    edit("a family the root does not have", &|c| {
        c["SHA-384"] = encode(&vec![vec![7u8; 48]; 2]);
    });
    edit("a digest of the wrong width", &|c| {
        let mut l = list(f0);
        l[0].pop();
        c[f0] = encode(&l);
    });
    edit("more than 257 digests", &|c| {
        c[f0] = encode(&vec![list(f0)[0].clone(); 258]);
    });
    edit("one digest repeated, which collapses (SPEC 3.7)", &|c| {
        c[f0] = encode(&vec![list(f0)[0].clone(); 3]);
    });
    edit("a list of cells in place of the map", &|c| {
        *c = json!(encode(&list(f0)))
    });

    if let Some(first) = wire["stitches"].as_array().and_then(|s| s.first()) {
        let mut bad = wire.clone();
        let f = first["opening"]["pt_children"]
            .as_object()
            .expect("a stitch opens the earlier Principal Tree the same way")
            .keys()
            .next()
            .expect("a family")
            .clone();
        let mut l = decode(&first["opening"]["pt_children"][&f]);
        l.swap(0, 1);
        bad["stitches"][0]["opening"]["pt_children"][&f] = encode(&l);
        assert!(
            !accepted(&root, size, index, &commit, &bad),
            "a swapped pair in a stitch verified"
        );
    }
}

/// Property: `verify_transaction_inclusion` gives the verdict of
/// `proof::verify` on the same pin, for every size, every certificate, and
/// every claimed index and bundle, honest or not; and every honest claim
/// verifies. The verdict is not the verifier's alone to define.
#[tokio::test]
async fn transaction_inclusion_agrees_with_proof_verify() {
    let w = world(Spec {
        keys: 3,
        at_nonces: 1,
        ..PLAIN
    })
    .await;
    let n = w.p.commit_count() as u64;
    assert!(n >= 2, "setup: more than one commit");
    let bundle = |i: u64| {
        cyphr::replay::CommitWire::of_commit(w.p.commit_at(i as usize).expect("commit"))
            .expect("a commit bundle")
    };
    for size in 1..=n {
        let root = w.p.root_at(size).expect("root");
        for cert_index in 0..size {
            let certificate =
                w.p.prove(
                    size,
                    &Claim::Member {
                        index: cert_index,
                        commit: bundle(cert_index),
                    },
                )
                .await
                .expect("prove");
            for index in 0..size {
                for k in 0..size {
                    let commit = bundle(k);
                    let reference = verify(
                        &Anchor::pin(root.clone()),
                        &certificate,
                        size,
                        &Claim::Member {
                            index,
                            commit: commit.clone(),
                        },
                    )
                    .is_ok();
                    let got =
                        verify_transaction_inclusion(&root.pr, size, index, &commit, &certificate)
                            .is_ok();
                    assert_eq!(
                        got, reference,
                        "size {size}, certificate {cert_index}, claim {index}/{k}"
                    );
                    assert_eq!(
                        got,
                        index == cert_index && k == cert_index,
                        "only the honest claim verifies"
                    );
                }
            }
        }
    }
}

type List = Vec<Vec<u8>>;
