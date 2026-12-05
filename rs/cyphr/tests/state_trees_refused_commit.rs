//! A refused or dropped commit changes nothing the trees hold.
//!
//! The trees are written beside the commit log, so what a commit that does
//! not land leaves behind is a fact about the store and not only about the
//! principal's memory: every root equal, and the keyed records of the
//! store byte-identical.

mod state_trees_support;

use cyphr::signer::SoftwareSigner;
use cyphr::{Component, HashAlg, Principal};
use futures::executor::block_on;
use proptest::prelude::*;
use serde_json::json;
use state_trees_support::{Recording, Seen};

const AUTHORITY: &str = "cyphr.me";
const T0: i64 = 1_700_000_000;

struct Kp {
    name: String,
    prv: Vec<u8>,
    public: Vec<u8>,
    tmb: coz::Thumbprint,
}

fn keypair(alg: coz::Alg) -> Kp {
    let k = alg.generate_keypair();
    let tmb = k.alg.compute_thumbprint(&k.pub_bytes).expect("thumbprint");
    Kp {
        name: k.alg.name().to_string(),
        prv: k.prv_bytes,
        public: k.pub_bytes,
        tmb,
    }
}

impl Kp {
    fn key(&self) -> cyphr::Key {
        cyphr::Key::new(self.name.clone(), self.tmb.clone(), self.public.clone()).expect("key")
    }

    fn signer(&self) -> SoftwareSigner {
        SoftwareSigner::new(&self.name, &self.prv, &self.public, &self.tmb)
    }
}

fn b64(t: &coz::Thumbprint) -> String {
    use coz::base64ct::{Base64UrlUnpadded, Encoding};
    Base64UrlUnpadded::encode_string(t.as_bytes())
}

/// A `key/create` of `new`, signed by `signer`.
fn create(signer: &Kp, new: &Kp, now: i64) -> (Vec<u8>, Vec<u8>, coz::Czd) {
    let mut pay = json!({"alg": signer.name, "id": b64(&new.tmb), "now": now,
                         "tmb": b64(&signer.tmb), "typ": "cyphr.me/cyphr/key/create"});
    pay.as_object_mut().expect("object").sort_keys();
    let pay = serde_json::to_vec(&pay).expect("payload");
    let (sig, cad) = coz::sign_json(&pay, &signer.name, &signer.prv, &signer.public).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &signer.name).expect("czd");
    (pay, sig, czd)
}

#[derive(Debug, Clone, Copy)]
enum Fault {
    /// The coz at this position carries a signature that does not verify.
    BadSignature(usize),
    /// The coz at this position is signed by a key the principal does not hold.
    UnknownSigner(usize),
    /// Every coz applies and the scope is dropped before it finalizes.
    Dropped,
    /// Every coz applies and the finalizing signer is not the principal's.
    StrangerFinalizes,
}

/// Everything the trees and the store let a reader see.
#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    roots: Vec<(Component, HashAlg, Option<Vec<u8>>)>,
    pr: cyphr::PrincipalRoot,
    sr: Option<cyphr::StateRoot>,
    cr: Option<cyphr::CommitRoot>,
    keyed: Seen,
}

fn snapshot(p: &Principal<Recording>, store: &Recording) -> Snapshot {
    let families = [HashAlg::Sha256, HashAlg::Sha384, HashAlg::Sha512];
    let roots = Component::ALL
        .into_iter()
        .flat_map(|c| families.into_iter().map(move |a| (c, a)))
        .map(|(c, a)| (c, a, p.trees().root(c, a)))
        .collect();
    let mut keyed = store.seen();
    // Reads are not state: only the records are compared.
    keyed.reads = 0;
    Snapshot {
        roots,
        pr: p.pr().clone(),
        sr: p.sr().cloned(),
        cr: p.cr().cloned(),
        keyed,
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 12, ..ProptestConfig::default() })]

    /// Claim: a commit that fails at any coz, fails when it finalizes, or
    /// is dropped, leaves every root of every component and family equal
    /// and the store's keyed records byte-identical, whatever algorithms
    /// the keys it was creating are in; and the next valid commit does
    /// change both, so the equality is not an artifact of nothing ever
    /// being written.
    ///
    /// Turns red if: a staged change reaches the store before the commit
    /// lands; a refused coz leaves an earlier coz's change in a tree; a
    /// family joined by a key the commit would have created stays
    /// registered; or the refusal is not what leaves the trees alone.
    /// Property test through the public commit API.
    #[test]
    fn a_commit_that_does_not_land_leaves_the_trees_alone(
        algs in prop::collection::vec(
            prop::sample::select(vec![coz::Alg::Ed25519, coz::Alg::ES256, coz::Alg::ES384]),
            1..=3,
        ),
        fault_kind in 0u8..4,
        position in 0usize..3,
    ) {
        let position = position % algs.len();
        let fault = match fault_kind {
            0 => Fault::BadSignature(position),
            1 => Fault::UnknownSigner(position),
            2 => Fault::Dropped,
            _ => Fault::StrangerFinalizes,
        };
        block_on(async {
            let owner = keypair(coz::Alg::Ed25519);
            let stranger = keypair(coz::Alg::ES256);
            let created: Vec<Kp> = algs.iter().map(|&a| keypair(a)).collect();
            let store = Recording::default();
            let mut p = Principal::open(owner.key(), store.clone()).await.expect("open");
            p.commit_genesis(&owner.signer(), &[], T0, AUTHORITY).await.expect("genesis");
            let before = snapshot(&p, &store);

            {
                let mut scope = p.begin_commit();
                let now = T0 + 10;
                let mut refused = None;
                for (i, new) in created.iter().enumerate() {
                    let signer = match fault {
                        Fault::UnknownSigner(at) if at == i => &stranger,
                        _ => &owner,
                    };
                    let (pay, mut sig, czd) = create(signer, new, now);
                    if matches!(fault, Fault::BadSignature(at) if at == i) {
                        sig[0] ^= 1;
                    }
                    if let Err(e) = scope.verify_and_apply(&pay, &sig, czd, Some(new.key())) {
                        refused = Some((i, e));
                        break;
                    }
                }
                match fault {
                    Fault::BadSignature(at) | Fault::UnknownSigner(at) => {
                        let (i, _) = refused.expect("the faulty coz is refused");
                        assert_eq!(i, at, "the refusal is at the faulty coz");
                    },
                    Fault::Dropped => assert!(refused.is_none(), "every coz applies"),
                    Fault::StrangerFinalizes => {
                        assert!(refused.is_none(), "every coz applies");
                        let landed = scope
                            .finalize_with_software(&stranger.signer(), now + 1, AUTHORITY)
                            .await;
                        assert!(landed.is_err(), "a stranger's commit is refused");
                    },
                }
                // A scope that did not finalize is dropped here.
            }
            prop_assert_eq!(&snapshot(&p, &store), &before, "a commit that did not land left a trace");

            // Positive control: a valid commit moves the roots and the records.
            let extra = keypair(coz::Alg::Ed25519);
            let (pay, sig, czd) = create(&owner, &extra, T0 + 20);
            let mut scope = p.begin_commit();
            scope.verify_and_apply(&pay, &sig, czd, Some(extra.key())).expect("a valid coz");
            scope.finalize_with_software(&owner.signer(), T0 + 21, AUTHORITY).await.expect("commit");
            let after = snapshot(&p, &store);
            prop_assert_ne!(&after.roots, &before.roots, "a landed commit changes the roots");
            prop_assert_ne!(&after.keyed, &before.keyed, "a landed commit writes the trees");
            Ok(())
        })?;
    }
}
