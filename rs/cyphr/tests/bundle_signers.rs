//! `replay::bundle_signers`: the cheap authentication of a bundle's
//! signers, asked before any replay.
//!
//! Storage decides which positions of a chain to try a rival bundle at,
//! and wants the bundle's signers first, from the kept tip state, without
//! replaying anything. The owner of that check is core: every coz must
//! verify through `verify_signed` under a key the principal ever held, a
//! key of `also` (the retained rivals' keys) or a key an earlier coz of the
//! bundle introduces. It is a necessary condition of `stage_bundle`, never
//! the verdict.
//!
//! - `staging_implies_signers`: over generated honest histories, a bundle `stage_bundle` accepts at
//!   its position is `Some` against the tip state, the property that it never refuses what the
//!   verifier accepts.
//! - `a_restated_alg_has_no_signers`: a coz whose `pay.alg` names another algorithm than its
//!   signer's key.
//! - `a_stranger_has_no_signers`: a key never held.
//! - `a_key_the_bundle_introduces_signs_later_cozies` and its reversed-order control.
//! - `a_rival_key_in_also_authenticates` and its control without `also`.
//!
//! Not pinned here: the embedded-principal source of keys, which needs a
//! principal that embeds another and is storage's `embedded_principals`.

use std::collections::BTreeSet;

use cyphr::replay::{Bundle, StoredCoz, WireBundle, bundle_signers, replay_bundle, stage_bundle};
use cyphr::signer::SoftwareSigner;
use cyphr::{Key, Principal};
use proptest::prelude::*;
use serde_json::json;

const T: i64 = 1_700_000_000;
const KEYS: usize = 4;

struct Kp {
    alg: String,
    pubb: Vec<u8>,
    prv: Vec<u8>,
    tmb: coz::Thumbprint,
}

fn kp(alg: coz::Alg) -> Kp {
    let k = alg.generate_keypair();
    let tmb = k.alg.compute_thumbprint(&k.pub_bytes).expect("thumbprint");
    Kp {
        alg: k.alg.name().to_string(),
        pubb: k.pub_bytes,
        prv: k.prv_bytes,
        tmb,
    }
}

fn keys(n: usize) -> Vec<Kp> {
    (0..n).map(|_| kp(coz::Alg::Ed25519)).collect()
}

fn key_of(k: &Kp) -> Key {
    Key::new(k.alg.clone(), k.tmb.clone(), k.pubb.clone()).expect("key binds its tmb")
}

fn software(k: &Kp) -> SoftwareSigner {
    SoftwareSigner::new(&k.alg, &k.prv, &k.pubb, &k.tmb)
}

fn b64(t: &coz::Thumbprint) -> String {
    use coz::base64ct::{Base64UrlUnpadded, Encoding};
    Base64UrlUnpadded::encode_string(t.as_bytes())
}

/// The pay as signed and stored: members sorted, compact.
fn pay_bytes(pay: &serde_json::Value) -> Vec<u8> {
    let mut pay = pay.clone();
    pay.as_object_mut().expect("pay object").sort_keys();
    serde_json::to_vec(&pay).expect("serialize pay")
}

fn sign_bytes(k: &Kp, pay: &serde_json::Value) -> Vec<u8> {
    let v = pay_bytes(pay);
    coz::sign_json(&v, &k.alg, &k.prv, &k.pubb).expect("sign").0
}

/// A `key/create` of `target` that `by` signs, as a stored coz.
fn create(by: &Kp, target: &Kp, now: i64) -> StoredCoz {
    let pay = json!({"alg": by.alg, "id": b64(&target.tmb), "now": now,
                     "tmb": b64(&by.tmb), "typ": "cyphr.me/cyphr/key/create"});
    StoredCoz::new(&pay_bytes(&pay), sign_bytes(by, &pay)).expect("stored coz")
}

/// The closing `commit/create` of a commit `by` signs: its `arrow` is a
/// placeholder, which this property never reads. A commit is closed (SPEC
/// 4.3), so a bundle under test is a commit and its refusal is the signer's.
fn closing(by: &Kp, now: i64) -> StoredCoz {
    let arrow = format!("SHA-256:{}", "A".repeat(43));
    let pay = json!({"alg": by.alg, "arrow": arrow, "now": now,
                     "tmb": b64(&by.tmb), "typ": "cyphr.me/cyphr/commit/create"});
    StoredCoz::new(&pay_bytes(&pay), sign_bytes(by, &pay)).expect("stored coz")
}

/// A principal over `ks[0]` and `ks[1]`.
async fn genesis(ks: &[Kp]) -> Principal {
    let mut p = Principal::implicit(key_of(&ks[0])).await.expect("implicit");
    p.commit_genesis(&software(&ks[0]), &[key_of(&ks[1])], 1, "cyphr.me")
        .await
        .expect("genesis commit");
    p
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
}

// ------------------------------------------------------------ histories

#[derive(Clone, Copy, Debug)]
enum Step {
    Create { by: usize, t: usize },
    Delete { by: usize, t: usize },
    Revoke { by: usize },
    Replace { by: usize, t: usize },
}

impl Step {
    fn by(self) -> usize {
        match self {
            Step::Create { by, .. }
            | Step::Delete { by, .. }
            | Step::Revoke { by }
            | Step::Replace { by, .. } => by,
        }
    }

    fn coz(self, ks: &[Kp], now: i64) -> ((Vec<u8>, Vec<u8>, coz::Czd), Option<Key>) {
        let sign = |k: &Kp, mut pay: serde_json::Value| {
            pay.as_object_mut().expect("pay object").sort_keys();
            let v = serde_json::to_vec(&pay).expect("serialize pay");
            let (sig, cad) = coz::sign_json(&v, &k.alg, &k.prv, &k.pubb).expect("sign");
            let czd = coz::czd_for_alg(&cad, &sig, &k.alg).expect("czd");
            (v, sig, czd)
        };
        let id = |by: usize, t: usize, typ: &str| {
            sign(
                &ks[by],
                json!({"alg": ks[by].alg, "id": b64(&ks[t].tmb), "now": now,
                       "tmb": b64(&ks[by].tmb), "typ": typ}),
            )
        };
        match self {
            Step::Create { by, t } => {
                (id(by, t, "cyphr.me/cyphr/key/create"), Some(key_of(&ks[t])))
            },
            Step::Replace { by, t } => (
                id(by, t, "cyphr.me/cyphr/key/replace"),
                Some(key_of(&ks[t])),
            ),
            Step::Delete { by, t } => (id(by, t, "cyphr.me/cyphr/key/delete"), None),
            Step::Revoke { by } => (
                sign(
                    &ks[by],
                    json!({"alg": ks[by].alg, "now": now, "rvk": now,
                           "tmb": b64(&ks[by].tmb), "typ": "cyphr.me/cyphr/key/revoke"}),
                ),
                None,
            ),
        }
    }
}

/// The active and ever-created key sets, to generate only steps whose
/// signer and target the core has no other reason to refuse.
#[derive(Clone)]
struct Model {
    active: BTreeSet<usize>,
    seen: BTreeSet<usize>,
}

impl Model {
    fn target_ok(&self, s: Step) -> bool {
        match s {
            Step::Create { t, .. } | Step::Replace { t, .. } => !self.seen.contains(&t),
            Step::Delete { t, .. } => self.active.contains(&t),
            Step::Revoke { .. } => true,
        }
    }

    fn apply(&mut self, s: Step) {
        match s {
            Step::Create { t, .. } => {
                self.active.insert(t);
                self.seen.insert(t);
            },
            Step::Delete { t, .. } => {
                self.active.remove(&t);
            },
            Step::Revoke { by } => {
                self.active.remove(&by);
            },
            Step::Replace { by, t } => {
                self.active.remove(&by);
                self.active.insert(t);
                self.seen.insert(t);
            },
        }
    }
}

fn index() -> impl Strategy<Value = usize> {
    prop_oneof![3 => 0..2usize, 1 => 2..KEYS]
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        (index(), index()).prop_map(|(by, t)| Step::Create { by, t }),
        (index(), index()).prop_map(|(by, t)| Step::Delete { by, t }),
        index().prop_map(|by| Step::Revoke { by }),
        (index(), index()).prop_map(|(by, t)| Step::Replace { by, t }),
    ]
}

/// The tip principal of a generated honest history, and the bundle of
/// each commit after genesis, in order.
async fn history(ks: &[Kp], steps: &[Step]) -> (Principal, Vec<Bundle>) {
    let mut p = genesis(ks).await;
    let mut model = Model {
        active: [0, 1].into(),
        seen: [0, 1].into(),
    };
    for (i, &s) in steps.iter().enumerate() {
        if !model.active.contains(&s.by()) || !model.target_ok(s) {
            continue;
        }
        let now = T + 10 * (i as i64 + 1);
        let mut after = model.clone();
        after.apply(s);
        let Some(&fin) = after.active.iter().next() else {
            continue;
        };
        let mut scope = p.begin_commit();
        let ((pay, sig, czd), new_key) = s.coz(ks, now);
        if scope.verify_and_apply(&pay, &sig, czd, new_key).is_err() {
            continue;
        }
        if scope
            .finalize_with_software(&software(&ks[fin]), now + 1, "cyphr.me")
            .await
            .is_ok()
        {
            model = after;
        }
    }
    let bundles = p
        .commits()
        .skip(1)
        .map(|c| WireBundle::of_commit(c).decode().expect("decode"))
        .collect();
    (p, bundles)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Whatever `stage_bundle` accepts at its position, `bundle_signers`
    /// over the tip state (which holds every key ever held) lets through.
    #[test]
    fn staging_implies_signers(steps in prop::collection::vec(step(), 1..8)) {
        let ks = keys(KEYS);
        let refused = runtime().block_on(async {
            let (tip, bundles) = history(&ks, &steps).await;
            let mut replica = genesis(&ks).await;
            for (i, b) in bundles.iter().enumerate() {
                let staged = stage_bundle(&mut replica, b).await.is_ok();
                if staged && refused(&bundle_signers(tip.state(), b, &[])).is_some() {
                    return Some(format!("commit {} staged but has no signers", i + 1));
                }
                replay_bundle(&mut replica, b).await.expect("honest replay");
            }
            None
        });
        prop_assert!(refused.is_none(), "{}", refused.unwrap_or_default());
    }

    /// A coz whose `pay.alg` is restated under another algorithm than its
    /// signer's key is not authenticated, whoever signed it.
    #[test]
    fn a_restated_alg_has_no_signers(restated in prop::sample::select(vec!["ES256", "ES384", "ES512"])) {
        let ks = keys(KEYS);
        let none = runtime().block_on(async {
            let tip = genesis(&ks).await;
            let pay = json!({"alg": restated, "id": b64(&ks[2].tmb), "now": T + 10,
                             "tmb": b64(&ks[0].tmb), "typ": "cyphr.me/cyphr/key/create"});
            let c = StoredCoz::new(&pay_bytes(&pay), sign_bytes(&ks[0], &pay)).expect("stored coz");
            let b = Bundle::new(
                vec![],
                vec![vec![c], vec![closing(&ks[0], T + 11)]],
                vec![key_of(&ks[2])],
            )
            .expect("bundle");
            refused(&bundle_signers(tip.state(), &b, &[])) == Some(0)
        });
        prop_assert!(none, "a restated alg was authenticated");
    }
}

/// The control of the restated-alg property: the same coz, alg stated
/// truly, is authenticated, so the property above fails for the alg.
#[tokio::test]
async fn the_same_coz_with_its_true_alg_has_signers() {
    let ks = keys(KEYS);
    let tip = genesis(&ks).await;
    let b = Bundle::new(
        vec![],
        vec![
            vec![create(&ks[0], &ks[2], T + 10)],
            vec![closing(&ks[0], T + 11)],
        ],
        vec![key_of(&ks[2])],
    )
    .expect("bundle");
    assert_eq!(
        bundle_signers(tip.state(), &b, &[]).ok(),
        Some(vec![ks[0].tmb.clone()])
    );
}

#[tokio::test]
async fn a_stranger_has_no_signers() {
    for alg in [coz::Alg::Ed25519, coz::Alg::ES256] {
        let ks = keys(KEYS);
        let tip = genesis(&ks).await;
        let stranger = kp(alg);
        let b = Bundle::new(
            vec![],
            vec![
                vec![create(&stranger, &ks[2], T + 10)],
                vec![closing(&stranger, T + 11)],
            ],
            vec![key_of(&ks[2])],
        )
        .expect("bundle");
        assert_eq!(
            refused(&bundle_signers(tip.state(), &b, &[])),
            Some(0),
            "{alg:?}"
        );
    }
}

/// The index of the coz `bundle_signers` refused the bundle at; `None`
/// when it accepted. The one place the shape of a refusal is read.
fn refused(r: &Result<Vec<coz::Thumbprint>, cyphr::replay::ReplayError>) -> Option<usize> {
    r.as_ref().err().and_then(|e| e.coz)
}

/// A coz that names a held key's `tmb`, in that key's alg, but carries
/// another key's signature is refused: the lookup and the alg agree, so
/// only the signature check can refuse it. Control: the same pay signed by
/// the key it names is authenticated.
#[tokio::test]
async fn a_held_tmb_with_another_keys_signature_has_no_signers() {
    let ks = keys(KEYS);
    let tip = genesis(&ks[..2]).await;
    let pay = json!({"alg": ks[0].alg, "id": b64(&ks[2].tmb), "now": T + 10,
                     "tmb": b64(&ks[0].tmb), "typ": "cyphr.me/cyphr/key/create"});
    let bundle = |signed_by: &Kp| {
        let c = StoredCoz::new(&pay_bytes(&pay), sign_bytes(signed_by, &pay)).expect("stored coz");
        Bundle::new(
            vec![],
            vec![vec![c], vec![closing(&ks[0], T + 11)]],
            vec![key_of(&ks[2])],
        )
        .expect("bundle")
    };
    assert_eq!(
        refused(&bundle_signers(tip.state(), &bundle(&ks[0]), &[])),
        None
    );
    for forger in [&ks[1], &ks[3]] {
        assert_eq!(forger.alg, ks[0].alg, "the forger shares the alg");
        assert_eq!(
            refused(&bundle_signers(tip.state(), &bundle(forger), &[])),
            Some(0),
            "a signature by another key authenticated a held tmb"
        );
    }
}

fn set(v: Option<Vec<coz::Thumbprint>>) -> Option<BTreeSet<String>> {
    v.map(|v| v.iter().map(b64).collect())
}

/// `ks[0]` introduces `ks[2]` (new to the state), and `ks[2]` introduces
/// `ks[3]` later in the same bundle.
#[tokio::test]
async fn a_key_the_bundle_introduces_signs_later_cozies() {
    let ks = keys(KEYS);
    let tip = genesis(&ks[..2]).await;
    let keys_in = vec![key_of(&ks[2]), key_of(&ks[3])];
    let b = Bundle::new(
        vec![],
        vec![
            vec![create(&ks[0], &ks[2], T + 10)],
            vec![create(&ks[2], &ks[3], T + 11)],
            vec![closing(&ks[0], T + 12)],
        ],
        keys_in.clone(),
    )
    .expect("bundle");
    assert_eq!(
        set(bundle_signers(tip.state(), &b, &[]).ok()),
        Some([b64(&ks[0].tmb), b64(&ks[2].tmb)].into())
    );

    // Control: the key signs before the coz that introduces it.
    let early = Bundle::new(
        vec![],
        vec![
            vec![create(&ks[2], &ks[3], T + 11)],
            vec![create(&ks[0], &ks[2], T + 10)],
            vec![closing(&ks[0], T + 12)],
        ],
        keys_in,
    )
    .expect("bundle");
    assert_eq!(refused(&bundle_signers(tip.state(), &early, &[])), Some(0));
}

/// A rival's key the state never held authenticates through `also`, and
/// only through it.
#[tokio::test]
async fn a_rival_key_in_also_authenticates() {
    let ks = keys(KEYS);
    let tip = genesis(&ks[..2]).await;
    let rival = &ks[3];
    let b = Bundle::new(
        vec![],
        vec![
            vec![create(rival, &ks[2], T + 10)],
            vec![closing(rival, T + 11)],
        ],
        vec![key_of(&ks[2])],
    )
    .expect("bundle");
    assert_eq!(refused(&bundle_signers(tip.state(), &b, &[])), Some(0));
    assert_eq!(
        bundle_signers(tip.state(), &b, &[key_of(rival)]).ok(),
        Some(vec![rival.tmb.clone()])
    );
    // A key of `also` that did not sign changes nothing.
    assert_eq!(
        refused(&bundle_signers(tip.state(), &b, &[key_of(&ks[2])])),
        Some(0)
    );
}
