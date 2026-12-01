//! `Principal::key_at_position`: the key a thumbprint names, if it was
//! active after the commit at a position.
//!
//! `key_ever_held` says whose key a thumbprint is; `key_active_at_position`
//! says whether it was active then. A caller that needs the key itself at
//! a position (a resync proof's signer, SPEC 13 "with an active key") had
//! to join the two, each crate its own way. The owner is
//! `key_at_position`, the first filtered by the second.
//!
//! - `a_key_is_returned_exactly_while_it_was_active`: for generated histories, a key added at
//!   position `a` and removed (deleted, revoked or replaced) at `r` is returned for `a..r` and for
//!   no other position, against a plain interval model.
//! - `a_key_never_held_is_none_at_every_position`.
//!
//! Red at the commit these were written on: `key_at_position` does not
//! exist.

use cyphr::signer::SoftwareSigner;
use cyphr::{Key, Principal};
use proptest::prelude::*;
use serde_json::json;

const T: i64 = 1_700_000_000;

/// Keys `0` and `1` are in genesis, `2` and `3` may be created, `4` is
/// never held.
const KEYS: usize = 5;
const CREATABLE: usize = 4;

struct Kp {
    alg: String,
    pubb: Vec<u8>,
    prv: Vec<u8>,
    tmb: coz::Thumbprint,
}

fn keys() -> Vec<Kp> {
    (0..KEYS)
        .map(|_| {
            let k = coz::Alg::Ed25519.generate_keypair();
            let tmb = k.alg.compute_thumbprint(&k.pub_bytes).expect("thumbprint");
            Kp {
                alg: k.alg.name().to_string(),
                pubb: k.pub_bytes,
                prv: k.prv_bytes,
                tmb,
            }
        })
        .collect()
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

/// One transaction over indices into the key list.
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

    /// The signed coz and the key it introduces.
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

/// The keys a commit leaves active, written plainly, with the intervals
/// each key has been active for: `(added at, removed at)`, a position
/// being a commit's index in the chain.
#[derive(Default)]
struct Model {
    active: std::collections::BTreeSet<usize>,
    seen: std::collections::BTreeSet<usize>,
    spans: Vec<Vec<(u64, Option<u64>)>>,
}

impl Model {
    fn new() -> Self {
        let mut m = Self {
            spans: vec![Vec::new(); KEYS],
            ..Self::default()
        };
        for k in [0, 1] {
            m.add(k, 0);
        }
        m
    }

    fn add(&mut self, k: usize, at: u64) {
        self.active.insert(k);
        self.seen.insert(k);
        self.spans[k].push((at, None));
    }

    fn remove(&mut self, k: usize, at: u64) {
        self.active.remove(&k);
        if let Some(span) = self.spans[k].last_mut() {
            span.1 = Some(at);
        }
    }

    /// Steps the core would refuse for a reason other than the signer
    /// are not generated.
    fn target_ok(&self, s: Step) -> bool {
        match s {
            Step::Create { t, .. } | Step::Replace { t, .. } => !self.seen.contains(&t),
            Step::Delete { t, .. } => self.active.contains(&t),
            Step::Revoke { .. } => true,
        }
    }

    fn apply(&mut self, s: Step, at: u64) {
        match s {
            Step::Create { t, .. } => self.add(t, at),
            Step::Delete { t, .. } => self.remove(t, at),
            Step::Revoke { by } => self.remove(by, at),
            Step::Replace { by, t } => {
                self.remove(by, at);
                self.add(t, at);
            },
        }
    }

    fn active_at(&self, k: usize, position: u64) -> bool {
        self.spans[k]
            .iter()
            .any(|&(a, r)| a <= position && r.is_none_or(|r| position < r))
    }
}

fn index() -> impl Strategy<Value = usize> {
    prop_oneof![3 => 0..2usize, 1 => 2..CREATABLE]
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        (index(), index()).prop_map(|(by, t)| Step::Create { by, t }),
        (index(), index()).prop_map(|(by, t)| Step::Delete { by, t }),
        index().prop_map(|by| Step::Revoke { by }),
        (index(), index()).prop_map(|(by, t)| Step::Replace { by, t }),
    ]
}

/// A principal over `ks[0]` and `ks[1]`, then one commit per generated
/// step the core accepts, the model following what it accepted. Returns
/// the principal, the model and the chain length.
async fn history(ks: &[Kp], steps: &[Step]) -> (Principal, Model, u64) {
    let mut p = Principal::implicit(key_of(&ks[0])).await.expect("implicit");
    p.commit_genesis(&software(&ks[0]), &[key_of(&ks[1])], 1, "cyphr.me")
        .await
        .expect("genesis commit");
    let mut model = Model::new();
    for (i, &s) in steps.iter().enumerate() {
        if !model.active.contains(&s.by()) || !model.target_ok(s) {
            continue;
        }
        let now = T + 10 * (i as i64 + 1);
        let mut after = Model {
            active: model.active.clone(),
            seen: model.seen.clone(),
            spans: model.spans.clone(),
        };
        let at = p.commits().count() as u64;
        after.apply(s, at);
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
    let len = p.commits().count() as u64;
    (p, model, len)
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Every key of the test is returned at exactly the positions the
    /// model had it active, and the key returned is the key asked for.
    #[test]
    fn a_key_is_returned_exactly_while_it_was_active(
        steps in prop::collection::vec(step(), 0..8),
    ) {
        let ks = keys();
        let (p, model, len) = runtime().block_on(history(&ks, &steps));
        for (i, k) in ks.iter().enumerate() {
            for position in 0..len + 2 {
                let got = p.key_at_position(&k.tmb, position);
                if model.active_at(i, position) {
                    prop_assert_eq!(
                        got.map(|g| g.tmb().clone()),
                        Some(k.tmb.clone()),
                        "key {} at position {} (chain length {}, spans {:?})",
                        i, position, len, model.spans[i]
                    );
                } else {
                    prop_assert!(
                        got.is_none(),
                        "key {} at position {} (chain length {}, spans {:?}) is not active",
                        i, position, len, model.spans[i]
                    );
                }
            }
        }
    }

    /// A key no commit ever named has no answer at any position.
    #[test]
    fn a_key_never_held_is_none_at_every_position(
        steps in prop::collection::vec(step(), 0..8),
        position in 0u64..64,
    ) {
        let ks = keys();
        let (p, _, _) = runtime().block_on(history(&ks, &steps));
        prop_assert!(p.key_at_position(&ks[4].tmb, position).is_none());
    }
}
