//! Last key and revocation: a key that may not sign cannot sign, and a
//! revoked key stays in the key tree.
//!
//! nrd: "You can sign something which makes that key invalid, but during
//! that signature it is valid. After that signature it can no longer be
//! used." Every coz of a commit, `commit/create` included, is signed by a
//! key active at its own position in the commit. SPEC 6.2: "Unlike
//! `key/revoke`, `key/delete` removes a key from KT", so a revoke leaves the
//! leaf and only `key/delete` removes it. A principal's key tree therefore
//! never empties, and a State Root always exists.
//!
//! - Finalizer rule: `commit_create_and_every_coz_need_an_active_signer` (property over generated
//!   commits) and the four named refusals.
//! - Key tree: `revoke_keeps_the_leaf_and_delete_removes_it`,
//!   `a_revoked_key_is_removed_by_a_later_delete`,
//!   `a_revoked_key_signs_nothing_in_the_commit_that_revokes_it`, and the guard
//!   `a_revoked_key_signs_nothing_after_the_commit`.
//! - Lifecycle reader: `all_keys_revoked_is_dead_and_keeps_its_state_root`.
//!   `Principal::pre_revoke_key` is the only route to an all-revoked principal in a test, since a
//!   commit can no longer revoke the last signer.
//! - No keyless state: `no_accepted_history_loses_the_state_root` (property) and one refusal per
//!   route that emptied the key tree (`route_1` to `route_6`).
//!
//! Red at the commit these were written on: a key the commit deleted,
//! revoked or replaced still closes it (`prepare_commit` resolves the
//! finalizer against the pre-commit set), a revoked key leaves KT, and six
//! routes empty KT.
//!
//! Nothing here reads `active_algs()` after a revoke: whether a revoked
//! key keeps its hash family active is not this file's to pin.

use std::collections::BTreeSet;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::lifecycle::LifecycleState;
use cyphr::signer::SoftwareSigner;
use cyphr::{Error, Key, Principal};
use proptest::prelude::*;
use serde_json::json;

const T: i64 = 1_700_000_000;

// ---------------------------------------------------------------- keys

struct Kp {
    alg: String,
    pubb: Vec<u8>,
    prv: Vec<u8>,
    tmb: coz::Thumbprint,
}

fn kp() -> Kp {
    let k = coz::Alg::Ed25519.generate_keypair();
    let tmb = k.alg.compute_thumbprint(&k.pub_bytes).expect("thumbprint");
    Kp {
        alg: k.alg.name().to_string(),
        pubb: k.pub_bytes,
        prv: k.prv_bytes,
        tmb,
    }
}

fn keys(n: usize) -> Vec<Kp> {
    (0..n).map(|_| kp()).collect()
}

fn key_of(k: &Kp) -> Key {
    Key::new(k.alg.clone(), k.tmb.clone(), k.pubb.clone()).expect("key binds its tmb")
}

fn software(k: &Kp) -> SoftwareSigner {
    SoftwareSigner::new(&k.alg, &k.prv, &k.pubb, &k.tmb)
}

fn b64(t: &coz::Thumbprint) -> String {
    Base64UrlUnpadded::encode_string(t.as_bytes())
}

// ---------------------------------------------------------------- cozies

type Signed = (Vec<u8>, Vec<u8>, coz::Czd);

fn sign(k: &Kp, mut pay: serde_json::Value) -> Signed {
    pay.as_object_mut().expect("pay object").sort_keys();
    let v = serde_json::to_vec(&pay).expect("serialize pay");
    let (sig, cad) = coz::sign_json(&v, &k.alg, &k.prv, &k.pubb).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &k.alg).expect("czd");
    (v, sig, czd)
}

/// One transaction of a commit, over indices into the test's key list.
#[derive(Clone, Copy, Debug)]
enum Step {
    Create {
        by: usize,
        t: usize,
    },
    Delete {
        by: usize,
        t: usize,
    },
    /// A self-revoke: SPEC 6.4 makes a commit-carried revoke the key's own.
    Revoke {
        by: usize,
    },
    Replace {
        by: usize,
        t: usize,
    },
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
    fn coz(self, ks: &[Kp], now: i64) -> (Signed, Option<Key>) {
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

/// A principal over `ks[0]`'s genesis, which creates the rest of `ks`.
async fn principal_of(ks: &[Kp]) -> Principal {
    let others: Vec<Key> = ks[1..].iter().map(key_of).collect();
    let mut p = Principal::implicit(key_of(&ks[0])).await.expect("implicit");
    p.commit_genesis(&software(&ks[0]), &others, 1, "cyphr.me")
        .await
        .expect("genesis commit");
    p
}

type Snapshot = (cyphr::PrincipalRoot, usize);

fn snapshot(p: &Principal) -> Snapshot {
    (p.pr().clone(), p.commits().count())
}

/// One commit of `steps` finalized by `ks[fin]`, the first refusal returned.
async fn try_commit(
    p: &mut Principal,
    ks: &[Kp],
    steps: &[Step],
    fin: usize,
    now0: i64,
) -> Result<(), Error> {
    let mut scope = p.begin_commit();
    for (i, s) in steps.iter().enumerate() {
        let ((pay, sig, czd), new_key) = s.coz(ks, now0 + i as i64);
        scope.verify_and_apply(&pay, &sig, czd, new_key)?;
    }
    scope
        .finalize_with_software(&software(&ks[fin]), now0 + steps.len() as i64, "cyphr.me")
        .await
        .map(|_| ())
}

/// `try_commit` that must be refused as a signer the commit has retired,
/// leaving the principal as it was.
async fn refused_for_signer(
    p: &mut Principal,
    ks: &[Kp],
    steps: &[Step],
    fin: usize,
    now0: i64,
    what: &str,
) {
    let before = snapshot(p);
    let r = try_commit(p, ks, steps, fin, now0).await;
    assert!(
        matches!(r, Err(Error::UnknownKey | Error::KeyRevoked)),
        "{what}: want UnknownKey or KeyRevoked, got {r:?}"
    );
    assert_eq!(
        before,
        snapshot(p),
        "{what}: a refused commit changed state"
    );
}

// ------------------------------------------------------------ the model

/// What a commit has done to the keys, written plainly: `active` is the set
/// that may sign, `seen` every key ever created.
#[derive(Clone, Debug)]
struct Model {
    active: BTreeSet<usize>,
    seen: BTreeSet<usize>,
}

impl Model {
    fn genesis(held: &[usize]) -> Self {
        Self {
            active: held.iter().copied().collect(),
            seen: held.iter().copied().collect(),
        }
    }

    /// Steps the core would refuse for a reason other than the signer
    /// (an unknown or duplicate target) are not generated into a commit.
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

/// How a driven commit ended.
struct Driven {
    /// The commit was finalized and is in the chain.
    accepted: bool,
    /// Every place the core disagreed with the rule "a coz is accepted
    /// exactly when its signer is active at that point".
    violations: Vec<String>,
}

/// Submit `steps` (those whose targets are valid) and then a
/// `commit/create` by `ks[fin]`. `model` follows what the core actually
/// accepted, so a later commit is still generated over a state it holds.
async fn drive(
    p: &mut Principal,
    ks: &[Kp],
    model: &mut Model,
    steps: &[Step],
    fin: usize,
    now0: i64,
) -> Driven {
    let before = snapshot(p);
    let mut m = model.clone();
    let mut violations = Vec::new();
    let mut applied = 0;
    let mut scope = p.begin_commit();
    for (i, &s) in steps.iter().enumerate() {
        if !m.target_ok(s) {
            continue;
        }
        let ((pay, sig, czd), new_key) = s.coz(ks, now0 + i as i64);
        let may_sign = m.active.contains(&s.by());
        let r = scope.verify_and_apply(&pay, &sig, czd, new_key);
        if r.is_ok() != may_sign {
            violations.push(format!(
                "{s:?}: signer {} is {}active at this point, the core {}",
                s.by(),
                if may_sign { "" } else { "in" },
                if r.is_ok() {
                    "accepted it"
                } else {
                    "refused it"
                },
            ));
        }
        if r.is_ok() {
            m.apply(s);
            applied += 1;
        }
    }
    if applied == 0 {
        return Driven {
            accepted: false,
            violations,
        };
    }
    let may_sign = m.active.contains(&fin);
    let r = scope
        .finalize_with_software(&software(&ks[fin]), now0 + steps.len() as i64, "cyphr.me")
        .await
        .map(|_| ());
    if r.is_ok() != may_sign {
        violations.push(format!(
            "commit/create by {fin} after {steps:?}: signer is {}active, the core {}",
            if may_sign { "" } else { "in" },
            if r.is_ok() {
                "accepted it"
            } else {
                "refused it"
            },
        ));
    }
    if r.is_ok() {
        *model = m;
    } else if snapshot(p) != before {
        violations.push("a refused commit changed state".to_string());
    }
    Driven {
        accepted: r.is_ok(),
        violations,
    }
}

/// Four keys: `0` and `1` in genesis, `2` and `3` free to create.
const KEYS: usize = 4;

/// A signer or target index, weighted to the two genesis keys so histories
/// reach the states where the keys run out.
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

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// For generated commits, every coz, `commit/create` included, is
    /// accepted exactly when its signer is active after the commit's earlier
    /// transactions, and a refused commit leaves the principal untouched.
    #[test]
    fn commit_create_and_every_coz_need_an_active_signer(
        steps in prop::collection::vec(step(), 1..5),
        fin in index(),
    ) {
        let ks = keys(KEYS);
        let violations = runtime().block_on(async {
            let mut p = principal_of(&ks[..2]).await;
            let mut model = Model::genesis(&[0, 1]);
            drive(&mut p, &ks, &mut model, &steps, fin, T).await.violations
        });
        prop_assert!(violations.is_empty(), "{violations:#?}");
    }

    /// After any accepted history the principal still has a Key Root and
    /// a State Root: no accepted commit takes the last key tree leaf away.
    #[test]
    fn no_accepted_history_loses_the_state_root(
        commits in prop::collection::vec(
            (prop::collection::vec(step(), 1..4), index()), 1..5),
    ) {
        let ks = keys(KEYS);
        let lost = runtime().block_on(async {
            let mut p = principal_of(&ks[..2]).await;
            let mut model = Model::genesis(&[0, 1]);
            for (i, (steps, fin)) in commits.iter().enumerate() {
                let now0 = T + 100 * (i as i64 + 1);
                let d = drive(&mut p, &ks, &mut model, steps, *fin, now0).await;
                if d.accepted && (p.sr().is_none() || p.key_root().is_none()) {
                    return Some(format!(
                        "after commit {i} ({steps:?}, finalized by {fin}): sr present {}, kr present {}",
                        p.sr().is_some(),
                        p.key_root().is_some(),
                    ));
                }
            }
            None
        });
        prop_assert!(lost.is_none(), "{}", lost.unwrap_or_default());
    }
}

// ------------------------------------------------- the four refusals

/// Refusal 1. A key that replaced itself does not finalize the commit
/// that replaced it; the key it was replaced by does.
#[tokio::test]
async fn a_replaced_key_cannot_finalize_its_replace_the_new_key_can() {
    let ks = keys(2);
    let step = [Step::Replace { by: 0, t: 1 }];

    let mut p = principal_of(&ks[..1]).await;
    refused_for_signer(&mut p, &ks, &step, 0, T, "replaced key finalizes").await;

    let mut p = principal_of(&ks[..1]).await;
    try_commit(&mut p, &ks, &step, 1, T)
        .await
        .expect("the new key finalizes");
    assert!(p.is_key_active(&ks[1].tmb) && !p.is_key_active(&ks[0].tmb));
}

/// Refusal 2. A key that revokes itself does not finalize the commit;
/// another active key does.
#[tokio::test]
async fn a_self_revoked_key_cannot_finalize_another_key_can() {
    let ks = keys(2);
    let step = [Step::Revoke { by: 1 }];

    let mut p = principal_of(&ks).await;
    refused_for_signer(&mut p, &ks, &step, 1, T, "self-revoked key finalizes").await;

    let mut p = principal_of(&ks).await;
    try_commit(&mut p, &ks, &step, 0, T)
        .await
        .expect("another key finalizes");
    assert!(p.is_key_revoked(&ks[1].tmb));
}

/// Refusal 3. A key that deletes itself does not finalize the commit.
#[tokio::test]
async fn a_self_deleted_key_cannot_finalize() {
    let ks = keys(2);
    let mut p = principal_of(&ks).await;
    refused_for_signer(
        &mut p,
        &ks,
        &[Step::Delete { by: 1, t: 1 }],
        1,
        T,
        "self-deleted key finalizes",
    )
    .await;
}

/// Refusal 4. B deletes A, B deletes itself, then A finalizes: refused,
/// and so is B. The rule is on the signer's state, not on who removed it.
#[tokio::test]
async fn b_deletes_a_and_itself_then_neither_can_finalize() {
    let ks = keys(2);
    let steps = [Step::Delete { by: 1, t: 0 }, Step::Delete { by: 1, t: 1 }];
    for fin in [0, 1] {
        let mut p = principal_of(&ks).await;
        refused_for_signer(&mut p, &ks, &steps, fin, T, &format!("finalizer {fin}")).await;
    }
}

// ------------------------------------------------------------- key tree

/// The Key Root over `held` keys alone, built the way the protocol builds it
/// from thumbprints.
fn root_of(ks: &[&Kp]) -> cyphr::state::KeyRoot {
    let keys: Vec<Key> = ks.iter().map(|k| key_of(k)).collect();
    let alg = keys[0].hash_alg();
    // SPEC 3.7: sort, promote a lone digest, otherwise hash the concatenation.
    let mut leaves: Vec<Vec<u8>> = keys.iter().map(|k| k.tmb().as_bytes().to_vec()).collect();
    leaves.sort();
    let root = match leaves.as_slice() {
        [only] => only.clone(),
        _ => alg.hash_bytes(&leaves.concat()).to_vec(),
    };
    cyphr::state::KeyRoot(cyphr::MultihashDigest::from_single(alg, root).expect("a key root"))
}

/// After a revoke the Key Root is the root over held and revoked
/// thumbprints; after a delete it is the root over the held ones alone;
/// the two differ.
#[tokio::test]
async fn revoke_keeps_the_leaf_and_delete_removes_it() {
    let ks = keys(2);
    let (both, only_a) = (root_of(&[&ks[0], &ks[1]]), root_of(&[&ks[0]]));
    assert_ne!(both, only_a, "one leaf more changes the root");

    let mut revoked = principal_of(&ks).await;
    try_commit(&mut revoked, &ks, &[Step::Revoke { by: 1 }], 0, T)
        .await
        .expect("B revokes itself, A finalizes");
    let mut deleted = principal_of(&ks).await;
    try_commit(&mut deleted, &ks, &[Step::Delete { by: 0, t: 1 }], 0, T)
        .await
        .expect("A deletes B");

    assert_eq!(
        deleted.key_root(),
        Some(&only_a),
        "after a delete the Key Root is the held keys' root"
    );
    assert_eq!(
        revoked.key_root(),
        Some(&both),
        "after a revoke the Key Root still holds the revoked key's thumbprint"
    );
    assert_ne!(revoked.key_root(), deleted.key_root());
}

/// Only `key/delete` removes a leaf, so a revoked key is removed by a
/// later delete (SPEC 6.4: "a subsequent `key/delete` to remove the key").
#[tokio::test]
async fn a_revoked_key_is_removed_by_a_later_delete() {
    let ks = keys(2);
    let mut p = principal_of(&ks).await;
    try_commit(&mut p, &ks, &[Step::Revoke { by: 1 }], 0, T)
        .await
        .expect("B revokes itself");
    try_commit(&mut p, &ks, &[Step::Delete { by: 0, t: 1 }], 0, T + 100)
        .await
        .expect("A deletes the revoked B");
    assert_eq!(p.key_root(), Some(&root_of(&[&ks[0]])));
}

/// The kinds of coz a revoked key B is tried as signer of: each as the
/// step B would sign, over keys `0`, `1` (B) and the free `2`.
fn tried_by_b() -> [(&'static str, Step); 4] {
    [
        ("key/create", Step::Create { by: 1, t: 2 }),
        ("key/delete", Step::Delete { by: 1, t: 0 }),
        ("key/replace", Step::Replace { by: 1, t: 2 }),
        ("key/revoke", Step::Revoke { by: 1 }),
    ]
}

/// In the commit that revokes it, a revoked key signs nothing further:
/// not a later transaction of any kind, and not the `commit/create`. A
/// third transaction "can't come through unless there is another key".
#[tokio::test]
async fn a_revoked_key_signs_nothing_in_the_commit_that_revokes_it() {
    let ks = keys(3);
    for (kind, later) in tried_by_b() {
        let mut p = principal_of(&ks[..2]).await;
        refused_for_signer(
            &mut p,
            &ks,
            &[Step::Revoke { by: 1 }, later],
            0,
            T,
            &format!("{kind} after B revoked itself"),
        )
        .await;
    }
    let mut p = principal_of(&ks[..2]).await;
    refused_for_signer(
        &mut p,
        &ks,
        &[Step::Revoke { by: 1 }],
        1,
        T,
        "commit/create after B revoked itself",
    )
    .await;
}

/// Guard, green when written and kept so the key tree change cannot lose
/// it: once the revoking commit is in, the revoked key, now a leaf of the
/// key tree, still signs nothing: no transaction, no `commit/create`.
#[tokio::test]
async fn a_revoked_key_signs_nothing_after_the_commit() {
    let ks = keys(3);
    for (kind, later) in tried_by_b() {
        let mut p = principal_of(&ks[..2]).await;
        try_commit(&mut p, &ks, &[Step::Revoke { by: 1 }], 0, T)
            .await
            .expect("B revokes itself");
        refused_for_signer(
            &mut p,
            &ks,
            &[later],
            0,
            T + 100,
            &format!("{kind} by revoked B"),
        )
        .await;
    }
    let mut p = principal_of(&ks[..2]).await;
    try_commit(&mut p, &ks, &[Step::Revoke { by: 1 }], 0, T)
        .await
        .expect("B revokes itself");
    refused_for_signer(
        &mut p,
        &ks,
        &[Step::Create { by: 0, t: 2 }],
        1,
        T + 100,
        "commit/create by revoked B",
    )
    .await;
}

// -------------------------------------------------------------- lifecycle

/// A principal whose keys are all revoked is Dead
/// ("no key that may sign", SPEC 11.2 table), refuses the lifecycle gate with
/// `NoActiveKeys`, and still has its Key Root and State Root: a revoked key
/// is a leaf, so the tree never empties. B revokes itself in a commit; A is
/// revoked ahead of any commit (`pre_revoke_key`), the one route to this
/// state now that a commit cannot revoke its last signer.
#[tokio::test]
async fn all_keys_revoked_is_dead_and_keeps_its_state_root() {
    let ks = keys(2);
    let mut p = principal_of(&ks).await;
    try_commit(&mut p, &ks, &[Step::Revoke { by: 1 }], 0, T)
        .await
        .expect("B revokes itself");
    p.pre_revoke_key(&ks[0].tmb, T + 50).expect("revoke A");

    assert_eq!(p.lifecycle_state(), LifecycleState::Dead);
    assert!(matches!(p.require_active(), Err(Error::NoActiveKeys)));
    assert_eq!(
        p.key_root(),
        Some(&root_of(&[&ks[0], &ks[1]])),
        "every key revoked, both leaves remain"
    );
    assert!(p.sr().is_some(), "a principal with leaves has a State Root");
}

// -------------------------------------------------- the keyless routes

/// Each route that once emptied the key tree is refused as an
/// unsignable commit, and afterwards the principal still has its roots.
async fn keyless_route_refused(
    p: &mut Principal,
    ks: &[Kp],
    steps: &[Step],
    fin: usize,
    what: &str,
) {
    refused_for_signer(p, ks, steps, fin, T + 100, what).await;
    assert!(
        p.sr().is_some() && p.key_root().is_some(),
        "{what}: the refused route left no State Root"
    );
}

/// Route 1: the last key deletes itself.
#[tokio::test]
async fn route_1_the_last_key_deleting_itself_is_refused() {
    let ks = keys(1);
    let mut p = principal_of(&ks).await;
    keyless_route_refused(&mut p, &ks, &[Step::Delete { by: 0, t: 0 }], 0, "route 1").await;
}

/// Route 2: the last key revokes itself.
#[tokio::test]
async fn route_2_the_last_key_revoking_itself_is_refused() {
    let ks = keys(1);
    let mut p = principal_of(&ks).await;
    keyless_route_refused(&mut p, &ks, &[Step::Revoke { by: 0 }], 0, "route 2").await;
}

/// Route 3: B deletes A, then itself, in one commit, B finalizing.
#[tokio::test]
async fn route_3_b_deletes_a_then_itself_in_one_commit_is_refused() {
    let ks = keys(2);
    let mut p = principal_of(&ks).await;
    let steps = [Step::Delete { by: 1, t: 0 }, Step::Delete { by: 1, t: 1 }];
    keyless_route_refused(&mut p, &ks, &steps, 1, "route 3").await;
}

/// Route 4: B deletes A in one commit (permitted, SPEC 3.3), then deletes
/// itself in a later one.
#[tokio::test]
async fn route_4_b_deletes_a_then_itself_in_two_commits_is_refused() {
    let ks = keys(2);
    let mut p = principal_of(&ks).await;
    try_commit(&mut p, &ks, &[Step::Delete { by: 1, t: 0 }], 1, T)
        .await
        .expect("B may delete A (SPEC 3.3)");
    keyless_route_refused(&mut p, &ks, &[Step::Delete { by: 1, t: 1 }], 1, "route 4").await;
}

/// Route 5: A self-revokes and B self-deletes in one commit.
#[tokio::test]
async fn route_5_a_revokes_itself_and_b_deletes_itself_in_one_commit_is_refused() {
    let ks = keys(2);
    let steps = [Step::Revoke { by: 0 }, Step::Delete { by: 1, t: 1 }];
    for fin in [0, 1] {
        let mut p = principal_of(&ks).await;
        keyless_route_refused(
            &mut p,
            &ks,
            &steps,
            fin,
            &format!("route 5, finalizer {fin}"),
        )
        .await;
    }
}

/// Route 6: B deletes A, then revokes itself, in one commit, B finalizing.
#[tokio::test]
async fn route_6_b_deletes_a_then_revokes_itself_in_one_commit_is_refused() {
    let ks = keys(2);
    let mut p = principal_of(&ks).await;
    let steps = [Step::Delete { by: 1, t: 0 }, Step::Revoke { by: 1 }];
    keyless_route_refused(&mut p, &ks, &steps, 1, "route 6").await;
}
