//! A revoked key is never trusted again (SPEC 6.4: "should never be trusted
//! again"), by one rule that the core applies to a live principal and to a
//! replay alike. nrd: "Once a key has been revoked, it can't be used to sign
//! anything." SPEC 6.2 lets a *deleted* key be re-added, but `key/delete` is
//! how a revoked key leaves the key tree (SPEC 6.4), so a revoke followed by
//! a delete must not launder the key.
//!
//! Not closed elsewhere: `key_auth.rs` re-adds a revoked key that was never
//! deleted, and `last_key.rs::a_revoked_key_is_removed_by_a_later_delete`
//! stops at the delete. `remove_key` drops the principal's record of the
//! revoke, so a later `key/create` or `key/replace` of the same thumbprint
//! passes the `auth.revoked` check and the key is trusted again.
//!
//! - Live: `a_revoked_key_stays_refused_after_it_is_deleted` over six histories: revoke, delete and
//!   re-add as separate commits (`key/create` and `key/replace`), the delete and re-add in one
//!   commit, and all three as transactions of one commit.
//! - Core-only verifier: `a_replayed_re_add_of_a_deleted_revoked_key_is_refused` replays a history
//!   whose last commit was signed by hand, bypassing the live refusal, onto a fresh principal, as a
//!   verifier of untrusted history that holds only the core does. Its control is the same
//!   hand-signed tail over a history with no revoke, which must replay, so a wrong hand-built arrow
//!   cannot make the refusal pass for the wrong reason.
//!
//! The commit-wire form of a re-add inside the revoking commit is not replayed
//! here: the live test covers it, and the replay path applies each coz with
//! the same rule.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::replay::{KeyEntry, WireBundle, replay_held};
use cyphr::signer::SoftwareSigner;
use cyphr::state::HashAlg;
use cyphr::{Error, Key, Principal};
use serde_json::json;

const T: i64 = 1_700_000_000;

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

fn key_of(k: &Kp) -> Key {
    Key::new(k.alg.clone(), k.tmb.clone(), k.pubb.clone()).expect("key binds its tmb")
}

fn software(k: &Kp) -> SoftwareSigner {
    SoftwareSigner::new(&k.alg, &k.prv, &k.pubb, &k.tmb)
}

fn b64(t: &coz::Thumbprint) -> String {
    Base64UrlUnpadded::encode_string(t.as_bytes())
}

type Signed = (Vec<u8>, Vec<u8>, coz::Czd);

fn sign(k: &Kp, mut pay: serde_json::Value) -> Signed {
    pay.as_object_mut().expect("pay object").sort_keys();
    let v = serde_json::to_vec(&pay).expect("serialize pay");
    let (sig, cad) = coz::sign_json(&v, &k.alg, &k.prv, &k.pubb).expect("sign");
    let czd = coz::czd_for_alg(&cad, &sig, &k.alg).expect("czd");
    (v, sig, czd)
}

/// One transaction of a commit.
#[derive(Clone, Copy)]
enum Step<'a> {
    /// `by` creates `of`.
    Create { by: &'a Kp, of: &'a Kp },
    /// `by` replaces itself with `of`.
    Replace { by: &'a Kp, of: &'a Kp },
    /// `by` deletes `of`.
    Delete { by: &'a Kp, of: &'a Kp },
    /// `by` revokes itself.
    Revoke { by: &'a Kp },
}

impl Step<'_> {
    fn coz(self, now: i64) -> (Signed, Option<Key>) {
        let with_id = |by: &Kp, of: &Kp, typ: &str| {
            sign(
                by,
                json!({"alg": by.alg, "id": b64(&of.tmb), "now": now,
                       "tmb": b64(&by.tmb), "typ": typ}),
            )
        };
        match self {
            Step::Create { by, of } => (
                with_id(by, of, "cyphr.me/cyphr/key/create"),
                Some(key_of(of)),
            ),
            Step::Replace { by, of } => (
                with_id(by, of, "cyphr.me/cyphr/key/replace"),
                Some(key_of(of)),
            ),
            Step::Delete { by, of } => (with_id(by, of, "cyphr.me/cyphr/key/delete"), None),
            Step::Revoke { by } => (
                sign(
                    by,
                    json!({"alg": by.alg, "now": now, "rvk": now, "tmb": b64(&by.tmb),
                           "typ": "cyphr.me/cyphr/key/revoke"}),
                ),
                None,
            ),
        }
    }
}

/// A principal over `a`'s genesis, which also creates `b`.
async fn principal_of(a: &Kp, b: &Kp) -> Principal {
    let mut p = Principal::implicit(key_of(a)).await.expect("implicit");
    p.commit_genesis(&software(a), &[key_of(b)], 1, "cyphr.me")
        .await
        .expect("genesis commit");
    p
}

/// One commit of `steps` closed by `closer`; the first refusal returned.
async fn try_commit(
    p: &mut Principal,
    steps: &[Step<'_>],
    closer: &Kp,
    now0: i64,
) -> Result<(), Error> {
    let mut scope = p.begin_commit();
    for (i, s) in steps.iter().enumerate() {
        let ((pay, sig, czd), new_key) = s.coz(now0 + i as i64);
        scope.verify_and_apply(&pay, &sig, czd, new_key)?;
    }
    scope
        .finalize_with_software(&software(closer), now0 + steps.len() as i64, "cyphr.me")
        .await
        .map(|_| ())
}

type Snapshot = (cyphr::PrincipalRoot, usize, usize);

fn snapshot(p: &Principal) -> Snapshot {
    (p.pr().clone(), p.active_key_count(), p.commits().count())
}

/// One commit: its steps, and the key that closes it.
type Commit<'a> = (Vec<Step<'a>>, &'a Kp);

/// The histories after which `b` has been revoked and deleted, and the
/// re-add of `b` that follows, each as the commits that must be accepted
/// and the commit that must be refused.
fn histories<'a>(a: &'a Kp, b: &'a Kp) -> Vec<(&'static str, Vec<Commit<'a>>, Commit<'a>)> {
    let revoke = || (vec![Step::Revoke { by: b }], a);
    let delete = || (vec![Step::Delete { by: a, of: b }], a);
    vec![
        (
            "revoke, delete, create: three commits",
            vec![revoke(), delete()],
            (vec![Step::Create { by: a, of: b }], a),
        ),
        (
            "revoke, delete, replace onto it: three commits",
            vec![revoke(), delete()],
            (vec![Step::Replace { by: a, of: b }], b),
        ),
        (
            "revoke; delete and create in one commit",
            vec![revoke()],
            (
                vec![Step::Delete { by: a, of: b }, Step::Create { by: a, of: b }],
                a,
            ),
        ),
        (
            "revoke; delete and replace in one commit",
            vec![revoke()],
            (
                vec![
                    Step::Delete { by: a, of: b },
                    Step::Replace { by: a, of: b },
                ],
                b,
            ),
        ),
        (
            "revoke, delete and create in one commit",
            vec![],
            (
                vec![
                    Step::Revoke { by: b },
                    Step::Delete { by: a, of: b },
                    Step::Create { by: a, of: b },
                ],
                a,
            ),
        ),
        (
            "revoke, delete and replace in one commit",
            vec![],
            (
                vec![
                    Step::Revoke { by: b },
                    Step::Delete { by: a, of: b },
                    Step::Replace { by: a, of: b },
                ],
                b,
            ),
        ),
    ]
}

/// Claim: SPEC 6.4 holds across `key/delete`. Once `b` is revoked, a
/// `key/create` of it or a `key/replace` onto it is `KeyRevoked`, whether
/// the delete came commits earlier, in the same commit, or the revoke,
/// delete and re-add are all transactions of one commit; the refused commit
/// leaves the principal as it was and `b` is not in the key set.
///
/// Red while the principal's record of a revoke is dropped when the key is
/// deleted: the re-add commit is accepted and `b` is active again.
#[tokio::test]
#[ignore = "RED(revoked-key-not-launderable-by-delete): the revoke record is dropped by \
            key/delete, so the re-add is accepted"]
async fn a_revoked_key_stays_refused_after_it_is_deleted() {
    let (a, b) = (kp(), kp());
    let mut failures = Vec::new();
    for (what, honest, (attempt, closer)) in histories(&a, &b) {
        let mut p = principal_of(&a, &b).await;
        for (i, (steps, closer)) in honest.iter().enumerate() {
            try_commit(&mut p, steps, closer, T + 100 * (i as i64 + 1))
                .await
                .unwrap_or_else(|e| panic!("{what}: honest commit {i} refused: {e:?}"));
        }
        let before = snapshot(&p);
        let r = try_commit(&mut p, &attempt, closer, T + 10_000).await;
        if !matches!(r, Err(Error::KeyRevoked)) {
            failures.push(format!("{what}: want KeyRevoked, got {r:?}"));
        } else if before != snapshot(&p) || p.is_key_active(&b.tmb) {
            failures.push(format!("{what}: a refused re-add changed state"));
        }
    }
    assert!(
        failures.is_empty(),
        "re-adding a revoked key must be KeyRevoked: {failures:#?}"
    );
}

/// A coz as the wire carries it: the pay's bytes as signed, so the
/// signature still covers what the verifier re-derives.
fn wire_coz((pay, sig, _): &Signed) -> Vec<u8> {
    format!(
        r#"{{"pay":{},"sig":"{}"}}"#,
        std::str::from_utf8(pay).expect("pay is utf-8"),
        Base64UrlUnpadded::encode_string(sig)
    )
    .into_bytes()
}

/// The bundle of `a` re-adding `b` as one `key/create` commit on top of
/// `p`, signed by hand: the commit/create's arrow is
/// `H(pre || fwd || TMR)` (SPEC 4.2) over `p`'s PR, the Key Root of the two
/// keys (the State Root, with no rules or data) and the lone mutation's
/// `czd`. This is the commit a hostile writer produces without the live
/// refusal, which `p` would not build itself once the rule holds.
fn hand_signed_re_add(p: &Principal, a: &Kp, b: &Kp, now: i64) -> WireBundle {
    let create = Step::Create { by: a, of: b }.coz(now).0;
    let mut leaves = [a.tmb.as_bytes(), b.tmb.as_bytes()];
    leaves.sort();
    let fwd = HashAlg::Sha512.hash_bytes(&leaves.concat());
    let pre = p.pr().0.get(HashAlg::Sha512).expect("SHA-512 PR").to_vec();
    let arrow = HashAlg::Sha512.hash_bytes(&[pre.as_slice(), &fwd, create.2.as_bytes()].concat());
    let close = sign(
        a,
        json!({"alg": a.alg, "arrow": format!("{}:{}", HashAlg::Sha512,
                   Base64UrlUnpadded::encode_string(&arrow)),
               "now": now + 1, "tmb": b64(&a.tmb), "typ": "cyphr.me/cyphr/commit/create"}),
    );
    WireBundle {
        actions: Vec::new(),
        txs: vec![vec![wire_coz(&create)], vec![wire_coz(&close)]],
        keys: vec![KeyEntry::of(&key_of(b))],
    }
}

/// Replay `p`'s commits onto a fresh principal, then `tail`; the tail's
/// outcome.
async fn replayed(
    a: &Kp,
    p: &Principal,
    tail: &WireBundle,
) -> Result<(), cyphr::replay::ReplayError> {
    let mut fresh = Principal::implicit(key_of(a)).await.expect("implicit");
    for c in p.commits() {
        replay_held(
            &mut fresh,
            &WireBundle::of_commit(c).decode().expect("decode"),
        )
        .await
        .expect("the honest history replays");
    }
    replay_held(&mut fresh, &tail.decode().expect("decode tail"))
        .await
        .map(|_| ())
}

/// Claim: a core-only verifier of untrusted history refuses the re-add of a
/// key the history revoked and deleted. The honest commits (genesis, revoke,
/// delete) replay; the hand-signed re-add is `KeyRevoked`. The engine's
/// death gate masks this only for engine callers, by cutoff
/// (`cyphr-storage/src/engine/death.rs`), so the core must hold the rule.
///
/// Control: the same hand-signed re-add over a history that deleted `b`
/// without revoking it replays, which also shows the hand-built arrow is
/// right (a wrong one would refuse the revoked case for the wrong reason).
///
/// Red while the revoke record is dropped by the delete: the re-add replays
/// and `b` is active again.
#[tokio::test]
#[ignore = "RED(replay-refuses-revoked-re-add): the replayed re-add of a deleted, revoked key is \
            accepted"]
async fn a_replayed_re_add_of_a_deleted_revoked_key_is_refused() {
    let (a, b) = (kp(), kp());

    let mut plain = principal_of(&a, &b).await;
    try_commit(&mut plain, &[Step::Delete { by: &a, of: &b }], &a, T + 100)
        .await
        .expect("delete without a revoke");
    let tail = hand_signed_re_add(&plain, &a, &b, T + 200);
    replayed(&a, &plain, &tail)
        .await
        .expect("control: a deleted, never revoked key is re-added by the hand-signed commit");

    let mut p = principal_of(&a, &b).await;
    try_commit(&mut p, &[Step::Revoke { by: &b }], &a, T + 100)
        .await
        .expect("b revokes itself");
    try_commit(&mut p, &[Step::Delete { by: &a, of: &b }], &a, T + 200)
        .await
        .expect("a deletes b");
    let tail = hand_signed_re_add(&p, &a, &b, T + 300);
    let r = replayed(&a, &p, &tail).await;
    assert!(
        matches!(&r, Err(e) if matches!(e.source, Error::KeyRevoked)),
        "replaying a re-add of a revoked, deleted key must be KeyRevoked, got {r:?}"
    );
}
