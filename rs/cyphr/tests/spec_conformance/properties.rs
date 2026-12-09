//! SPEC 3.1 and 10.2: the last key ends in a naked revoke, and the nonce matches its algorithm.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::{Error, Principal};
use proptest::prelude::*;
use serde_json::json;
use test_fixtures::kit::{Kp, block_on};

use crate::support::{
    T, commit_one, commit_one_closed_by, genesis_of, key_create_pay, revoke_pay, sign, snapshot,
    two_key_principal,
};

// ============================================================================
// SPEC 6 (line 944): the private component is never transmitted
// ============================================================================
proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Backs SPEC 6 ("`prv` ... never transmitted"): for any principal built
    /// from random keys of either algorithm, no serialized wire form (every
    /// coz of every commit, and every key as it travels in a sidecar)
    /// contains any key's private component, in base64url or hex. Property
    /// test: the invariant is over all key sets, and there is no scenario
    /// that enumerates them. Turns red if a wire type ever gains the private
    /// component (a `prv` field on `Key`, a signer copy in a coz).
    // @docket: sc-l944 :: scripts/docket-run sc-l944
    #[test]
    fn s6_no_wire_form_carries_private_key_material(
        algs in proptest::collection::vec(any::<bool>(), 2..5),
    ) {
        block_on(async move {
        let keys: Vec<Kp> = algs
            .iter()
            .map(|&ed| Kp::generate_alg(if ed { coz::Alg::Ed25519 } else { coz::Alg::ES256 }))
            .collect();
        let mut p = genesis_of(Principal::implicit(keys[0].key()).await.expect("genesis"), &keys[0], &[]).await;
        let mut wire: Vec<String> = vec![];
        for (i, k) in keys.iter().enumerate().skip(1) {
            let now = T + i64::try_from(i).expect("small");
            let coz = sign(&keys[0], key_create_pay(&keys[0], &k.tmb, now));
            commit_one(&mut p, &keys[0], coz, Some(k.key()), now).await.expect("honest commit");
        }
        for c in p.commits() {
            for vc in c.all_cozies() {
                wire.push(serde_json::to_string(vc.raw()).expect("coz serializes"));
            }
        }
        for k in &keys {
            let needles = [
                Base64UrlUnpadded::encode_string(k.prv()),
                k.prv().iter().map(|b| format!("{b:02x}")).collect::<String>(),
            ];
            for w in &wire {
                for n in &needles {
                    prop_assert!(!w.contains(n.as_str()), "wire form carries a private component");
                }
            }
        }
            Ok::<(), TestCaseError>(())
        })?;
    }
}

// ============================================================================
// SPEC 3.1 (line 298): a last key ends with a naked revoke, and then Dead
// ============================================================================
/// Backs SPEC 3.1 ("Self-revoke results in permanent lockout"), 6.4 and 11
/// (Dead is "a consequence of any condition that leaves the principal with no
/// keys"). A commit's `commit/create` is signed by a key active after the
/// commit's transactions, so an only key cannot revoke itself in a commit:
/// the last key ends with a naked revoke (`pre_revoke_key` here, ahead of any
/// commit). Scenario: the only key's in-commit self-revoke is refused and
/// changes nothing; with a second key left the same revoke is accepted
/// (control); a naked revoke of the only key leaves the principal Dead, and
/// it then records no action (control: it recorded one while alive), while a
/// sibling's revoke leaves the surviving key recording. Turns red if the only
/// key's in-commit revoke is accepted, or if a Dead principal records an
/// action. End to end: yes.
// @docket: sc-l298 :: scripts/docket-run sc-l298
#[tokio::test]
async fn s3_1_last_key_ends_with_a_naked_revoke_and_a_dead_principal_records_no_action() {
    let action = |k: &Kp, now: i64| {
        sign(
            k,
            json!({"alg": k.alg, "msg": "hello", "now": now, "tmb": k.tmb.to_b64(),
                   "typ": "cyphr.me/comment/create"}),
        )
    };
    let record = async |p: &mut Principal, k: &Kp, now: i64| {
        let (pay, sig, czd) = action(k, now);
        p.verify_and_record_action(&pay, &sig, czd)
            .await
            .map(|_| ())
    };

    let (mut two, a, b) = two_key_principal().await;
    commit_one_closed_by(
        &mut two,
        &a,
        sign(&b, revoke_pay(&b, T, json!(T))),
        None,
        T + 1,
    )
    .await
    .expect("control: a revoke with a second key left is accepted");
    record(&mut two, &a, T + 2)
        .await
        .expect("control: the surviving key still records actions");

    let g = Kp::generate();
    let mut p = genesis_of(
        Principal::implicit(g.key()).await.expect("genesis"),
        &g,
        &[],
    )
    .await;
    record(&mut p, &g, T)
        .await
        .expect("control: the lone key records an action while alive");
    let before = snapshot(&p);
    let r = commit_one(
        &mut p,
        &g,
        sign(&g, revoke_pay(&g, T + 1, json!(T + 1))),
        None,
        T + 2,
    )
    .await;
    assert!(
        matches!(r, Err(Error::KeyRevoked)),
        "the only key's in-commit self-revoke must be refused: {r:?}"
    );
    assert_eq!(before, snapshot(&p), "a refused revoke changed state");

    p.pre_revoke_key(&g.tmb, T + 1)
        .expect("a naked revoke of the only key");
    assert_eq!(p.lifecycle_state(), cyphr::lifecycle::LifecycleState::Dead);
    let before = snapshot(&p);
    let r = record(&mut p, &g, T + 3).await;
    assert!(r.is_err(), "a dead principal recorded an action: {r:?}");
    assert_eq!(before, snapshot(&p), "a refused action changed state");
}

// ============================================================================
// SPEC 10.2 (lines 1673-1674): a nonce's bit length matches its algorithm
// ============================================================================
/// Backs SPEC 10.2: "The nonce's bit length must match the declared
/// algorithm's output size (e.g., a nonce declared as SHA-256 must be 256
/// bits)." Scenario: for a SHA-256 (ES256), SHA-384 (ES384) and SHA-512
/// (Ed25519) principal, at each of the three nonce paths (PR, AT, KT), a
/// `nonce/create` whose `id` declares the principal's algorithm but whose
/// value is 0, 1, n-1, n+1, 2n bytes or another algorithm's width is
/// refused and leaves the principal untouched. Control: a value of exactly
/// n bytes is accepted at the same path, so the refusals are the width and
/// not a blanket ban. The `id` is the tagged `<alg>:<b64ut>` form.
/// Turns red if any width mismatch is accepted (a missing or one-sided
/// length check, such as `len >= n` or a check on the label alone), or if a
/// correct width is refused. End to end: yes.
// @docket: sc-l1673 :: scripts/docket-run sc-l1673
// @docket: sc-l1674 :: scripts/docket-run sc-l1674
#[tokio::test]
async fn s10_2_nonce_bit_length_must_match_the_declared_algorithm() {
    let algs = [
        (coz::Alg::ES256, "SHA-256", 32usize),
        (coz::Alg::ES384, "SHA-384", 48),
        (coz::Alg::Ed25519, "SHA-512", 64),
    ];
    let paths = ["cyphr", "cyphr/AT", "cyphr/AT/KT"];
    let nonce_coz = |g: &Kp, label: &str, path: &str, n: &[u8], now: i64| {
        sign(
            g,
            json!({"alg": g.alg, "id": format!("{label}:{}", Base64UrlUnpadded::encode_string(n)),
                   "now": now, "tmb": g.tmb.to_b64(), "typ": format!("cyphr.me/{path}/nonce/create")}),
        )
    };

    let mut accepted = vec![];
    for (alg, label, n) in algs {
        for path in paths {
            let g = Kp::generate_alg(alg);
            let mut ok = genesis_of(
                Principal::implicit(g.key()).await.expect("genesis"),
                &g,
                &[],
            )
            .await;
            let control = commit_one(
                &mut ok,
                &g,
                nonce_coz(&g, label, path, &vec![0xA5; n], T),
                None,
                T + 1,
            )
            .await;
            assert!(
                control.is_ok(),
                "control: a {n}-byte {label} nonce at {path} was refused: {control:?}"
            );

            let mut widths = vec![0, 1, n - 1, n + 1, 2 * n, 32, 48, 64];
            widths.retain(|w| *w != n);
            widths.sort_unstable();
            widths.dedup();
            for w in widths {
                let mut p = genesis_of(
                    Principal::implicit(g.key()).await.expect("genesis"),
                    &g,
                    &[],
                )
                .await;
                let before = snapshot(&p);
                let r = commit_one(
                    &mut p,
                    &g,
                    nonce_coz(&g, label, path, &vec![0xA5; w], T),
                    None,
                    T + 1,
                )
                .await;
                if r.is_ok() {
                    accepted.push(format!("{label} nonce of {w} bytes at {path}"));
                } else {
                    assert_eq!(before, snapshot(&p), "a refused {w}-byte nonce moved state");
                }
            }
        }
    }
    assert!(accepted.is_empty(), "width mismatch accepted: {accepted:?}");
}
