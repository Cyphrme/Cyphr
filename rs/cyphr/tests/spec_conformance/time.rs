//! SPEC 15.9 and 2.2.2: future-dated and non-canonical input is refused.

use cyphr::Principal;
use serde_json::json;
use test_fixtures::kit::{Kp, wall_clock};

use crate::support::{T, commit_one, genesis_of, key_create_pay, sign, snapshot};

// ============================================================================
// SPEC 15.9 (line 2834): future-dated messages are rejected
// ============================================================================
/// Backs SPEC 15.9: "comparing now to witness time on receipt and rejecting
/// outside +-360 s default tolerance ... and rejecting future-dated
/// messages." Scenario, with a default `Principal`: a data action and a
/// `key/create` dated a day ahead of the clock are applied; the same coz
/// dated at the clock is the control. Turns red if a message far beyond the
/// tolerance is accepted. The backdated side (a first message far in the past)
/// is not tested: the whole corpus uses fixed 2023 timestamps (an open question).
/// End to end: yes.
#[tokio::test]
async fn s15_9_future_dated_message_is_rejected_by_default() {
    let now = wall_clock();
    let outcome = async |at: i64| {
        let (g, k2) = (Kp::generate(), Kp::generate());
        let mut p = genesis_of(
            Principal::implicit(g.key()).await.expect("genesis"),
            &g,
            &[],
        )
        .await;
        let (pay, sig, czd) = sign(
            &g,
            json!({"alg": g.alg, "now": at, "tmb": g.tmb.to_b64(), "typ": "cyphr.me/data/x"}),
        );
        let action = p
            .verify_and_record_action(&pay, &sig, czd)
            .await
            .map(|_| ());
        let create = commit_one(
            &mut p,
            &g,
            sign(&g, key_create_pay(&g, &k2.tmb, at)),
            Some(k2.key()),
            at,
        )
        .await;
        (action, create)
    };
    let (action, create) = outcome(now).await;
    action.expect("control: an action dated now is accepted");
    create.expect("control: a key/create dated now is accepted");

    let (action, create) = outcome(now + 86_400).await;
    let mut accepted = vec![];
    if action.is_ok() {
        accepted.push("data action");
    }
    if create.is_ok() {
        accepted.push("key/create");
    }
    assert!(
        accepted.is_empty(),
        "day-ahead messages accepted: {accepted:?}"
    );
}

// ============================================================================
// The `now` bound on every entry path
// ============================================================================
/// Apply the same `now` through both entry paths (a data action and a
/// `key/create` commit) on a default `Principal`, returning each outcome.
async fn now_outcomes(at: i64) -> (cyphr::error::Result<()>, cyphr::error::Result<()>) {
    let (g, k2) = (Kp::generate(), Kp::generate());
    let mut p = genesis_of(
        Principal::implicit(g.key()).await.expect("genesis"),
        &g,
        &[],
    )
    .await;
    let (pay, sig, czd) = sign(
        &g,
        json!({"alg": g.alg, "now": at, "tmb": g.tmb.to_b64(), "typ": "cyphr.me/data/x"}),
    );
    let action = p
        .verify_and_record_action(&pay, &sig, czd)
        .await
        .map(|_| ());
    let create = commit_one(
        &mut p,
        &g,
        sign(&g, key_create_pay(&g, &k2.tmb, at)),
        Some(k2.key()),
        at,
    );
    (action, create.await)
}

/// Backs the same rule from the other side: it must not over-reach. Scenario:
/// a data action and a `key/create` dated at the clock, an hour behind it,
/// and one second ahead of it (inside any non-zero drift window) are all
/// accepted. A green characterization that must survive the fix: it turns red
/// if the bound is made strict (no drift) or two-sided against the clock.
/// Unit-level on purpose: the window edge has no cheaper scenario.
#[tokio::test]
async fn now_bound_inside_the_drift_window_is_accepted() {
    let now = wall_clock();
    for (label, at) in [
        ("at the clock", now),
        ("an hour behind", now - 3_600),
        ("1s ahead", now + 1),
    ] {
        let (action, create) = now_outcomes(at).await;
        action.unwrap_or_else(|e| panic!("action {label}: {e:?}"));
        create.unwrap_or_else(|e| panic!("key/create {label}: {e:?}"));
    }
}

// ============================================================================
// SPEC 2.2.2 (line 119): b64ut errors on non-canonical encodings
// ============================================================================
/// The non-canonical alias of a canonical b64ut string: the last character
/// carries zero padding bits, so bumping its index sets one and decodes to
/// the same bytes under a lenient decoder.
fn non_canonical_alias(s: &str) -> String {
    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = s.chars().last().expect("non-empty");
    let idx = ALPHABET.find(last).expect("b64url char");
    let bumped = ALPHABET.chars().nth(idx + 1).expect("not the last letter");
    format!("{}{bumped}", &s[..s.len() - 1])
}

/// Backs SPEC 2.2.2: "b64ut ... errors on non-canonical encodings". Scenario:
/// a `key/create` signed by an active key whose `id` is a non-canonical
/// alias of the new key's thumbprint must be rejected (otherwise one key has
/// two spellings and two valid cozies). Control: the canonical `id` is
/// accepted. Turns red if a lenient decoder admits the alias. End to end: yes.
// @docket: sc-l119 :: scripts/docket-run sc-l119
#[tokio::test]
async fn s2_2_2_non_canonical_b64ut_is_rejected() {
    let (g, k2) = (Kp::generate(), Kp::generate());
    let canonical = k2.tmb.to_b64();
    let alias = non_canonical_alias(&canonical);
    assert_ne!(alias, canonical, "premise: the alias differs");

    let mut p = genesis_of(
        Principal::implicit(g.key()).await.expect("genesis"),
        &g,
        &[],
    )
    .await;
    let mut pay = key_create_pay(&g, &k2.tmb, T);
    pay["id"] = json!(alias);
    let before = snapshot(&p);
    let r = commit_one(&mut p, &g, sign(&g, pay), Some(k2.key()), T + 1).await;
    assert!(r.is_err(), "a non-canonical id was accepted: {r:?}");
    assert_eq!(before, snapshot(&p));
    commit_one(
        &mut p,
        &g,
        sign(&g, key_create_pay(&g, &k2.tmb, T)),
        Some(k2.key()),
        T + 1,
    )
    .await
    .expect("control: the canonical id is accepted");
}
