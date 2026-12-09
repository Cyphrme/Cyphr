//! One revoke-cutoff rule: `cyphr::revoke::Cutoff` answers "has this
//! revoke stopped a statement dated `now`" and "which of two cutoffs
//! stands", and `Principal::authorize` answers the same way.
//!
//! Properties:
//! - `stops(None)` (an undated statement) is always true; `stops(Some(n))` is `n >= cutoff` (SPEC
//!   6.4: the key is dead from the cutoff on).
//! - `DeadKeys` keeps the earliest cutoff noted for a key and says whether a note was the first.
//! - `earliest` is a lower bound that stops whatever either input stops (metamorphic: an earlier
//!   cutoff never stops less), and is commutative and idempotent.
//! - Agreement: for a key revoked at cutoff `c`, `Principal::authorize` refuses at `now` with
//!   `KeyRevoked` exactly when `Cutoff(c)` stops `Some(now)`, across a grid that straddles the
//!   boundary; and two revokes in either order leave the verdict of `earliest`.
//!
//!
//! `Cutoff(i64)` has a public tuple field so storage can build one from a
//! stored cutoff.

use cyphr::revoke::Cutoff;
use cyphr::{Error, Principal};
use proptest::prelude::*;
use test_fixtures::kit::Kp;

const T: i64 = 1_700_000_000;

proptest! {
    /// The boundary comparison, where random pairs almost never meet: a
    /// statement dated `n` is stopped exactly when `n >= cutoff`, and an
    /// undated one always is.
    #[test]
    fn the_boundary_itself_stops(c in any::<i32>(), d in -2i64..=2) {
        let c = i64::from(c);
        prop_assert_eq!(Cutoff(c).stops(Some(c + d)), d >= 0);
        prop_assert!(Cutoff(c).stops(None));
    }

    #[test]
    fn an_earlier_cutoff_never_stops_less(
        a in any::<i64>(), b in any::<i64>(), n in proptest::option::of(any::<i64>()),
    ) {
        let e = Cutoff(a).earliest(Cutoff(b));
        prop_assert_eq!(e.stops(n), Cutoff(a).stops(n) || Cutoff(b).stops(n));
        prop_assert_eq!(e.stops(n), Cutoff(b).earliest(Cutoff(a)).stops(n));
        prop_assert_eq!(e.stops(n), Cutoff(a).earliest(Cutoff(a)).stops(n) || Cutoff(b).stops(n));
    }
}

/// The set of dead keys keeps, per key, the earliest cutoff noted: only the
/// first note of a key is "first", a later or earlier one changes nothing
/// but the cutoff it leaves, and another key is untouched.
#[test]
fn dead_keys_keep_the_earliest_cutoff_per_key() {
    use cyphr::revoke::DeadKeys;
    let a = coz::Thumbprint::from_bytes(vec![1; 32]);
    let b = coz::Thumbprint::from_bytes(vec![2; 32]);
    let mut dead = DeadKeys::default();
    assert_eq!(dead.cutoff(&a), None);
    assert!(!dead.stops(&a, None));

    assert!(dead.note(&a, Cutoff(100)));
    assert!(!dead.note(&a, Cutoff(50)), "a second note is not first");
    assert!(!dead.note(&a, Cutoff(200)));
    assert_eq!(dead.cutoff(&a), Some(Cutoff(50)));
    assert!(dead.stops(&a, Some(50)) && !dead.stops(&a, Some(49)));
    assert!(!dead.stops(&b, Some(1_000)), "another key is not stopped");
}

fn pool() -> test_fixtures::Pool {
    test_fixtures::Pool::load_default()
}

/// A principal whose genesis commit at `T` holds `key_a`.
async fn principal(pool: &test_fixtures::Pool) -> (Principal, coz::Thumbprint) {
    let golden = Kp::of(pool, "golden");
    let key_a = Kp::of(pool, "key_a");
    let mut p = Principal::implicit(golden.key()).await.expect("open");
    p.commit_genesis(&golden.signer(), &[key_a.key()], T, "cyphr.me")
        .await
        .expect("genesis commit");
    (p, key_a.tmb.clone())
}

#[tokio::test]
async fn authorize_agrees_with_cutoff_across_the_boundary() {
    let pool = pool();
    for c in (T - 3)..=(T + 6) {
        let (mut p, tmb) = principal(&pool).await;
        p.note_naked_revoke(&tmb, c);
        for now in T..=(T + 8) {
            let verdict = p.authorize(&tmb, now);
            if Cutoff(c).stops(Some(now)) {
                assert!(
                    matches!(verdict, Err(Error::KeyRevoked)),
                    "cutoff {c}, now {now}: want KeyRevoked, got {verdict:?}"
                );
            } else {
                assert!(verdict.is_ok(), "cutoff {c}, now {now}: {verdict:?}");
            }
        }
    }
}

#[tokio::test]
async fn the_earliest_of_two_revokes_stands_in_either_order() {
    let pool = pool();
    for (c1, c2) in [(T + 2, T + 5), (T + 5, T + 2), (T + 3, T + 3)] {
        let (mut p, tmb) = principal(&pool).await;
        p.note_naked_revoke(&tmb, c1);
        p.note_naked_revoke(&tmb, c2);
        let stand = Cutoff(c1).earliest(Cutoff(c2));
        for now in T..=(T + 8) {
            assert_eq!(
                p.authorize(&tmb, now).is_err(),
                stand.stops(Some(now)),
                "revokes {c1} then {c2}, now {now}"
            );
        }
    }
}
