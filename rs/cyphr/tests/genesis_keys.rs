//! Genesis-key validation.
//!
//! - `genesis_*`: the genesis key is validated: a pre-revoked key is refused with `KeyRevoked`, the
//!   refusal `key/create` gives a revoked tmb (SPEC be0663f 7.7: every key, the first included,
//!   needs a `key/create`; 6.4: a revoked key is never trusted again). Every further key enters by
//!   `key/create`, whose duplicate refusal the golden `duplicate_key_fails` vector pins.

use cyphr::Principal;
use test_fixtures::kit::Kp;

const T: i64 = 1_700_000_000;

// ============================================================================
// Harness
// ============================================================================

// ============================================================================
// Genesis: the genesis key is validated
// ============================================================================

/// Claim: a pre-revoked genesis key is refused with `KeyRevoked`, the
/// refusal `key/create` gives a revoked tmb (SPEC be0663f 7.7 and 6.4).
/// Turns red if genesis accepts it or refuses with another error. Not
/// end-to-end: no scenario reaches the constructor's check more cheaply.
#[tokio::test]
async fn genesis_refuses_pre_revoked_key() {
    let g = Kp::pool("golden");
    let revoked = g
        .key()
        .with_revocation(cyphr::key::Revocation { rvk: T, by: None });
    let r = Principal::implicit(revoked).await.map(|_| ());
    assert!(
        matches!(r, Err(cyphr::Error::KeyRevoked)),
        "genesis of a pre-revoked key: expected Err(KeyRevoked), got {r:?}"
    );
}
