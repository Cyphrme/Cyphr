//! Per-key metadata: `first_seen` is the `now` of the coz that added the key
//! and is never caller-supplied, and `last_used` is the latest `now` of a
//! coz the key signed, whether it signed a commit or a data action. The
//! golden vectors compare roots and counts, not per-key metadata.

mod inclusion_support;

use inclusion_support::{Spec, T, add_key, hold_action, kp, world};

fn spec() -> Spec {
    Spec {
        keys: 1,
        kt_nonces: 0,
        at_nonces: 0,
        pr_nonces: 0,
        data: false,
    }
}

/// A key's `first_seen` is its adding coz's `now`, whatever the caller put
/// on the `Key` handed in. Turns red if the handed-in value is kept.
#[tokio::test]
async fn key_add_sets_first_seen_from_tx_now() {
    let mut w = world(spec()).await;
    let new = kp(coz::Alg::ES256);
    add_key(&mut w.p, &w.ks[0], &new, 0, T + 10).await;
    assert_eq!(w.p.get_key(&new.tmb).expect("added").first_seen(), T + 10);
}

/// The signer's `last_used` follows the latest coz it signed: the genesis
/// commit is the genesis key's first use, a later commit moves it, and a
/// data action moves it again.
#[tokio::test]
async fn last_used_follows_the_signers_latest_coz() {
    let mut w = world(spec()).await;
    let tmb = w.ks[0].tmb.clone();
    assert_eq!(w.p.get_key(&tmb).expect("genesis key").last_used(), Some(T));

    let new = kp(coz::Alg::ES256);
    add_key(&mut w.p, &w.ks[0], &new, 0, T + 10).await;
    assert_eq!(w.p.get_key(&tmb).expect("key").last_used(), Some(T + 10));

    hold_action(&mut w, T + 20, "hello").await;
    assert_eq!(w.p.get_key(&tmb).expect("key").last_used(), Some(T + 20));
}
