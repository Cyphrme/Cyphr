//! The engine's boundaries with callers: an id nothing is stored under.

use crate::common::*;

/// Backs the empty-history case: an id with no indexed commits loads as the
/// genesis-only principal rather than failing.
#[tokio::test]
async fn load_principal_unknown_returns_genesis() {
    let rig = Rig::new(1).await;
    let engine = rig.engine();

    let principal = engine
        .load_principal(&rig.id, rig.genesis.clone())
        .await
        .expect("load should succeed with no commits");

    assert_eq!(principal.active_key_count(), 1, "should be genesis-only");
}
