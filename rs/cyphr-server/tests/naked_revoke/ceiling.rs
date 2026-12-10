//! The dead-key ceiling holds on every entry and the death table ignores arrival order.

use std::sync::Arc;

use cyphr_server::AppState;
use cyphr_server::config::ServerConfig;
use tempfile::TempDir;
use test_fixtures::Pool;
use test_fixtures::kit::Kp;

use crate::common;
use crate::support::{AUDIENCE, RVK, bootstrap_golden_key_a, post_revoke, self_revoke_coz};

/// A keyed state over a fresh store whose death set holds at most one key.
fn state_with_ceiling_one() -> (Arc<AppState>, TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = common::write_signing_key(dir.path());
    let config = {
        let mut c = ServerConfig {
            data_dir: dir.path().join("data"),
            signing_key_path: Some(key_path),
            audience: Some(AUDIENCE.to_string()),
            ..Default::default()
        };
        c.limits.max_dead_keys = std::num::NonZeroU64::MIN;
        c
    };
    (Arc::new(common::app_state(config).expect("open")), dir)
}

/// The verified `{pay, sig, keys}` envelope for `name` self-revoking, and its
/// thumbprint, as a gossip or witness-sync caller hands them over.
fn revoke_of(pool: &Pool, name: &str) -> (coz::Thumbprint, serde_json::Value) {
    let body = self_revoke_coz(pool, name, serde_json::json!(RVK));
    let tmb = Kp::of(pool, name).tmb;
    (tmb, body)
}

// ========================================================================
// One rule for a key's death
// ========================================================================
/// The ways a verified revoke reaches the engine: `/revoke`, the server's
/// own recorder (gossip and witness sync), and the engine method a
/// verifier's pull writes through.
#[derive(Clone, Copy, Debug)]
enum Entry {
    Post,
    Server,
    Engine,
}

const ENTRIES: [Entry; 3] = [Entry::Post, Entry::Server, Entry::Engine];

/// Offer the revoke of `name` through `entry`; `Err` is a refusal.
async fn offer(
    state: &Arc<AppState>,
    pool: &Pool,
    entry: Entry,
    name: &str,
    cutoff: i64,
) -> Result<(), String> {
    let (tmb, body) = revoke_of(pool, name);
    match entry {
        Entry::Post => {
            let (status, json) = post_revoke(state, body).await;
            if status.is_success() {
                Ok(())
            } else {
                Err(format!("{status}: {json}"))
            }
        },
        Entry::Server => {
            let bytes = serde_json::to_vec(&body).expect("envelope serializes");
            cyphr_server::revoke::record_revoke(state, &tmb, &bytes)
                .await
                .map_err(|e| e.to_string())
        },
        Entry::Engine => {
            let bytes = serde_json::to_vec(&body).expect("envelope serializes");
            state
                .engine
                .note_revoke(&tmb, &bytes, cyphr::revoke::Cutoff(cutoff))
                .await
                .map_err(|e| e.to_string())
        },
    }
}

/// The ceiling refuses an unheld key's revoke past `max_dead_keys` on every
/// entry, and still records a held key's. Turns red if any entry writes a
/// death without asking the engine's ceiling.
#[tokio::test]
async fn the_ceiling_refuses_past_max_dead_keys_on_every_entry() {
    let pool = test_fixtures::Pool::load_default();
    for entry in ENTRIES {
        let (state, _dir) = state_with_ceiling_one();
        bootstrap_golden_key_a(&state, &pool).await;
        offer(&state, &pool, entry, "alice", RVK)
            .await
            .unwrap_or_else(|e| panic!("{entry:?}: an unheld key fills the set: {e}"));
        let refused = offer(&state, &pool, entry, "bob", RVK).await;
        assert!(
            refused.is_err(),
            "{entry:?}: an unheld key past the ceiling was recorded"
        );
        let bob = pool
            .get("bob")
            .expect("bob")
            .compute_tmb_b64()
            .expect("tmb");
        assert!(
            !state.engine.is_revoked(&bob).await.expect("verdict"),
            "{entry:?}: a refused revoke reached the death table"
        );
        offer(&state, &pool, entry, "key_a", RVK)
            .await
            .unwrap_or_else(|e| panic!("{entry:?}: a held key is recorded past it: {e}"));
    }
}

/// Offering one key's revoke at several cutoffs in any order leaves the same
/// death table: the earliest cutoff and its record. Turns red if the answer
/// depends on which was offered first.
#[tokio::test]
async fn the_death_table_does_not_depend_on_order() {
    use cyphr::revoke::Cutoff;
    use cyphr_storage::blob::MemoryBlobStore;
    use cyphr_storage::engine::StorageEngine;
    use cyphr_storage::index::MemoryIndexer;

    let pool = test_fixtures::Pool::load_default();
    let (tmb, body) = revoke_of(&pool, "alice");
    let bytes = serde_json::to_vec(&body).expect("envelope serializes");
    let cutoffs = [300_i64, 100, 200];
    let orders: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let mut tables = Vec::new();
    for order in orders {
        let engine = StorageEngine::new(MemoryBlobStore::new(), MemoryIndexer::new());
        for i in order {
            engine
                .note_revoke(&tmb, &bytes, Cutoff(cutoffs[i]))
                .await
                .expect("a Coz-valid revoke is recorded");
        }
        tables.push((
            engine.cutoff_of(&tmb).await.expect("cutoff"),
            engine.revoke_of(&tmb).await.expect("record"),
        ));
    }
    assert_eq!(tables[0].0, Some(Cutoff(100)), "the earliest cutoff stands");
    assert!(
        tables.iter().all(|t| *t == tables[0]),
        "the order changed the table: {tables:?}"
    );
}
