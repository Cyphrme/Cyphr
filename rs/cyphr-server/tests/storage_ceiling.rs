//! The operator's storage ceiling (`[limits] max_stored_bytes`): a write
//! that would pass it is refused `507` with nothing stored, and the bytes
//! the engine counts are the bytes a fresh engine finds on disk.

use std::sync::Arc;

use axum::http::StatusCode;
use cyphr_server::config::ServerConfig;
use cyphr_server::{AppState, build_app_router};
use cyphr_storage::engine::{EngineError, FreeSpace, FreeSpaceSource};

mod common;

use common::{build_genesis_push_body, golden_principal_id, load_pool, post_json};

const NOW: i64 = 1_700_000_000;

fn state_over(dir: &std::path::Path, ceiling: Option<u64>) -> Arc<AppState> {
    let mut config = ServerConfig {
        data_dir: dir.join("data"),
        ..Default::default()
    };
    config.limits.max_stored_bytes = ceiling.and_then(std::num::NonZeroU64::new);
    Arc::new(common::app_state(config).expect("state"))
}

/// Claim: over a ceiling a push is refused 507 and adds nothing; with no
/// ceiling the same push is accepted, and the count the engine kept equals
/// what a fresh engine over the same directory counts after its rebuild
/// scan. Turns red if the ceiling is not enforced, a refusal leaves bytes
/// behind, or the live count drifts from the stored bytes.
/// End-to-end scenario: yes (the real router and a reopened store).
#[tokio::test]
async fn a_write_over_the_ceiling_is_refused_and_the_count_matches_the_disk() {
    let pool = load_pool();
    let pid = golden_principal_id(&pool).await;
    let body = build_genesis_push_body(&pool, &pid, NOW).await;

    let dir = tempfile::tempdir().expect("tempdir");
    let tight = state_over(&dir.path().join("tight"), Some(1));
    let app = build_app_router(tight.clone()).expect("router");
    let (status, json) = post_json(app, "/push", body.clone()).await;
    assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE, "{json:?}");
    assert_eq!(tight.engine.stored_bytes(), 0, "a refusal stores nothing");

    let open = state_over(&dir.path().join("open"), None);
    let app = build_app_router(open.clone()).expect("router");
    let (status, json) = post_json(app, "/push", body).await;
    assert_eq!(status, StatusCode::CREATED, "{json:?}");
    let live = open.engine.stored_bytes();
    assert!(live > 0);
    drop(open);

    let reopened = state_over(&dir.path().join("open"), None);
    reopened
        .engine
        .rebuild_index_from_manifests()
        .await
        .expect("rebuild");
    assert_eq!(reopened.engine.stored_bytes(), live);
}

/// A filesystem reporting a fixed free figure out of a fixed total.
struct Disk {
    free: u64,
}

const TOTAL: u64 = 1_000_000_000;

impl FreeSpaceSource for Disk {
    fn read(&self) -> Result<FreeSpace, EngineError> {
        Ok(FreeSpace {
            total: TOTAL,
            free: self.free,
        })
    }
}

/// Missing API: `AppState::new_with_free_space(config, source)`, `new`
/// with the engine's free-space source replaced (what `new` builds from
/// the real data-directory filesystem).
fn state_on_disk(dir: &std::path::Path, ceiling: Option<u64>, free: u64) -> Arc<AppState> {
    let mut config = ServerConfig {
        data_dir: dir.join("data"),
        ..Default::default()
    };
    config.limits.max_stored_bytes = ceiling.and_then(std::num::NonZeroU64::new);
    Arc::new(AppState::new_with_free_space(config, Arc::new(Disk { free })).expect("state"))
}

/// Claim: a server on default config refuses a push that would leave
/// under 10% of the filesystem free, `507` with nothing stored, and takes
/// the same push with room to spare. Turns red while the server default
/// sets no ceiling.
/// End-to-end scenario: yes (the real router).
#[tokio::test]
async fn a_default_server_refuses_a_push_into_less_than_ten_percent_free() {
    let pool = load_pool();
    let pid = golden_principal_id(&pool).await;
    let body = build_genesis_push_body(&pool, &pid, NOW).await;
    let dir = tempfile::tempdir().expect("tempdir");

    let low = state_on_disk(&dir.path().join("low"), None, TOTAL / 20);
    let app = build_app_router(low.clone()).expect("router");
    let (status, json) = post_json(app, "/push", body.clone()).await;
    assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE, "{json:?}");
    assert_eq!(json["payload"]["kind"], "free_space_floor", "{json:?}");
    assert_eq!(low.engine.stored_bytes(), 0, "a refusal stores nothing");

    let roomy = state_on_disk(&dir.path().join("roomy"), None, TOTAL / 2);
    let app = build_app_router(roomy).expect("router");
    let (status, json) = post_json(app, "/push", body).await;
    assert_eq!(status, StatusCode::CREATED, "{json:?}");
}

/// Claim: an explicit `max_stored_bytes` overrides the default: a
/// generous figure accepts on a nearly full disk. Turns red if the floor
/// outranks the operator's figure.
#[tokio::test]
async fn an_explicit_max_stored_bytes_overrides_the_free_space_floor() {
    let pool = load_pool();
    let pid = golden_principal_id(&pool).await;
    let body = build_genesis_push_body(&pool, &pid, NOW).await;
    let dir = tempfile::tempdir().expect("tempdir");

    let state = state_on_disk(dir.path(), Some(50_000_000), 0);
    let app = build_app_router(state).expect("router");
    let (status, json) = post_json(app, "/push", body).await;
    assert_eq!(status, StatusCode::CREATED, "{json:?}");
}

/// Claim: `AppState::new` (the real filesystem) wires the default floor:
/// 10% free, re-read every 64 writes. Missing API:
/// `StorageEngine::free_space_floor() -> Option<(f64, u32)>`. Turns red
/// while the default leaves the engine with no floor, or another figure.
#[test]
fn the_default_server_holds_the_default_floor() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = ServerConfig {
        data_dir: dir.path().join("data"),
        ..Default::default()
    };
    let state = AppState::new(config).expect("state");
    assert_eq!(state.engine.free_space_floor(), Some((0.10, 64)));
}

/// Claim: the free-space re-read interval an operator sets under `[limits]`
/// is the one the engine runs on; it is not the engine's default. Turns red
/// if the server builds its floor from the default interval, or the key
/// does not reach the config.
#[test]
fn the_configured_recheck_interval_reaches_the_engine() {
    use figment::Figment;
    use figment::providers::{Format, Serialized, Toml};

    let dir = tempfile::tempdir().expect("tempdir");
    let mut config: ServerConfig = Figment::new()
        .merge(Serialized::defaults(ServerConfig::default()))
        .merge(Toml::string("[limits]\nfree_space_recheck_writes = 7\n"))
        .extract()
        .expect("config");
    config.data_dir = dir.path().join("data");
    let state = AppState::new(config).expect("state");
    assert_eq!(state.engine.free_space_floor(), Some((0.10, 7)));
}
