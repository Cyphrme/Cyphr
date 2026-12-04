//! Helpers for the offline-operator suites: a keyless data directory, pushes
//! through the real router, and the real binary.

use std::path::{Path, PathBuf};
use std::process::Output;

use axum::http::StatusCode;
use cyphr_server::build_router;
use cyphr_server::config::ServerConfig;

use super::{
    build_genesis_push_body, build_genesis_push_body_with, build_second_commit_push_body,
    genesis_push_id, golden_principal_id, load_pool, post_json,
};

pub fn config_at(data: &Path) -> ServerConfig {
    ServerConfig {
        data_dir: data.to_path_buf(),
        ..Default::default()
    }
}

/// Open the store at `data` and POST each body to `/push`; the store is
/// closed again on return so the binary can open it.
pub async fn push_all(data: &Path, bodies: Vec<String>) {
    let state = std::sync::Arc::new(super::app_state(config_at(data)).expect("open store"));
    let app = build_router(state);
    for body in bodies {
        let (status, resp) = post_json(app.clone(), "/push", body).await;
        assert_eq!(status, StatusCode::CREATED, "{resp:?}");
    }
}

/// The standard principal's id and its two push bodies.
pub async fn golden_chain() -> (cyphr::PrincipalGenesis, String, String) {
    let pool = load_pool();
    let pr = golden_principal_id(&pool).await;
    let first = build_genesis_push_body(&pool, &pr, 1_700_000_000).await;
    let second = build_second_commit_push_body(&pool, &pr, 1_700_000_000, 1_700_000_100).await;
    (pr, first, second)
}

/// A second principal's id and its genesis push body.
pub async fn alice_chain() -> (cyphr::PrincipalGenesis, String) {
    let pool = load_pool();
    let id = genesis_push_id(&pool, "alice", "bob").await;
    let body = build_genesis_push_body_with(&pool, "alice", "bob", &id, 1_700_000_000).await;
    (id, body)
}

/// Run `cyphr-server <args>` on `data` and return its output.
pub fn server(data: &Path, args: &[&str], tail: &[&str]) -> Output {
    // An empty file: the flags and defaults decide, whatever the working
    // directory holds (a named config file must exist).
    let none: PathBuf = data.join("no-server.toml");
    std::fs::create_dir_all(data).expect("data dir");
    std::fs::write(&none, format!("[limits]\n{}\n", super::ROOMY_STORAGE)).expect("empty config");
    std::process::Command::new(env!("CARGO_BIN_EXE_cyphr-server"))
        .arg("--config")
        .arg(none)
        .args(args)
        .arg("--data-dir")
        .arg(data)
        .args(tail)
        .output()
        .expect("spawn cyphr-server")
}

/// Run `cyphr-server init` for the key at `key` on the store at `data`
/// unless the store already holds the server's principal (the key is held,
/// or was rotated out of its chain): a server is initialised once, and a
/// test that boots the same store again must not initialise it twice.
pub fn ensure_server_init(data: &Path, key: &Path) {
    let out = server(
        data,
        &["init"],
        &["--signing-key-path", key.to_str().expect("utf8")],
    );
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success()
            || said.contains("already holds")
            || said.contains("not an active key"),
        "init: {said}"
    );
}

/// `(commit_count, pr)` of every principal in the store at `data`.
pub async fn tips(data: &Path) -> Vec<(cyphr::PrincipalGenesis, u64, String)> {
    let state = super::app_state(config_at(data)).expect("open store");
    state
        .engine
        .rebuild_index_from_manifests()
        .await
        .expect("heal");
    let mut out: Vec<_> = cyphr_storage::index::conformance::all_principals(state.engine.indexer())
        .await
        .expect("list")
        .into_iter()
        .map(|p| (p.principal_id, p.commit_count, p.pr))
        .collect();
    out.sort();
    out
}

/// Submit every chain of an [`export`] directory to `state`; returns the
/// principal ids read.
pub async fn import(
    state: &cyphr_server::AppState,
    dir: &std::path::Path,
) -> Result<Vec<cyphr::PrincipalGenesis>, String> {
    let mut read = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| format!("reading {}: {e}", dir.display()))? {
        let path = entry
            .map_err(|e| format!("reading {}: {e}", dir.display()))?
            .path();
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        let mut lines = text.lines();
        let header: serde_json::Value = serde_json::from_str(lines.next().unwrap_or_default())
            .map_err(|e| format!("parsing an export header: {e}"))?;
        let id: cyphr::PrincipalGenesis = header["principal"]
            .as_str()
            .ok_or_else(|| format!("{}: no principal in the header", path.display()))?
            .parse()
            .map_err(|e| format!("{}: the header's principal: {e}", path.display()))?;
        for line in lines {
            let bundle = cyphr_storage::CommitEntry::from_json(line)
                .map_err(|e| format!("parsing a bundle line: {e}"))?
                .bundle()
                .map_err(|e| format!("rebuilding a bundle: {e}"))?;
            state
                .engine
                .submit_commit(&id, None, &bundle)
                .await
                .map_err(|e| format!("importing a bundle: {e}"))?;
        }
        read.push(id);
    }
    Ok(read)
}

/// Run `cyphr-server <args>` under `strace` for the syscalls in `events`
/// (comma separated), with file descriptors decoded to paths (`-y`), and
/// return its output and the trace, one entry per line.
#[cfg(target_os = "linux")]
pub fn traced(data: &Path, args: &[&str], tail: &[&str], events: &str) -> (Output, Vec<String>) {
    std::fs::create_dir_all(data).expect("data dir");
    let none: PathBuf = data.join("no-server.toml");
    std::fs::write(&none, format!("[limits]\n{}\n", super::ROOMY_STORAGE)).expect("empty config");
    let trace = data
        .parent()
        .unwrap_or(data)
        .join(format!("trace-{}.txt", args.join("-")));
    let out = std::process::Command::new("strace")
        .args(["-f", "-y", "-s", "96", "-e"])
        .arg(format!("trace={events}"))
        .arg("-o")
        .arg(&trace)
        .arg(env!("CARGO_BIN_EXE_cyphr-server"))
        .arg("--config")
        .arg(none)
        .args(args)
        .arg("--data-dir")
        .arg(data)
        .args(tail)
        .output()
        .expect("running strace: these tests need it on PATH (nix-shell provides it)");
    let lines = std::fs::read_to_string(&trace)
        .expect("trace")
        .lines()
        // Drop the leading pid `-f` adds.
        .map(|l| l.split_once(' ').map_or(l, |(_, rest)| rest).to_owned())
        .collect();
    (out, lines)
}

/// The path a `-y` trace line decodes its first file descriptor to:
/// `fsync(5</a/b>)` gives `/a/b`.
pub fn fd_path(call: &str) -> Option<&str> {
    call.split_once('<')?.1.split_once('>').map(|(p, _)| p)
}

/// Every regular file under `root`, relative to it.
pub fn files_under(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_owned()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if let Ok(rel) = path.strip_prefix(root) {
                out.push(rel.to_string_lossy().into_owned());
            }
        }
    }
    out.sort();
    out
}
