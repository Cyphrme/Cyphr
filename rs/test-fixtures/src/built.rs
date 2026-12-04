//! Find a workspace binary that `cargo test` already built.
//!
//! `cargo build -p cyphr-server` from inside a test unifies features
//! differently from the `cargo test` that is running it (the dev-dependency
//! features of every member are on in one, off in the other), so it rebuilds
//! the server's whole dependency graph, a minute spent inside the first
//! test. The binary the test run already built sits beside the test's own
//! profile directory; this finds it. It is used only when both hold: it
//! lies under `<workspace>/target` (canonical paths), so a binary in any
//! other target directory, a shared `CARGO_TARGET_DIR` among them, is never
//! taken, since nothing in a binary says which tree built it; and no
//! `Cargo.toml`, `Cargo.lock` or member `src` of the workspace is newer
//! than it.
//!
//! It does not see anything that is not a workspace file: `.cargo/config`,
//! `RUSTFLAGS`, a toolchain change, or a binary built earlier with different
//! `--features`. After any of those, build first (`cargo build`, or the
//! `cargo test --workspace` that precedes the run) or set `CYPHR_SERVER_BIN`.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// The binary `name` in the profile directory the running test executable
/// lives under, if it is under `<workspace>/target` and at
/// least as new as every source under `workspace` (`Cargo.toml`,
/// `Cargo.lock` and each member's `src`). `None` means build it: no such
/// binary, a foreign target directory, or anything unreadable.
#[must_use]
pub fn built(name: &str, workspace: &Path) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let bin = exe
        .ancestors()
        .skip(1)
        .take(6)
        .map(|dir| dir.join(name))
        .find(|p| p.is_file())?;
    if !std::fs::canonicalize(&bin)
        .ok()?
        .starts_with(std::fs::canonicalize(workspace.join("target")).ok()?)
    {
        return None;
    }
    let built_at = std::fs::metadata(&bin).ok()?.modified().ok()?;
    let mut newest = SystemTime::UNIX_EPOCH;
    for file in ["Cargo.toml", "Cargo.lock"] {
        newest = newest.max(
            std::fs::metadata(workspace.join(file))
                .ok()?
                .modified()
                .ok()?,
        );
    }
    for member in std::fs::read_dir(workspace).ok()? {
        let member = member.ok()?.path();
        if member.join("Cargo.toml").is_file() {
            newest = newest.max(newest_under(&member)?);
        }
    }
    (newest <= built_at).then_some(bin)
}

/// The newest modification time of `dir`'s `Cargo.toml` and everything
/// under its `src`.
fn newest_under(dir: &Path) -> Option<SystemTime> {
    fn walk(dir: &Path, newest: &mut SystemTime) -> Option<()> {
        for entry in std::fs::read_dir(dir).ok()? {
            let entry = entry.ok()?;
            let meta = entry.metadata().ok()?;
            if meta.is_dir() {
                walk(&entry.path(), newest)?;
            } else {
                *newest = (*newest).max(meta.modified().ok()?);
            }
        }
        Some(())
    }
    let mut newest = std::fs::metadata(dir.join("Cargo.toml"))
        .ok()?
        .modified()
        .ok()?;
    let src = dir.join("src");
    if src.is_dir() {
        walk(&src, &mut newest)?;
    }
    Some(newest)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A binary found beside the running test, but outside the workspace's
    /// own `target`, is refused though the workspace's sources are older than
    /// it. Red if the target-directory check is dropped.
    #[test]
    fn a_binary_outside_the_workspace_target_is_refused() {
        let exe = std::env::current_exe().expect("test exe");
        let name = exe.file_name().expect("exe name").to_owned();
        let workspace = std::env::temp_dir().join(format!("built-refusal-{}", std::process::id()));
        std::fs::create_dir_all(workspace.join("target")).expect("workspace");
        for file in ["Cargo.toml", "Cargo.lock"] {
            let f = std::fs::File::create(workspace.join(file)).expect("file");
            f.set_modified(SystemTime::UNIX_EPOCH).expect("age it");
        }
        let found = built(&name.to_string_lossy(), &workspace);
        std::fs::remove_dir_all(&workspace).expect("clean up");
        assert_eq!(found, None);
    }
}
