//! Find a workspace binary that `cargo test` already built.
//!
//! `cargo build -p cyphr-server` from inside a test unifies features
//! differently from the `cargo test` that is running it (the dev-dependency
//! features of every member are on in one, off in the other), so it rebuilds
//! the server's whole dependency graph, a minute spent inside the first
//! test. The binary the test run already built sits beside the test's own
//! profile directory; this finds it. It is used only when all of these
//! hold: it lies under this workspace's own target directory
//! (`CARGO_TARGET_DIR` when set, else `<workspace>/target`), so a binary
//! another tree or commit left in a shared target directory is never taken;
//! and no `Cargo.toml`, `Cargo.lock` or member `src` of the workspace is
//! newer than it.
//!
//! It does not see anything that is not a workspace file: `.cargo/config`,
//! `RUSTFLAGS`, a toolchain change, or a binary built earlier with different
//! `--features`. After any of those, build first (`cargo build`, or the
//! `cargo test --workspace` that precedes the run) or set `CYPHR_SERVER_BIN`.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// The binary `name` in the profile directory the running test executable
/// lives under, if it is under the workspace's own target directory and at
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
    let target = match std::env::var_os("CARGO_TARGET_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => workspace.join("target"),
    };
    if !std::fs::canonicalize(&bin)
        .ok()?
        .starts_with(std::fs::canonicalize(target).ok()?)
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
