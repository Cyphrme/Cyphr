//! Source gates of node S: no `unwrap_or_default()` hides a missing digest
//! in the indexers, no `first().cloned().unwrap_or_default()` remains in
//! the engine, and no function under `engine/` is longer than the gate's limit.
//!
//! Red at eefca3e8: the first two find the 12 and 9 sites REWEIGH 6
//! names; the third finds `submit_commit_with` and `rebuild_pass_on`,
//! each several hundred lines. Widened to every file under `engine/`, it
//! was red at bfba830a on `submit_resync` (254 lines) and `retain_pair`
//! (139) alone.
//!
//! `MAX_FN_LINES` is a placeholder. The frame names no number ("the
//! length the lead-maintainer's gate sets"); the lead-maintainer sets it
//! here before the gate is final. It is well below the two functions D11
//! splits, so the red result does not depend on the choice.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The longest a function of the two engine files may be, in lines from
/// its `fn` to its closing brace.
const MAX_FN_LINES: usize = 120;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the crate is two levels below the repository root")
        .to_path_buf()
}

/// The lines `git grep -n -F pattern` finds under `paths` (repository
/// relative); an empty result is no match.
fn git_grep(pattern: &str, paths: &[&str]) -> Vec<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root())
        .args(["grep", "-n", "-F", pattern, "--"])
        .args(paths)
        .output()
        .expect("git runs");
    match out.status.code() {
        Some(0) => String::from_utf8(out.stdout)
            .expect("utf-8")
            .lines()
            .map(str::to_owned)
            .collect(),
        Some(1) => Vec::new(),
        _ => panic!("git grep failed: {}", String::from_utf8_lossy(&out.stderr)),
    }
}

#[test]
fn no_unwrap_or_default_in_the_indexers() {
    let hits = git_grep(
        "unwrap_or_default()",
        &["rs/cyphr-storage/src/index", "rs/cyphr-index-fjall/src"],
    );
    assert!(
        hits.is_empty(),
        "{} site(s):\n{}",
        hits.len(),
        hits.join("\n")
    );
}

#[test]
fn no_first_cloned_unwrap_or_default_in_the_engine() {
    let hits = git_grep(
        "first().cloned().unwrap_or_default()",
        &["rs/cyphr-storage/src/engine"],
    );
    assert!(
        hits.is_empty(),
        "{} site(s):\n{}",
        hits.len(),
        hits.join("\n")
    );
}

#[test]
fn no_engine_function_is_longer_than_the_limit() {
    let engine = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/engine");
    let files = engine_sources(&engine);
    assert!(
        files.len() > 2,
        "the walk found {} file(s) under {}",
        files.len(),
        engine.display()
    );
    let mut long = Vec::new();
    for path in files {
        let file = path.strip_prefix(&engine).expect("under engine/").display();
        let src = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
        for f in functions(&src) {
            if f.lines > MAX_FN_LINES {
                long.push(format!("{file}:{} {} is {} lines", f.line, f.name, f.lines));
            }
        }
    }
    assert!(
        long.is_empty(),
        "functions over {MAX_FN_LINES} lines:\n{}",
        long.join("\n")
    );
}

/// Every `.rs` file under `dir`, in path order, so a file added to the
/// engine is measured without a list to keep.
fn engine_sources(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).unwrap_or_else(|e| panic!("{}: {e}", d.display())) {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|x| x == "rs") {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

#[derive(Debug, PartialEq, Eq)]
struct Function {
    name: String,
    /// 1-based line of the `fn` keyword.
    line: usize,
    /// Lines from the `fn` to the closing brace of its body.
    lines: usize,
}

/// The functions with a body in `src`, nested ones included. Comments,
/// string and char literals (raw strings too) are skipped, so a brace
/// inside one does not count; lifetimes are told from char literals.
fn functions(src: &str) -> Vec<Function> {
    let b: Vec<char> = src.chars().collect();
    let (mut i, mut line) = (0usize, 1usize);
    // (name, line of `fn`, brace depth of its body once opened)
    let mut open: Vec<(String, usize, usize)> = Vec::new();
    // A signature read but its body not yet opened.
    let mut pending: Option<(String, usize, usize)> = None;
    let mut depth = 0usize;
    let mut out = Vec::new();
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    while i < b.len() {
        let c = b[i];
        match c {
            '\n' => {
                line += 1;
                i += 1;
            },
            '/' if b.get(i + 1) == Some(&'/') => {
                while i < b.len() && b[i] != '\n' {
                    i += 1;
                }
            },
            '/' if b.get(i + 1) == Some(&'*') => {
                let mut nest = 0;
                while i < b.len() {
                    if b[i] == '/' && b.get(i + 1) == Some(&'*') {
                        nest += 1;
                        i += 2;
                    } else if b[i] == '*' && b.get(i + 1) == Some(&'/') {
                        nest -= 1;
                        i += 2;
                        if nest == 0 {
                            break;
                        }
                    } else {
                        if b[i] == '\n' {
                            line += 1;
                        }
                        i += 1;
                    }
                }
            },
            'r' if matches!(b.get(i + 1), Some('"' | '#')) && (i == 0 || !ident(b[i - 1])) && {
                let mut j = i + 1;
                while b.get(j) == Some(&'#') {
                    j += 1;
                }
                b.get(j) == Some(&'"')
            } =>
            {
                let mut hashes = 0;
                i += 1;
                while b[i] == '#' {
                    hashes += 1;
                    i += 1;
                }
                i += 1;
                loop {
                    if b[i] == '\n' {
                        line += 1;
                    }
                    if b[i] == '"' && (0..hashes).all(|k| b.get(i + 1 + k) == Some(&'#')) {
                        i += 1 + hashes;
                        break;
                    }
                    i += 1;
                }
            },
            '"' => {
                i += 1;
                while b[i] != '"' {
                    if b[i] == '\\' {
                        i += 1;
                    }
                    if b[i] == '\n' {
                        line += 1;
                    }
                    i += 1;
                }
                i += 1;
            },
            '\'' => {
                // A char literal closes within a few chars; a lifetime does not.
                let close = if b.get(i + 1) == Some(&'\\') {
                    (i + 2..i + 12).find(|&k| b.get(k) == Some(&'\''))
                } else if b.get(i + 2) == Some(&'\'') {
                    Some(i + 2)
                } else {
                    None
                };
                i = close.map_or(i + 1, |k| k + 1);
            },
            '{' => {
                depth += 1;
                if let Some((name, at, _)) = pending.take() {
                    open.push((name, at, depth));
                }
                i += 1;
            },
            '}' => {
                if open.last().is_some_and(|(_, _, d)| *d == depth) {
                    let (name, at, _) = open.pop().expect("checked");
                    out.push(Function {
                        name,
                        line: at,
                        lines: line - at + 1,
                    });
                }
                depth = depth.saturating_sub(1);
                i += 1;
            },
            ';' => {
                // A signature with no body (a trait method).
                pending = None;
                i += 1;
            },
            'f' if b.get(i + 1) == Some(&'n')
                && b.get(i + 2) == Some(&' ')
                && (i == 0 || !ident(b[i - 1])) =>
            {
                let start = i + 3;
                let mut end = start;
                while end < b.len() && ident(b[end]) {
                    end += 1;
                }
                if end > start {
                    pending = Some((b[start..end].iter().collect(), line, 0));
                }
                i = end;
            },
            _ => i += 1,
        }
    }
    out
}

/// The scanner itself: bodies, nesting, trait methods without a body, and
/// braces that live in strings, raw strings, comments and char literals.
#[test]
fn the_scanner_measures_what_it_should() {
    let src =
        "fn a() {\n    let s = \"}{\";\n    let c = '}';\n    let r = r#\"}\"#;\n    // }\n    \
         let l: &'static str = \"x\";\n}\n\ntrait T {\n    fn m(&self);\n}\n\nfn b() {\n    fn \
         inner() {\n    }\n}\n";
    let got = functions(src);
    let at = |n: &str| got.iter().find(|f| f.name == n).map(|f| (f.line, f.lines));
    assert_eq!(at("a"), Some((1, 7)));
    assert_eq!(at("b"), Some((13, 4)));
    assert_eq!(at("inner"), Some((14, 2)));
    assert_eq!(at("m"), None);
}
