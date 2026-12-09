//! The conformance map's own consistency tests.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::Command;

// ============================================================================
// The map: docs/architecture/spec-conformance.md
// ============================================================================
//
// Claim: every security-path requirement of the SPEC is accounted for, every
// row names tests that exist, and a row's disposition agrees with the
// ignore-state of its tests. These are consistency tests over the map, not
// scenarios (a unit-level check is all a document can have).
/// The SPEC commit the map is written against (the spec author's `zami`
/// branch; AGENTS.md I3).
/// Built by `concat!` so a text search for ignored tests does not match this
/// file's own scanner.
const IGNORE_ATTR: &str = concat!("#[", "ignore");

const SPEC_COMMIT: &str = "be0663f";

const CORE_FILE: &str = "rs/cyphr/tests/spec_conformance.rs";

const SERVER_FILE: &str = "rs/cyphr-server/tests/spec_conformance.rs";

const DISPOSITIONS: [&str; 5] = [
    "covered",
    "red-existing",
    "red-new",
    "not-testable",
    "out-of-scope",
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("repository root")
        .to_path_buf()
}

/// The file at `rel`; a test binary split into modules beside its root
/// (`x.rs` with `x/*.rs`) reads as the root followed by its modules, so a
/// map row naming `x.rs::some_test` still finds a test that moved.
fn read_repo(rel: &str) -> String {
    let path = repo_root().join(rel);
    let mut src = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
    if path.extension().is_some_and(|e| e == "rs")
        && let Ok(dir) = std::fs::read_dir(path.with_extension(""))
    {
        let mut modules: Vec<_> = dir.flatten().map(|e| e.path()).collect();
        modules.sort();
        for m in modules
            .iter()
            .filter(|m| m.extension().is_some_and(|e| e == "rs"))
        {
            src.push('\n');
            src.push_str(&std::fs::read_to_string(m).unwrap_or_else(|e| panic!("read {m:?}: {e}")));
        }
    }
    src
}

#[derive(Debug)]
struct Row {
    line: usize,
    source: String,
    disposition: String,
    spec_text: String,
    tests: Vec<String>,
}

fn parse_map() -> (Vec<Row>, BTreeMap<String, usize>) {
    let doc = read_repo("docs/architecture/spec-conformance.md");
    let mut rows = vec![];
    let mut summary = BTreeMap::new();
    let mut cur: Option<(String, Vec<&str>)> = None;
    let mut blocks = vec![];
    for l in doc.lines() {
        if let Some(rest) = l.strip_prefix("### [") {
            if let Some(b) = cur.take() {
                blocks.push(b);
            }
            cur = Some((rest.trim_end_matches(']').to_string(), vec![]));
        } else if l.starts_with("## ") {
            if let Some(b) = cur.take() {
                blocks.push(b);
            }
        } else if let Some((_, body)) = cur.as_mut() {
            body.push(l);
        } else if let Some(cells) = l.strip_prefix("| `") {
            let mut it = cells.split('|').map(str::trim);
            if let (Some(d), Some(n)) = (it.next(), it.next())
                && let Ok(n) = n.parse::<usize>()
            {
                summary.insert(d.trim_end_matches('`').to_string(), n);
            }
        }
    }
    if let Some(b) = cur.take() {
        blocks.push(b);
    }
    for (id, body) in blocks {
        let field = |k: &str| {
            body.iter()
                .find_map(|l| l.strip_prefix(&format!("- {k}: ")))
                .unwrap_or_else(|| panic!("row {id}: missing `- {k}:`"))
                .trim()
                .to_string()
        };
        let line: usize = field("spec-line").parse().expect("spec-line is a number");
        assert_eq!(id, format!("sc-l{line}"), "row id must be sc-l<spec-line>");
        let mut tests = vec![];
        let mut in_tests = false;
        for l in &body {
            if l.starts_with("- tests:") {
                in_tests = true;
            } else if in_tests {
                match l.strip_prefix("  - `") {
                    Some(t) => tests.push(t.trim_end_matches('`').to_string()),
                    None => in_tests = false,
                }
            }
        }
        rows.push(Row {
            line,
            source: field("source"),
            disposition: field("disposition"),
            spec_text: field("spec-text"),
            tests,
        });
    }
    (rows, summary)
}

/// The extraction rule, shared by the map's prose and `map_has_one_row_*`:
/// a line is a requirement when it holds `must`, `shall` or `never`
/// (lowercase) or `MUST` / `SHALL` as a whole word.
fn is_requirement_line(l: &str) -> bool {
    l.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .any(|w| matches!(w, "must" | "shall" | "never" | "MUST" | "SHALL"))
}

/// 1-based line numbers of the in-scope requirement lines of `spec`:
/// sections 2-12 (up to `# Extended`), 15.2, 15.8, 15.9, 17.2 and 19.5.
fn spec_requirement_lines(spec: &str) -> BTreeMap<usize, String> {
    let lines: Vec<&str> = spec.lines().collect();
    let at = |prefix: &str, from: usize| {
        (from..lines.len())
            .find(|&i| lines[i].starts_with(prefix))
            .unwrap_or_else(|| panic!("SPEC has no line starting {prefix:?}"))
    };
    let s2 = at("## 2. ", 0);
    let extended = at("# Extended", s2);
    let end_of = |start: usize| at("#", start + 1);
    let mut out = BTreeMap::new();
    let mut ranges = vec![(s2, extended)];
    for heading in [
        "### 15.2 ",
        "#### 15.8 ",
        "### 15.9 ",
        "### 17.2 ",
        "### 19.5 ",
    ] {
        let start = at(heading, extended);
        ranges.push((start, end_of(start)));
    }
    for (lo, hi) in ranges {
        for (i, l) in lines.iter().enumerate().take(hi).skip(lo) {
            if is_requirement_line(l) {
                out.insert(i + 1, l.trim().to_string());
            }
        }
    }
    out
}

/// The formatter that owns the map collapses runs of spaces; compare modulo
/// whitespace runs.
fn collapse(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Backs the map's completeness. Scenario: re-extract the in-scope
/// requirement sentences from the SPEC at `SPEC_COMMIT` by the stated rule
/// and require exactly one `rule` row for each, none extra; every
/// `supplement` row's quote must sit on its line and must not already be a
/// rule line. Turns red if a requirement sentence has no row, a row has no
/// sentence, or a quote drifted from its line. The SPEC commit lives on the
/// `zami` branch, which governs; the test fails when it cannot read it.
#[test]
fn map_has_one_row_per_spec_requirement() {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root())
        .arg("show")
        .arg(format!("{SPEC_COMMIT}:SPEC.md"))
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "SPEC at {SPEC_COMMIT} is unavailable (the zami branch must be fetched): {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let spec = String::from_utf8(out.stdout).expect("SPEC is UTF-8");
    let spec_lines: Vec<&str> = spec.lines().collect();
    let expected = spec_requirement_lines(&spec);
    let (rows, _) = parse_map();

    let rule_rows: BTreeMap<usize, &Row> = rows
        .iter()
        .filter(|r| r.source == "rule")
        .map(|r| (r.line, r))
        .collect();
    let missing: Vec<_> = expected
        .keys()
        .filter(|l| !rule_rows.contains_key(l))
        .collect();
    let extra: Vec<_> = rule_rows
        .keys()
        .filter(|l| !expected.contains_key(l))
        .collect();
    assert!(
        missing.is_empty(),
        "requirement lines with no row: {missing:?}"
    );
    assert!(
        extra.is_empty(),
        "rule rows with no requirement line: {extra:?}"
    );

    for r in &rows {
        let text = spec_lines
            .get(r.line - 1)
            .unwrap_or_else(|| panic!("row for line {} is past the end of the SPEC", r.line))
            .trim();
        assert_eq!(
            collapse(&r.spec_text),
            collapse(text),
            "row {}: quote drifted from the SPEC line",
            r.line
        );
        if r.source == "supplement" {
            assert!(
                !expected.contains_key(&r.line),
                "line {} is a rule line; a supplement duplicates it",
                r.line
            );
        }
    }
}

/// Source of the named test fn, and its attribute block (the contiguous
/// `#[..]` / `//` lines directly above it).
fn fn_attrs(file_src: &str, name: &str) -> Option<Vec<String>> {
    let lines: Vec<&str> = file_src.lines().collect();
    let idx = lines.iter().position(|l| {
        let l = l.trim_start();
        let l = l.strip_prefix("pub ").unwrap_or(l);
        let l = l.strip_prefix("async ").unwrap_or(l);
        l.strip_prefix(&format!("fn {name}"))
            .is_some_and(|rest| rest.starts_with('(') || rest.starts_with('<'))
    })?;
    let mut attrs = vec![];
    for l in lines[..idx].iter().rev() {
        let t = l.trim();
        if t.starts_with("#[") || t.starts_with("//") {
            attrs.push(t.to_string());
        } else {
            break;
        }
    }
    Some(attrs)
}

/// `path::fn` or `path::fn[category/vector]`.
fn split_ref(r: &str) -> (&str, &str, Option<&str>) {
    let (path, rest) = r.split_once("::").expect("test ref is path::fn");
    match rest.split_once('[') {
        Some((f, v)) => (path, f, Some(v.trim_end_matches(']'))),
        None => (path, rest, None),
    }
}

/// Backs the map's honesty. Scenario: every named test resolves to a `fn`
/// in its file (a golden `[vector]` to a file under `tests/golden/`), and
/// each row's disposition agrees with its tests' ignore state: `covered`
/// rows name no ignored test; `red-existing` and `red-new` rows name an
/// ignored `RED(..)` test (in another file or this one);
/// `not-testable` and `out-of-scope` rows name none. Every ignore in
/// this file is `RED(..)` and is named by a row, and the summary counts
/// equal the rows. Turns red if a row names a renamed or deleted test, a fix
/// lands and un-ignores a test the map still calls red, or a red is
/// ignored without a row.
#[test]
fn map_rows_resolve_and_agree_with_their_tests() {
    let (rows, summary) = parse_map();
    assert!(!rows.is_empty(), "the map has no rows");

    let mut seen = BTreeSet::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut named_reds: BTreeSet<(String, String)> = BTreeSet::new();
    for r in &rows {
        assert!(seen.insert(r.line), "two rows for SPEC line {}", r.line);
        assert!(
            DISPOSITIONS.contains(&r.disposition.as_str()),
            "line {}: unknown disposition {:?}",
            r.line,
            r.disposition
        );
        assert!(["rule", "supplement"].contains(&r.source.as_str()));
        // The rule decides which source a row has; offline, that is checkable
        // from the quote alone.
        assert_eq!(
            is_requirement_line(&r.spec_text),
            r.source == "rule",
            "line {}: source {:?} disagrees with the extraction rule on its quote",
            r.line,
            r.source
        );
        *counts.entry(r.disposition.clone()).or_default() += 1;

        let testless = matches!(r.disposition.as_str(), "not-testable" | "out-of-scope");
        assert_eq!(
            testless,
            r.tests.is_empty(),
            "line {}: tests vs disposition",
            r.line
        );

        let (mut ignored_here, mut ignored_elsewhere) = (0, 0);
        for t in &r.tests {
            let (path, name, vector) = split_ref(t);
            let src = read_repo(path);
            let attrs = fn_attrs(&src, name)
                .unwrap_or_else(|| panic!("line {}: no `fn {name}` in {path}", r.line));
            if let Some(v) = vector {
                assert!(
                    repo_root().join(format!("tests/golden/{v}.json")).is_file(),
                    "line {}: no golden vector {v}",
                    r.line
                );
            }
            let ignore: Vec<_> = attrs
                .iter()
                .filter(|a| a.starts_with(IGNORE_ATTR))
                .collect();
            if !ignore.is_empty() {
                assert!(
                    ignore.iter().all(|a| a.contains("RED(")),
                    "line {}: {name} is ignored without RED(..)",
                    r.line
                );
                named_reds.insert((path.to_string(), name.to_string()));
                if path == CORE_FILE || path == SERVER_FILE {
                    ignored_here += 1;
                } else {
                    ignored_elsewhere += 1;
                }
            }
        }
        let ok = match r.disposition.as_str() {
            "covered" | "not-testable" | "out-of-scope" => ignored_here + ignored_elsewhere == 0,
            "red-existing" => ignored_elsewhere > 0 && ignored_here == 0,
            "red-new" => ignored_here > 0,
            _ => unreachable!("validated above"),
        };
        assert!(
            ok,
            "line {}: disposition {} disagrees with its tests' ignore state (ignored here \
             {ignored_here}, elsewhere {ignored_elsewhere})",
            r.line, r.disposition
        );
    }

    for file in [CORE_FILE, SERVER_FILE] {
        let src = read_repo(file);
        let lines: Vec<&str> = src.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            let t = l.trim_start();
            if !t.starts_with(IGNORE_ATTR) {
                continue;
            }
            assert!(
                t.contains("RED("),
                "{file}:{}: ignore without RED(..)",
                i + 1
            );
            let name = lines[i..]
                .iter()
                .find_map(|l| {
                    let l = l.trim_start();
                    let l = l.strip_prefix("async ").unwrap_or(l);
                    l.strip_prefix("fn ")
                        .map(|r| r.split(['(', '<']).next().unwrap_or("").to_string())
                })
                .expect("ignored attribute precedes a fn");
            assert!(
                named_reds.contains(&(file.to_string(), name.clone())),
                "{file}: red test {name} has no map row"
            );
        }
    }

    for d in DISPOSITIONS {
        assert_eq!(
            summary.get(d).copied().unwrap_or(0),
            counts.get(d).copied().unwrap_or(0),
            "summary count for {d} disagrees with the rows"
        );
    }
    assert_eq!(
        summary.get("total").copied(),
        Some(rows.len()),
        "summary total"
    );
}
