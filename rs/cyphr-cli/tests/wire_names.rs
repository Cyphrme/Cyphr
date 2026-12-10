//! The names the CLI uses for what it prints and reads: `tmb` for a key reference in a login,
//! `keys` (an array of exactly one) for the public key a pairing request discloses, and every
//! printed thumbprint as `ALG:digest`. "We go with the spec, not with
//! whatever the agent made up."

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::{Server, User, accepted};
use cyphr::state::TaggedDigest;
use serde_json::Value;

// ---- login: `tmb`, not `key` ---------------------------------------------

/// Claim: `cyphr login` names the key it signed with `tmb` and prints no
/// `key`, whether it signs only or posts to a server.
///
/// Turns red if either output carries `key`, or lacks `tmb`.
#[test]
fn login_prints_tmb_and_no_key() {
    let server = Server::start_keyed("svc.example");
    let a = User::new();
    let id = a.new_identity();
    accepted(&a.push(&id, &server.url), "publish the principal");
    let signer = format!("--signer={id}");
    let ident = format!("--identity={id}");

    let signed = a.setup(&[
        "login",
        &ident,
        &signer,
        "--audience=svc.example",
        "--sign-only",
        "--timestamp",
    ]);
    let peer = format!("--peer={}", server.url);
    let posted = a.setup(&["login", &ident, &signer, "--audience=svc.example", &peer]);
    for (form, out) in [("--sign-only", &signed), ("--peer", &posted)] {
        assert!(out.get("key").is_none(), "{form} prints no `key`: {out}");
        let tmb = out["tmb"]
            .as_str()
            .unwrap_or_else(|| panic!("{form} prints `tmb`: {out}"));
        assert_eq!(
            common::tmb(tmb),
            common::tmb(&id),
            "{form}: the signing key"
        );
    }

    // In the table format stdout is the signed login alone: the status line
    // is on stderr, so the output pipes into a request.
    let table = Command::new(env!("CARGO_BIN_EXE_cyphr"))
        .arg("--keystore")
        .arg(a.keystore())
        .arg("--store")
        .arg(a.store_uri())
        .args(["--format", "table", "login", &ident, &signer])
        .args(["--audience=svc.example", "--sign-only", "--timestamp"])
        .output()
        .expect("running cyphr");
    let (stdout, stderr) = (
        String::from_utf8_lossy(&table.stdout),
        String::from_utf8_lossy(&table.stderr),
    );
    assert!(table.status.success(), "table login failed: {stderr}");
    let login: Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("stdout is not the login ({e}): {stdout:?}"));
    assert!(login.get("pay").is_some(), "stdout is the login: {stdout}");
    assert!(stderr.contains("Signed a login"), "{stderr}");
}

// ---- pairing: `keys`, an array of exactly one -----------------------------

fn request(phone: &User, laptop: &User, pr: &str, name: &str) -> PathBuf {
    let file = laptop.dir.path().join(name);
    phone.setup(&[
        "key",
        "request",
        &format!("--identity={pr}"),
        &format!("--file={}", file.display()),
    ]);
    file
}

fn accept(laptop: &User, pr: &str, file: &Path) -> common::Ran {
    laptop.run(&[
        "key",
        "accept",
        &format!("--identity={pr}"),
        &format!("--signer={pr}"),
        &format!("--file={}", file.display()),
    ])
}

fn edit(file: &Path, f: impl FnOnce(&mut Value)) {
    let mut v: Value = serde_json::from_slice(&std::fs::read(file).expect("read")).expect("json");
    f(&mut v);
    std::fs::write(file, serde_json::to_string(&v).expect("json")).expect("write");
}

/// Claim: a pairing request discloses its key as `keys`, an array of one,
/// and is accepted; a request carrying `key`, `keys` of none or of two is
/// refused and commits nothing. The signature covers `pay` only, so each
/// variant is otherwise a request that verifies.
///
/// Turns red if the request is written as `key`, or any variant commits.
#[test]
fn a_pairing_request_carries_keys_of_exactly_one() {
    let laptop = User::new();
    let phone = User::new();
    let pr = laptop.new_identity();

    let good = request(&phone, &laptop, &pr, "good.json");
    let v: Value = serde_json::from_slice(&std::fs::read(&good).expect("read")).expect("json");
    assert!(v.get("key").is_none(), "the request has no `key`: {v}");
    assert_eq!(
        v["keys"].as_array().map(Vec::len),
        Some(1),
        "one disclosed key: {v}"
    );

    let before = laptop.commit_count(&pr);
    type Change = Box<dyn Fn(&mut Value)>;
    let variants: [(&str, Change); 4] = [
        (
            "key",
            Box::new(|v| {
                let one = v["keys"][0].clone();
                v.as_object_mut().expect("object").remove("keys");
                v["key"] = one;
            }),
        ),
        (
            "key and keys",
            Box::new(|v| v["key"] = v["keys"][0].clone()),
        ),
        (
            "keys of none",
            Box::new(|v| v["keys"] = Value::Array(vec![])),
        ),
        (
            "keys of two",
            Box::new(|v| {
                let one = v["keys"][0].clone();
                v["keys"] = Value::Array(vec![one.clone(), one]);
            }),
        ),
    ];
    for (i, (what, change)) in variants.iter().enumerate() {
        let file = request(&phone, &laptop, &pr, &format!("variant{i}.json"));
        edit(&file, change);
        let r = accept(&laptop, &pr, &file);
        assert!(!r.ok, "a request with {what} is refused: {}", r.stdout);
        assert_eq!(laptop.commit_count(&pr), before, "{what} committed nothing");
    }

    let r = accept(&laptop, &pr, &good);
    assert!(r.ok, "keys of one is accepted: {}", r.stderr);
    assert_eq!(laptop.commit_count(&pr), before + 1);
}

// ---- thumbprints: `ALG:digest` --------------------------------------------

/// Every string a JSON output holds under a key that names a thumbprint.
fn thumbprints(v: &Value, into: &mut Vec<String>) {
    match v {
        Value::Object(map) => {
            for (name, value) in map {
                match (name.as_str(), value) {
                    (
                        "tmb" | "signer" | "pr" | "pg" | "kr" | "ar" | "tip" | "computed_pr"
                        | "czd",
                        Value::String(s),
                    ) => into.push(s.clone()),
                    // A signed coz is the wire object itself: its pay names
                    // its key bare, as the signed bytes do.
                    ("coz", _) => {},
                    ("anchor", Value::Object(a)) => {
                        into.extend(a.get("value").and_then(Value::as_str).map(str::to_owned));
                    },
                    ("keys", Value::Array(items)) if items.iter().all(Value::is_string) => {
                        into.extend(items.iter().filter_map(Value::as_str).map(str::to_owned));
                    },
                    _ => thumbprints(value, into),
                }
            }
        },
        Value::Array(items) => items.iter().for_each(|i| thumbprints(i, into)),
        _ => {},
    }
}

fn parses_as_labelled(printed: &str, from: &str) {
    let parsed: TaggedDigest = printed
        .parse()
        .unwrap_or_else(|e| panic!("{from} printed `{printed}`, not `ALG:digest`: {e}"));
    assert_eq!(
        parsed.to_string(),
        printed,
        "{from}: the spelling is canonical"
    );
}

/// Run `args` as the table form and return the first word of each line the
/// CLI prints a key on: `  tmb: X`, `  key: X`, `  signed by: X` and the
/// listing lines `  X (ALG) [tags]`.
fn table_thumbprints(user: &User, args: &[&str]) -> Vec<String> {
    let out = Command::new(env!("CARGO_BIN_EXE_cyphr"))
        .arg("--keystore")
        .arg(user.keystore())
        .arg("--store")
        .arg(user.store_uri())
        .args(["--format", "table"])
        .args(args)
        .output()
        .expect("running cyphr");
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let t = l.trim_start();
            let by_label = [
                "tmb: ",
                "key: ",
                "signed by: ",
                "old key: ",
                "new key: ",
                "PR: ",
                "PG: ",
                "KR: ",
                "AR: ",
                "pg: ",
                "pr: ",
                "tip: ",
                "anchor: ",
                "Identity: ",
                "Signed data action ",
            ]
            .iter()
            .find_map(|p| t.strip_prefix(p))
            .map(|v| v.split_once(" (").map_or(v, |(w, _)| w));
            let by_listing = t
                .split_once(" (")
                .filter(|_| t.ends_with(']'))
                .map(|(w, _)| w);
            by_label.or(by_listing).map(str::to_owned)
        })
        .collect()
}

/// Claim: every thumbprint `key generate`, `key list`, `inspect` and `tx
/// list` print, in the JSON and the table form, parses as `ALG:digest`, for
/// each hash family a genesis key can have.
///
/// Turns red on the first bare digest, and on a command that prints none
/// (so the walk cannot pass by finding nothing).
#[test]
fn every_thumbprint_the_cli_prints_is_alg_colon_digest() {
    for algo in ["ES256", "ES384", "Ed25519"] {
        let a = User::new();
        let id = a.new_identity_alg(algo);
        let ident = format!("--identity={id}");
        let commands: [&[&str]; 4] = [
            &["key", "list"],
            &["key", "list", &ident],
            &["inspect", &ident],
            &["tx", "list", &ident],
        ];
        for args in commands {
            let mut found = Vec::new();
            thumbprints(&a.setup(args), &mut found);
            assert!(!found.is_empty(), "{algo} {args:?} printed no thumbprint");
            for t in &found {
                parses_as_labelled(t, &format!("{algo} {args:?}"));
            }
        }
        let file = a.dir.path().join(format!("{algo}.request.json"));
        let mut asked = Vec::new();
        let file_arg = format!("--file={}", file.display());
        thumbprints(&a.setup(&["key", "request", &ident, &file_arg]), &mut asked);
        assert!(
            !asked.is_empty(),
            "{algo} key request printed no thumbprint"
        );
        asked
            .iter()
            .for_each(|t| parses_as_labelled(t, &format!("{algo} key request")));
        let table_commands: [&[&str]; 3] = [
            &["key", "generate", "--algo", algo],
            &["key", "list", &ident],
            &["inspect", &ident],
        ];
        for args in table_commands {
            let found = table_thumbprints(&a, args);
            assert!(
                !found.is_empty(),
                "{algo} table {args:?} printed no thumbprint"
            );
            for t in &found {
                parses_as_labelled(t, &format!("{algo} table {args:?}"));
            }
        }
    }
}

/// Claim: every hash `verify`, `audit`, `watch`, `tx verify`, `inspect` and
/// `init` print (the anchor, the tip, the roots, the PR, the PG, each listed
/// key), in the JSON and the table form, is `ALG:digest`; a command that
/// prints no hash fails the walk.
///
/// Turns red on the first bare digest (today: the verify anchor, `tx
/// verify`'s PR, `init`'s key list) and on a command that prints none.
#[test]
fn every_hash_the_verifier_commands_print_is_alg_colon_digest() {
    let server = Server::start_keyed("svc.example");
    for algo in ["ES256", "ES384", "Ed25519"] {
        let a = User::new();
        let id = a.new_identity_alg(algo);
        accepted(&a.push(&id, &server.url), "publish the principal");
        let ident = format!("--identity={id}");
        let peer = format!("--peer={}", server.url);
        let commands: [&[&str]; 5] = [
            &["verify", &ident, &peer],
            &["audit", &ident, &peer],
            &["watch", &ident, &peer, "--rounds=1", "--interval-secs=1"],
            &["tx", "verify", &ident],
            &["inspect", &ident],
        ];
        for args in commands {
            let mut found = Vec::new();
            let out = a.run(args).stdout;
            for v in serde_json::Deserializer::from_str(&out).into_iter::<Value>() {
                thumbprints(
                    &v.unwrap_or_else(|e| panic!("{algo} {args:?}: {e}: {out}")),
                    &mut found,
                );
            }
            assert!(!found.is_empty(), "{algo} {args:?} printed no hash");
            found
                .iter()
                .for_each(|t| parses_as_labelled(t, &format!("{algo} {args:?}")));
            let table = table_thumbprints(&a, args);
            assert!(!table.is_empty(), "{algo} table {args:?} printed no hash");
            table
                .iter()
                .for_each(|t| parses_as_labelled(t, &format!("{algo} table {args:?}")));
        }
    }
    let inspected = User::new();
    let id = inspected.new_identity();
    let state = inspected.setup(&["inspect", &format!("--identity={id}")]);
    assert!(
        state["kr"].is_string() && state["ar"].is_string() && state.get("ks").is_none(),
        "inspect names the roots KR and AR (SPEC), not KS and AS: {state}"
    );
    let a = User::new();
    for args in [&["init"][..], &["init", "--genesis-commit"]] {
        let mut found = Vec::new();
        thumbprints(&a.setup(args), &mut found);
        assert!(!found.is_empty(), "{args:?} printed no hash");
        found
            .iter()
            .for_each(|t| parses_as_labelled(t, &format!("{args:?}")));
        let table = table_thumbprints(&a, args);
        assert!(!table.is_empty(), "table {args:?} printed no hash");
        table
            .iter()
            .for_each(|t| parses_as_labelled(t, &format!("table {args:?}")));
    }
}

/// Claim: a thumbprint or anchor typed without its algorithm label is
/// refused, with an error that shows the labelled form, and commits
/// nothing; the same value labelled is accepted.
///
/// Turns red if any bare spelling is accepted (today `key add --key <bare>
/// --signer <bare>` exits 0), or the refusal does not show `ALG:digest`.
#[test]
fn a_bare_thumbprint_is_refused_with_the_labelled_form() {
    let server = Server::start_keyed("svc.example");
    let a = User::new();
    let id = a.new_identity();
    accepted(&a.push(&id, &server.url), "publish the principal");
    let ident = format!("--identity={id}");
    let peer = format!("--peer={}", server.url);
    let bare = common::tmb(&id).to_owned();
    let before = a.commit_count(&id);

    let new_key = a.setup(&["key", "generate", "--algo", "ES256"])["tmb"]
        .as_str()
        .expect("tmb")
        .to_owned();
    let other = common::tmb(&new_key).to_owned();
    let refused: [(&str, &[&str]); 3] = [
        (&bare, &["key", "add", &ident, &format!("--signer={bare}")]),
        (
            &other,
            &[
                "key",
                "add",
                &ident,
                &format!("--key={other}"),
                &format!("--signer={id}"),
            ],
        ),
        (
            &bare,
            &["verify", &ident, &peer, &format!("--anchor={bare}")],
        ),
    ];
    for (typed, args) in refused {
        let r = a.run(args);
        assert!(!r.ok, "{args:?} accepted a bare digest: {}", r.stdout);
        assert!(
            r.stderr.contains("not labelled") && r.stderr.contains(&format!("ALG:{typed}")),
            "{args:?}: the refusal shows the labelled form: {}",
            r.stderr
        );
    }
    assert_eq!(a.commit_count(&id), before, "a refusal commits nothing");
    let ok = a.run(&["key", "add", &ident, &format!("--signer={id}")]);
    assert!(ok.ok, "labelled is accepted: {}", ok.stderr);
}

/// Claim: the czd `data action` prints (JSON and table) and `tx list` prints
/// is `ALG:digest`, in the hash of the signing key's algorithm, for each
/// algorithm a key can have.
///
/// Turns red on a bare czd (today: `data action`, `tx list`) or on a
/// command that prints none.
#[test]
fn every_czd_the_cli_prints_is_alg_colon_digest() {
    for algo in ["ES256", "ES384", "Ed25519"] {
        let a = User::new();
        let id = a.new_identity_alg(algo);
        let (ident, signer) = (format!("--identity={id}"), format!("--signer={id}"));
        let commands: [&[&str]; 2] = [
            &["data", "action", &ident, &signer, "--msg=hello"],
            &["tx", "list", &ident],
        ];
        for args in commands {
            let mut found = Vec::new();
            thumbprints(&a.setup(args), &mut found);
            assert!(!found.is_empty(), "{algo} {args:?} printed no hash");
            found
                .iter()
                .for_each(|t| parses_as_labelled(t, &format!("{algo} {args:?}")));
        }
        let table = table_thumbprints(&a, &["data", "action", &ident, &signer, "--msg=again"]);
        assert!(!table.is_empty(), "{algo} table data action printed no czd");
        table
            .iter()
            .for_each(|t| parses_as_labelled(t, &format!("{algo} table data action")));
    }
}
