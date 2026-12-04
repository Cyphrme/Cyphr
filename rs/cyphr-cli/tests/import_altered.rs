//! A file import replays every signature and stores nothing it does not
//! verify. The exchange file (`cyphr gossip export`/`import`) is the one
//! path a chain crosses between clients with no peer.
//!
//! No server: one identity is built and exported locally, and each import
//! runs into a client with no store.

mod common;

use std::path::Path;

use common::User;
use cyphr::PrincipalGenesis;
use cyphr_cli::commands;
use serde_json::Value;

/// The exporter's identity with a bundle of three commits, and the bundle.
fn exported() -> (User, String, Value) {
    let a = User::new();
    let id = a.new_identity();
    a.add_key(&id);
    let file = a.dir.path().join("bundle.json");
    a.setup(&[
        "gossip",
        "export",
        &format!("--identity={id}"),
        &format!("--file={}", file.display()),
    ]);
    let doc = serde_json::from_slice(&std::fs::read(&file).expect("read bundle")).expect("json");
    (a, id, doc)
}

/// What a store holds of `id` after an index rebuilt from its blobs alone:
/// the canonical chain's commit ids (empty when no blob of the principal
/// survives).
fn held(user: &User, id: &str) -> Vec<String> {
    let identity: PrincipalGenesis = id.parse().expect("identity");
    let engine =
        commands::common::open_store(&user.dir.path().join("data"), false).expect("open the store");
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(async {
            engine
                .rebuild_index_from_scratch()
                .await
                .expect("rebuild the index from the blobs");
            commands::common::raw_chain(&engine, &identity).await
        })
        .expect("chain")
        .into_iter()
        .map(|c| c.commit_id)
        .collect()
}

fn import(user: &User, id: &str, doc: &Value, name: &str) -> common::Ran {
    let file: &Path = &user.dir.path().join(name);
    std::fs::write(file, serde_json::to_vec(doc).expect("ser")).expect("write bundle");
    user.run(&[
        "gossip",
        "import",
        &format!("--identity={id}"),
        &format!("--file={}", file.display()),
    ])
}

type Alter = fn(&mut Vec<Value>);

/// Each alteration of the exported commits, with the index of the first
/// commit it touches (the line an error must name).
fn alterations() -> Vec<(&'static str, usize, Alter)> {
    vec![
        ("one character of a sig changed", 1, |c| {
            let sig = &mut c[1]["txs"][0][0]["sig"];
            let mut b = sig.as_str().expect("sig").to_owned().into_bytes();
            b[0] = if b[0] == b'A' { b'B' } else { b'A' };
            *sig = String::from_utf8(b).expect("utf8").into();
        }),
        ("a signed pay member changed", 1, |c| {
            let now = &mut c[1]["txs"][0][0]["pay"]["now"];
            *now = (now.as_u64().expect("now") + 1).into();
        }),
        ("a middle commit dropped", 1, |c| {
            c.remove(1);
        }),
        ("two commits swapped", 1, |c| c.swap(1, 2)),
        ("one coz removed from a commit", 1, |c| {
            c[1]["txs"].as_array_mut().expect("txs").remove(0);
        }),
        ("the last commit truncated", 2, |c| {
            c[2]["txs"].as_array_mut().expect("txs").truncate(1);
        }),
    ]
}

/// Claim: an import that replays accepts the unaltered file and refuses each
/// alteration of it, naming the commit that fails and storing no blob of
/// the principal; the check closes the "altered content is accepted" gap
/// the single-signature test beside it leaves (one alteration, no stored-
/// state read from the blobs). Regression pin: removing the replay `compare_chain` runs
/// over each chain in `import_bundle` before the store write turns the
/// altered cases red.
/// End-to-end: yes (one CLI process per import).
#[test]
fn every_alteration_of_an_exchange_file_is_refused_and_stores_nothing() {
    let (_a, id, doc) = exported();
    let commits = doc["chains"][0]["commits"].as_array().expect("commits");
    assert_eq!(commits.len(), 3, "the rig exports three commits");

    let control = User::new();
    let ok = import(&control, &id, &doc, "bundle.json");
    assert!(ok.ok, "the unaltered file must import: {}", ok.stderr);
    assert_eq!(held(&control, &id).len(), 3, "the control holds the chain");

    for (what, line, alter) in alterations() {
        let mut doc = doc.clone();
        let mut commits = commits.clone();
        alter(&mut commits);
        doc["chains"][0]["commits"] = commits.into();
        let carol = User::new();
        let r = import(&carol, &id, &doc, "altered.json");
        assert!(!r.ok, "{what}: must be refused, got: {}", r.stdout);
        assert!(
            r.stderr.contains(&format!("commit {line}")),
            "{what}: the error must name commit {line}: {}",
            r.stderr
        );
        assert!(
            held(&carol, &id).is_empty(),
            "{what}: a refused file left blobs of the principal"
        );
    }
}

/// Claim: importing the same file a second time changes nothing the store
/// holds. Turns red on: a re-import that appends the chain again or
/// forks it against itself. Regression pin for the idempotence of
/// `import_bundle`'s record comparison. End-to-end: yes.
#[test]
fn importing_the_same_file_twice_changes_nothing() {
    let (_a, id, doc) = exported();
    let carol = User::new();
    assert!(import(&carol, &id, &doc, "bundle.json").ok, "first import");
    let once = held(&carol, &id);
    let second = import(&carol, &id, &doc, "bundle.json");
    assert_eq!(held(&carol, &id), once, "second import: {}", second.stderr);
    assert_eq!(once.len(), 3);
}
