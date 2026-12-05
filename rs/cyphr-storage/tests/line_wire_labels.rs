//! A bundle line (`CommitEntry::from_json`) refuses the labels SPEC 4.6.1
//! prohibits, `tx` and `key`, as the wire bundle does, instead of dropping
//! them and reading the line as one with no transaction or key.

use cyphr::signer::SoftwareSigner;
use cyphr::{Key, Principal};
use cyphr_storage::{CommitEntry, export_commits};
use serde_json::Value;

const T: i64 = 1_700_000_000;

/// The line of a real genesis commit, as JSON.
fn genesis_line() -> Value {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(async {
            let kp = coz::Alg::Ed25519.generate_keypair();
            let tmb = kp.alg.compute_thumbprint(&kp.pub_bytes).expect("tmb");
            let key = Key::new(kp.alg.name().to_string(), tmb.clone(), kp.pub_bytes.clone())
                .expect("key");
            let mut p = Principal::implicit(key).await.expect("implicit");
            let signer = SoftwareSigner::new(kp.alg.name(), &kp.prv_bytes, &kp.pub_bytes, &tmb);
            p.commit_genesis(&signer, &[], T, "cyphr.me")
                .await
                .expect("genesis commit");
            let lines = export_commits(&p).expect("export");
            serde_json::to_value(lines.last().expect("a line")).expect("encode")
        })
}

/// Catches: a line decoder that ignores a prohibited singular label, so a
/// line carrying `tx` or `key` is accepted. The unmodified line still
/// decodes, so a decoder that refuses everything cannot pass.
#[test]
fn a_line_refuses_the_singular_tx_and_key_labels() {
    let base = genesis_line();
    CommitEntry::from_json(&base.to_string()).expect("the unmodified line decodes");
    for (label, value) in [
        ("tx", base["txs"][0].clone()),
        ("key", base["keys"][0].clone()),
    ] {
        let mut line = base.clone();
        line[label] = value;
        let err = CommitEntry::from_json(&line.to_string())
            .expect_err("a prohibited label must be refused");
        assert!(
            err.to_string()
                .contains(&format!("`{label}` is a prohibited label")),
            "{label}: {err}"
        );
    }
}
