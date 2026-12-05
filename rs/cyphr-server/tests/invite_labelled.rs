//! The invite tokens file holds one hash per line, and a hash carries its
//! algorithm: `SHA-256:<b64ut>`. A bare 64-hex line is refused at startup,
//! never guessed to be a sha256.
//!
//! `load_token_hashes` is private; these tests go through the public
//! `admission::layer` and `admission::issue_tokens`.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::Arc;

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_server::admission::{self, AdmissionError, InviteLedger, LedgerError, ResidentProbe};
use cyphr_server::config::AdmissionConfig;
use futures::future::BoxFuture;
use proptest::prelude::*;
use sha2::{Digest, Sha256};

mod common;

const LABEL: &str = "SHA-256";
const NOW: i64 = 1_700_000_000;

struct Unspent;

impl InviteLedger for Unspent {
    fn is_spent(&self, _hash: [u8; 32]) -> BoxFuture<'_, Result<bool, LedgerError>> {
        Box::pin(async { Ok(false) })
    }
}

fn load(path: &Path) -> Result<(), AdmissionError> {
    let resident: ResidentProbe =
        Arc::new(|_id| -> BoxFuture<'static, bool> { Box::pin(async { true }) });
    admission::layer(
        &AdmissionConfig::Invite {
            tokens_path: path.to_path_buf(),
        },
        resident,
        Arc::new(Unspent),
        1 << 20,
    )
    .map(|_| ())
}

/// `load` over a file holding `text`; a panic is `Err(())`.
fn load_text(text: &str) -> Result<Result<(), AdmissionError>, ()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("tokens.txt");
    std::fs::write(&path, text).expect("write tokens");
    catch_unwind(AssertUnwindSafe(|| load(&path))).map_err(|_| ())
}

fn labelled(label: &str, bytes: &[u8]) -> String {
    format!("{label}:{}", Base64UrlUnpadded::encode_string(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Independent oracle: the line is the label, a colon and the canonical
/// b64ut of exactly 32 bytes.
fn is_canonical_labelled(line: &str) -> bool {
    let Some(tail) = line.strip_prefix(&format!("{LABEL}:")) else {
        return false;
    };
    matches!(
        Base64UrlUnpadded::decode_vec(tail),
        Ok(bytes) if bytes.len() == 32 && Base64UrlUnpadded::encode_string(&bytes) == tail
    )
}

fn parse_line(r: Result<Result<(), AdmissionError>, ()>, what: &str) -> usize {
    match r {
        Ok(Err(AdmissionError::TokensParse { line, .. })) => line,
        Ok(other) => panic!("{what}: expected TokensParse, got {other:?}"),
        Err(()) => panic!("{what}: the reader panicked"),
    }
}

/// Catches: `issue_tokens` writing bare hex. Each line is the label and the
/// b64ut of `sha256(token)`, recomputed here from the returned plaintext.
#[test]
#[ignore = "RED(labelled-invite-hash): issue_tokens writes bare hex lines"]
fn issued_token_lines_are_labelled_sha256() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("tokens.txt");
    let tokens = admission::issue_tokens(&path, 3).expect("issue");
    let text = std::fs::read_to_string(&path).expect("read");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), tokens.len());
    for (line, token) in lines.iter().zip(&tokens) {
        assert_eq!(
            *line,
            labelled(LABEL, &sha256(token.as_bytes())),
            "line for token {token}"
        );
    }
}

fn genesis_body_for(name: &str, now: i64) -> impl std::future::Future<Output = String> {
    let name = name.to_string();
    async move {
        let pool = common::load_pool();
        let id = common::genesis_push_id(&pool, &name, "key_a").await;
        common::build_genesis_push_body_with(&pool, &name, "key_a", &id, now).await
    }
}

/// Pin (control, passes today): an app over a file `issue_tokens` wrote
/// admits a genesis push carrying a returned token once and refuses the
/// same token for a second principal. It stays green across the relabel; it
/// goes red if the issued form and the loaded form ever disagree.
#[tokio::test]
async fn an_issued_token_admits_once_over_the_written_file() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tokens_path = tmp.path().join("tokens.txt");
    let token = admission::issue_tokens(&tokens_path, 1)
        .expect("issue")
        .remove(0);
    let config_path = tmp.path().join("cyphr-server.toml");
    std::fs::write(
        &config_path,
        format!(
            "listen = \"127.0.0.1:0\"\ndata_dir = {:?}\n\n[admission]\npolicy = \
             \"invite\"\ntokens_path = {tokens_path:?}\n",
            tmp.path().join("data")
        ),
    )
    .expect("config");
    let instance = common::multi::Instance::from_config_file(&config_path, tmp).await;

    let first = instance
        .request(
            "POST",
            "/push",
            Some(genesis_body_for("golden", NOW).await),
            &[("X-Cyphr-Invite", &token)],
            None,
        )
        .await;
    assert_eq!(first.status, 201, "the issued token admits: {}", first.body);
    let second = instance
        .request(
            "POST",
            "/push",
            Some(genesis_body_for("alice", NOW + 1).await),
            &[("X-Cyphr-Invite", &token)],
            None,
        )
        .await;
    assert_eq!(
        second.status, 403,
        "a spent token is refused: {}",
        second.body
    );
}

/// Catches: the loader accepting a bare 64-hex line (or any other
/// non-labelled form). The labelled control loads; every other shape is a
/// `TokensParse` naming its line, and its text shows the labelled form.
#[test]
#[ignore = "RED(labelled-invite-hash): the loader reads only bare hex and refuses the labelled line"]
fn a_bare_or_malformed_token_line_is_refused() {
    let digest = sha256(b"token");
    let good = labelled(LABEL, &digest);
    assert!(
        matches!(load_text(&format!("{good}\n")), Ok(Ok(()))),
        "a labelled line loads"
    );

    let b64 = Base64UrlUnpadded::encode_string(&digest);
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = b64.chars().last().expect("tail");
    let swapped = alphabet
        .chars()
        .nth(alphabet.find(last).expect("alphabet") | 1)
        .expect("char");
    let noncanonical = format!("{}{swapped}", &b64[..b64.len() - 1]);
    assert_ne!(noncanonical, b64);

    let bad: Vec<(&str, String)> = vec![
        ("bare hex", hex(&digest)),
        ("bare b64ut", b64.clone()),
        ("wrong label over 32 bytes", labelled("SHA-512", &digest)),
        ("non-canonical tail", format!("{LABEL}:{noncanonical}")),
        ("truncated digest", labelled(LABEL, &digest[..31])),
        ("empty payload", format!("{LABEL}:")),
    ];
    for (what, line) in &bad {
        // A good line first, so the refusal must name line 2.
        let r = load_text(&format!("{good}\n{line}\n"));
        assert_eq!(parse_line(r, what), 2, "{what}: {line}");
    }

    let Ok(Err(err)) = load_text(&format!("{}\n", hex(&digest))) else {
        panic!("a bare hex file must be refused without panicking");
    };
    assert!(
        err.to_string().contains(&format!("{LABEL}:")),
        "the error must show the labelled form: {err}"
    );
}

fn mutate(line: String, op: u8, at: usize, ch: char) -> String {
    let chars: Vec<char> = line.chars().collect();
    let at = at % chars.len().max(1);
    match op % 6 {
        0 => line,
        1 => {
            let mut c = chars;
            c[at] = ch;
            c.into_iter().collect()
        },
        2 => chars[..at].iter().collect(),
        3 => format!("{line}{ch}"),
        4 => line.replacen(':', "", 1),
        _ => line.replacen(LABEL, "SHA-512", 1),
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Claim: for any single mutation of a valid labelled line, the loader
    /// never panics and loads exactly when an independent oracle says the line
    /// is the label and the canonical b64ut of 32 bytes; otherwise it answers
    /// `TokensParse` for line 1.
    #[test]
    #[ignore = "RED(labelled-invite-hash): the loader refuses every labelled line, including the unmutated one"]
    fn a_mutated_labelled_line_loads_only_when_canonical(
        bytes in any::<[u8; 32]>(),
        op in any::<u8>(),
        at in any::<usize>(),
        ch in prop::sample::select(vec![
            'A', 'z', '0', '-', '_', '=', '+', ' ', 'é', '€', '😀', ':',
        ]),
    ) {
        let line = mutate(labelled(LABEL, &bytes), op, at, ch);
        // `load` trims surrounding whitespace, so the oracle sees the trimmed line.
        let expect_ok = is_canonical_labelled(line.trim());
        let r = load_text(&format!("{line}\n"));
        prop_assert!(r.is_ok(), "the reader panicked on {:?}", line);
        match (expect_ok, r.expect("not a panic")) {
            (true, Ok(())) => {},
            (false, Err(AdmissionError::TokensParse { line: 1, .. })) => {},
            (false, Ok(())) if line.trim().is_empty() => {},
            (e, got) => prop_assert!(false, "line {:?}: oracle {}, loader {:?}", line, e, got),
        }
    }
}
