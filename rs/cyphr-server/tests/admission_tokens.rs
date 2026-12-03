//! The invite tokens file is parsed without panicking: a line that is not
//! exactly 64 hex digits is a startup error naming its line
//! ([`AdmissionError::TokensParse`]), however many bytes it has and
//! whatever characters it holds. The reader once measured 64 bytes and then
//! sliced two bytes at a time, which panics inside a multi-byte character.
//!
//! `load_token_hashes` is private; the tests go through the public layer
//! constructor that calls it.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::Arc;

use cyphr_server::admission::{self, AdmissionError, InviteLedger, LedgerError, ResidentProbe};
use cyphr_server::config::AdmissionConfig;
use futures::future::BoxFuture;
use proptest::prelude::*;

struct Unspent;

impl InviteLedger for Unspent {
    fn is_spent(&self, _hash: [u8; 32]) -> BoxFuture<'_, Result<bool, LedgerError>> {
        Box::pin(async { Ok(false) })
    }
}

/// Build the invite layer over the tokens file at `path`: its parse result.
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

/// `load` over a file holding `text`, with a panic reported as `Err(())`.
fn load_text(text: &str) -> Result<Result<(), AdmissionError>, ()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("tokens.txt");
    std::fs::write(&path, text).expect("write tokens");
    catch_unwind(AssertUnwindSafe(|| load(&path))).map_err(|_| ())
}

fn is_hash(line: &str) -> bool {
    line.len() == 64 && line.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Lines of every shape the parser meets: valid hashes, short and long
/// mixed-alphabet lines with multi-byte characters, and lines of exactly 64
/// bytes made of 1- and 3-byte characters.
fn line() -> impl Strategy<Value = String> {
    let alphabet = prop::sample::select(vec!['0', '9', 'a', 'f', 'F', 'g', 'é', '€', '😀', '-']);
    prop_oneof![
        "[0-9a-fA-F]{64}",
        prop::collection::vec(alphabet, 0..90).prop_map(|c| c.into_iter().collect::<String>()),
        (0usize..=21).prop_map(|n| format!("{}{}", "a".repeat(64 - 3 * n), "€".repeat(n))),
        (0usize..=21).prop_map(|n| format!("{}{}", "€".repeat(n), "a".repeat(64 - 3 * n))),
    ]
}

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(config())]

    /// Claim: for any file of lines drawn from a unicode alphabet, loading
    /// never panics, and answers `Ok` exactly when every non-blank line is a
    /// 64-hex-digit hash, else `TokensParse` naming the first bad line.
    /// Red when: a line of 64 bytes that splits a character panics the load.
    #[test]
    #[ignore = "RED(non-ascii-token-line-never-panics): a line splitting a multi-byte char panics"]
    fn a_tokens_file_is_loaded_or_refused_by_line_and_never_panics(
        lines in prop::collection::vec(line(), 1..4)
    ) {
        let first_bad = lines.iter().position(|l| !l.trim().is_empty() && !is_hash(l.trim()));
        let got = load_text(&lines.join("\n"));
        prop_assert!(got.is_ok(), "the load panicked on {lines:?}");
        let actual = match got {
            Ok(Ok(())) => None,
            Ok(Err(AdmissionError::TokensParse { line, .. })) => Some(line),
            other => return Err(TestCaseError::fail(format!("{other:?} in {lines:?}"))),
        };
        prop_assert_eq!(actual, first_bad.map(|i| i + 1), "{:?}", lines);
    }
}

/// Claim: the named input, `a` followed by 21 `€` (64 bytes, a character
/// boundary at every odd offset), is refused as `TokensParse` on line 1.
/// Regression pin for one defect: it panicked.
#[test]
#[ignore = "RED(non-ascii-token-line-never-panics): a 64-byte line with a multi-byte character \
            panics the parser at a character boundary"]
fn the_euro_line_is_refused_on_its_line() {
    let text = format!("a{}\n", "€".repeat(21));
    assert_eq!(text.trim().len(), 64, "the input is 64 bytes");
    match load_text(&text) {
        Ok(Err(AdmissionError::TokensParse { line, .. })) => assert_eq!(line, 1),
        other => panic!("assertion failed: expected TokensParse on line 1, got {other:?}"),
    }
}

/// Claim: a 64-byte line of sign-prefixed pairs (`+f`, which the radix
/// parser reads as a digit) is not a hash and is refused on its line.
/// Red when: the line is accepted as the hash `0f 0f ...`.
#[test]
#[ignore = "RED(signed-pairs-are-not-hex): the pair parser accepts a leading plus sign, so a line \
            of +f pairs loads as a hash"]
fn plus_sign_pairs_are_not_hex_digits() {
    let text = format!("{}\n", "+f".repeat(32));
    match load_text(&text) {
        Ok(Err(AdmissionError::TokensParse { line, .. })) => assert_eq!(line, 1),
        other => panic!("assertion failed: expected TokensParse on line 1, got {other:?}"),
    }
}

/// Claim (control): a file of valid hashes with blank lines loads, and a bad
/// line after them is named by its own number. Regression pin: green today.
#[test]
fn valid_hashes_load_and_a_later_bad_line_is_numbered() {
    let hash = "ab".repeat(32);
    assert!(matches!(
        load_text(&format!("{hash}\n\n{hash}\n")),
        Ok(Ok(()))
    ));
    match load_text(&format!("{hash}\n\nnot-a-hash\n")) {
        Ok(Err(AdmissionError::TokensParse { line, .. })) => assert_eq!(line, 3),
        other => panic!("assertion failed: expected TokensParse on line 3, got {other:?}"),
    }
}
