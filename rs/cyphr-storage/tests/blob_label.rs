//! A blob address is text in the push response and the guides, so it carries
//! its algorithm: `BLAKE3:<b64ut>`. A bare digest is refused, never guessed.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr_storage::blob::Blake3Hash;
use proptest::prelude::*;

/// The one place the label spelling lives.
const LABEL: &str = "BLAKE3";

fn labelled(bytes: &[u8]) -> String {
    format!("{LABEL}:{}", Base64UrlUnpadded::encode_string(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    /// Catches: `Display` printing bare hex. The text must be the label, a
    /// colon and 43 b64ut characters, and must round-trip through `FromStr`.
    #[test]
    #[ignore = "RED(labelled-blob-address): Display prints 64 bare hex digits"]
    fn a_blob_address_prints_labelled_and_round_trips(bytes in any::<[u8; 32]>()) {
        let hash = Blake3Hash::from_bytes(bytes);
        let text = hash.to_string();
        prop_assert_eq!(&text, &labelled(&bytes));
        prop_assert_eq!(text.len(), LABEL.len() + 1 + 43);
        prop_assert!(
            !(text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())),
            "bare hex form: {}", text
        );
        let back: Blake3Hash = text.parse().expect("the labelled form parses");
        prop_assert_eq!(back, hash);
    }
}

/// Catches: `FromStr` accepting a bare digest or any malformed labelled one.
/// The control (the labelled form parses) keeps a parser that refuses
/// everything from passing.
#[test]
#[ignore = "RED(labelled-blob-address): FromStr parses only bare hex and refuses the labelled form"]
fn a_blob_address_refuses_every_form_but_the_labelled_one() {
    let bytes = *blake3::hash(b"blob").as_bytes();
    let good = labelled(&bytes);
    assert_eq!(
        good.parse::<Blake3Hash>()
            .expect("the labelled form parses"),
        Blake3Hash::from_bytes(bytes)
    );

    let b64 = Base64UrlUnpadded::encode_string(&bytes);
    // Last character with its two spare bits set: same 32 bytes, non-canonical.
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = b64.chars().last().expect("tail");
    let idx = alphabet.find(last).expect("in alphabet");
    let swapped = alphabet.chars().nth(idx | 1).expect("alphabet char");
    let mut noncanonical = b64.clone();
    noncanonical.pop();
    noncanonical.push(swapped);
    assert_ne!(
        noncanonical, b64,
        "the fixture must differ from the canonical tail"
    );

    let cases: Vec<(&str, String)> = vec![
        ("bare hex", hex(&bytes)),
        ("bare b64ut", b64.clone()),
        ("wrong label", format!("SHA-256:{b64}")),
        ("lowercase label", format!("blake3:{b64}")),
        ("padded tail", format!("{LABEL}:{b64}=")),
        ("non-canonical tail", format!("{LABEL}:{noncanonical}")),
        ("31 bytes", labelled(&bytes[..31])),
        ("33 bytes", labelled(&[&bytes[..], &[0u8]].concat())),
        ("empty payload", format!("{LABEL}:")),
        ("no colon", format!("{LABEL}{b64}")),
    ];
    for (what, text) in &cases {
        assert!(
            text.parse::<Blake3Hash>().is_err(),
            "{what} must be refused: {text}"
        );
    }

    let err = hex(&bytes).parse::<Blake3Hash>().expect_err("bare hex");
    assert!(
        err.to_string().contains(&format!("{LABEL}:")),
        "the bare-hex error must show the labelled form: {err}"
    );
}
