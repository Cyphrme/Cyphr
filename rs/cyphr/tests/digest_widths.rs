//! Digest-width rule (SPEC 2.2.1): a digest whose length is not its
//! algorithm's output size is refused at construction, and the refusal is
//! the typed `DigestLengthMismatch`, never a panic or a different error. The
//! rule is stated once per entry point that accepts untrusted digest bytes:
//! `TaggedDigest`, `Nonce`, `MultihashDigest` and `PrincipalGenesis`.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::MultihashDigest;
use cyphr::error::Error;
use cyphr::nonce::Nonce;
use cyphr::state::{HASH_ALGS, HashAlg, PrincipalGenesis, TaggedDigest};
use proptest::prelude::*;

fn alg() -> impl Strategy<Value = HashAlg> {
    prop::sample::select(HASH_ALGS.to_vec())
}

/// Every width the rule could mismatch on, up to and past the widest digest.
const WIDTHS: std::ops::RangeInclusive<usize> = 0..=64;

fn width(alg: HashAlg) -> usize {
    TaggedDigest::expected_len(alg)
}

proptest! {
    /// A labelled digest parses exactly when its decoded length is its
    /// algorithm's width; every other length is `DigestLengthMismatch`
    /// naming the expected and actual widths. Fails if the width check is
    /// skipped, or reports another variant.
    #[test]
    fn tagged_digest_accepts_only_the_algorithms_width(alg in alg(), len in WIDTHS) {
        let text = format!("{alg}:{}", Base64UrlUnpadded::encode_string(&vec![0xAB; len]));
        let parsed = text.parse::<TaggedDigest>();
        if len == width(alg) {
            prop_assert_eq!(parsed.expect("right width").as_bytes().len(), len);
        } else {
            prop_assert!(
                matches!(
                    parsed,
                    Err(Error::DigestLengthMismatch { alg: a, expected, actual })
                        if a == alg && expected == width(alg) && actual == len
                ),
                "{text}"
            );
        }
    }

    /// Without a `:` there is no label, and the text is malformed whatever
    /// else it holds. Fails if the separator check is dropped or reordered
    /// behind algorithm lookup.
    #[test]
    fn tagged_digest_without_separator_is_malformed(s in "[^:]*") {
        prop_assert!(matches!(s.parse::<TaggedDigest>(), Err(Error::MalformedDigest(_))));
    }

    /// A label naming no supported algorithm is `UnsupportedAlgorithm`, even
    /// over a well-formed digest. Fails if an unknown label is read as a
    /// known one or reports a width error.
    #[test]
    fn tagged_digest_unknown_label_is_unsupported(label in "[A-Za-z0-9-]{0,10}") {
        prop_assume!(!HASH_ALGS.iter().any(|a| a.to_string() == label));
        let text = format!("{label}:{}", Base64UrlUnpadded::encode_string(&[0u8; 32]));
        prop_assert!(matches!(
            text.parse::<TaggedDigest>(),
            Err(Error::UnsupportedAlgorithm(_))
        ));
    }

    /// A bare nonce is read under the signer's algorithm and a labelled one
    /// under its own, so a nonce parses exactly when its length is the width
    /// of the algorithm that governs it, and one value is one nonce whatever
    /// its label. Fails if the bare form skips the length check, if the label
    /// is ignored, or if a label of another algorithm is rejected.
    #[test]
    fn nonce_width_follows_the_governing_algorithm(
        signer in alg(), label in alg(), len in WIDTHS,
    ) {
        let b64 = Base64UrlUnpadded::encode_string(&vec![0xCD; len]);
        let bare = Nonce::parse(&b64, signer);
        prop_assert_eq!(bare.is_ok(), len == width(signer), "bare {} under {}", len, signer);
        let labelled = Nonce::parse(&format!("{label}:{b64}"), signer);
        prop_assert_eq!(labelled.is_ok(), len == width(label), "labelled {}:{}", label, len);
        if let (Ok(a), Ok(b)) = (bare, labelled) {
            prop_assert_eq!(a, b);
        }
    }

    /// A multihash and a genesis digest refuse any variant of the wrong
    /// width with `DigestLengthMismatch`, and read a right-width one under the
    /// algorithm they were given, so a 64-byte genesis is SHA-512 and is
    /// never mistaken for another algorithm. Fails if the width check is
    /// skipped in either constructor.
    #[test]
    fn multihash_and_genesis_refuse_a_wrong_width(alg in alg(), len in WIDTHS) {
        let bytes = vec![0xEF; len];
        let multi = MultihashDigest::new([(alg, bytes.clone().into_boxed_slice())].into());
        let genesis = PrincipalGenesis::from_digest(alg, bytes);
        if len == width(alg) {
            prop_assert!(multi.is_ok());
            let pg = genesis.expect("right width");
            prop_assert!(pg.to_string().starts_with(&format!("{alg}:")), "{pg}");
        } else {
            let mismatch = |e: Error| matches!(
                e,
                Error::DigestLengthMismatch { alg: a, expected, actual }
                    if a == alg && expected == width(alg) && actual == len
            );
            prop_assert!(mismatch(multi.expect_err("wrong width")));
            prop_assert!(mismatch(genesis.expect_err("wrong width")));
        }
    }
}
