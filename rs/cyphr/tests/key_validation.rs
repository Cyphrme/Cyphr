//! A public key is validated where it becomes a `Key`: the bytes must be a
//! key of the algorithm (right length, and for the ECDSA curves a point on
//! the curve).
//!
//! Ed25519 follows ZIP-215 (forge #16), as coz-rs 0.6 does: any 32 bytes
//! that decode as a point are a key, small-order and non-canonical
//! encodings included, and verification is cofactored. That is a
//! property of the algorithm's verification rule, not a hole: a key whose
//! private half nobody holds is still a key, and a signature under it is
//! valid exactly as ZIP-215 defines.
//!
//! Properties: for every supported algorithm a generated key is accepted
//! and one byte more or fewer is refused; for the ECDSA curves an
//! all-zero key and a right-length key off the curve are refused; and,
//! for Ed25519, every small-order point is accepted as a key and the
//! identity signature verifies under the identity point.

use coz::base64ct::{Base64UrlUnpadded, Encoding};
use cyphr::Key;
use cyphr::parsed_coz::verify_signed;
use proptest::prelude::*;

const ALGS: [&str; 4] = ["ES256", "ES384", "ES512", "Ed25519"];

fn generated(alg: &str) -> Vec<u8> {
    coz::Alg::from_str(alg)
        .expect("a supported algorithm")
        .generate_keypair()
        .pub_bytes
}

/// Catches: `Key::from_pub_key` that only hashes the bytes. Accepts first,
/// so the refusals cannot pass because every key is refused.
#[test]
fn a_generated_key_is_accepted_and_its_malformed_variants_are_refused() {
    for alg in ALGS {
        let bytes = generated(alg);
        let key = Key::from_pub_key(alg, bytes.clone()).expect("a generated key is accepted");
        assert_eq!(
            key.tmb().as_bytes(),
            coz::compute_thumbprint_for_alg(alg, &bytes)
                .expect("tmb")
                .as_bytes()
        );
        let mut longer = bytes.clone();
        longer.push(0x5a);
        let shorter = bytes[..bytes.len() - 1].to_vec();
        let mut malformed = vec![("one byte more", longer), ("one byte fewer", shorter)];
        // All-zero is a point under ZIP-215 (y = 0), so only the ECDSA
        // curves refuse it.
        if alg != "Ed25519" {
            malformed.push(("all zero", vec![0u8; bytes.len()]));
        }
        for (what, bad) in malformed {
            assert!(
                Key::from_pub_key(alg, bad).is_err(),
                "{alg}: a key of {what} was accepted"
            );
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Catches: a curve key accepted though it is not a point on the curve.
    #[test]
    fn a_right_length_key_off_the_curve_is_refused(
        alg in prop::sample::select(vec!["ES256", "ES384", "ES512"]),
        at in any::<prop::sample::Index>(),
        flip in 1u8..=255,
    ) {
        let mut bytes = generated(alg);
        let i = at.index(bytes.len());
        bytes[i] ^= flip;
        prop_assert!(
            Key::from_pub_key(alg, bytes).is_err(),
            "{alg}: a key that is not on the curve was accepted"
        );
    }
}

/// The eight small-order points of Edwards25519 in canonical encoding.
fn small_order_points() -> Vec<Vec<u8>> {
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    };
    [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ]
    .iter()
    .map(|h| hex(h))
    .collect()
}

/// Catches: a regression to refusing small-order Ed25519 keys (forge #16:
/// ZIP-215 accepts them). Every small-order point is a key, and the
/// identity point with R = identity, S = 0 verifies a message under it,
/// as ZIP-215's cofactored check defines.
#[test]
fn a_small_order_ed25519_key_is_accepted_and_the_identity_signature_verifies() {
    for point in small_order_points() {
        Key::from_pub_key("Ed25519", point.clone()).unwrap_or_else(|e| {
            panic!(
                "small-order key {} refused: {e}",
                Base64UrlUnpadded::encode_string(&point)
            )
        });
    }
    let identity = Key::from_pub_key("Ed25519", small_order_points().remove(0)).expect("identity");
    let tmb = identity.tmb().to_b64();
    let pay =
        format!(r#"{{"alg":"Ed25519","now":1,"tmb":"{tmb}","typ":"cyphr.me/cyphr/key/create"}}"#);
    let _czd = verify_signed(pay.as_bytes(), &identity_sig(), &identity)
        .expect("ZIP-215: the identity signature verifies under the identity key");
}

/// R = identity point, S = 0.
fn identity_sig() -> Vec<u8> {
    let mut sig = vec![0u8; 64];
    sig[0] = 1;
    sig
}
