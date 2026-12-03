//! A public key is validated where it becomes a `Key`: the bytes must be a
//! key of the algorithm (right length, a point on the curve, not a
//! small-order point), so a signature no private key made can never
//! verify.
//!
//! Properties: for every supported algorithm a generated key is accepted
//! and malformed variants of its bytes (one byte more, one byte fewer, all
//! zero) are refused; an ES256/ES384/ES512 key of the right length that is
//! not on the curve is refused; and, end to end, no small-order Ed25519
//! point lets an arbitrary message with an arbitrary signature verify.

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
#[ignore = "RED(public-key-validation): from_pub_key hashes any bytes and returns Ok for malformed \
            keys"]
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
        let zeroed = vec![0u8; bytes.len()];
        for (what, bad) in [
            ("one byte more", longer),
            ("one byte fewer", shorter),
            ("all zero", zeroed),
        ] {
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
    #[ignore = "RED(public-key-validation): from_pub_key accepts right-length bytes that are not a curve point"]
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

/// Catches: a small-order Ed25519 key as a principal's key, under which a
/// signature no private key made verifies. The identity key with
/// R = identity, S = 0 verifies every message today; the other small-order
/// points are tried over many messages, since which verify depends on the
/// message hash. A construction refusal satisfies the property.
#[test]
#[ignore = "RED(forged-signature-verifies): the Ed25519 identity key verifies an arbitrary message \
            under an arbitrary signature"]
fn a_signature_no_key_made_does_not_verify_under_a_small_order_key() {
    let mut forged = 0;
    for point in small_order_points() {
        let Ok(key) = Key::from_pub_key("Ed25519", point.clone()) else {
            continue;
        };
        let tmb = key.tmb().to_b64();
        for now in 0..64_i64 {
            let pay = format!(
                r#"{{"alg":"Ed25519","now":{now},"tmb":"{tmb}","typ":"cyphr.me/cyphr/key/create"}}"#
            );
            for sig in [identity_sig(), point_sig(&point)] {
                if verify_signed(pay.as_bytes(), &sig, &key).is_ok() {
                    forged += 1;
                }
            }
        }
        assert_eq!(
            forged,
            0,
            "a signature no key made verified under small-order key {}",
            Base64UrlUnpadded::encode_string(&point)
        );
    }
}

/// R = identity point, S = 0.
fn identity_sig() -> Vec<u8> {
    let mut sig = vec![0u8; 64];
    sig[0] = 1;
    sig
}

/// R = the point itself, S = 0.
fn point_sig(point: &[u8]) -> Vec<u8> {
    let mut sig = vec![0u8; 64];
    sig[..32].copy_from_slice(point);
    sig
}
