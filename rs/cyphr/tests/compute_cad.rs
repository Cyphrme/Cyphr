//! `parsed_coz::compute_cad`: the one canonical hash of a pay.
//!
//! `compute_czd` needs a signature, so a caller that wants only the `cad`
//! (a pay it is about to sign, or one it checks a `cad` against) has no
//! core function to call and rebuilds the canonical hash by hand. The
//! owner is `compute_cad`, beside `compute_czd` and called by it.
//!
//! - `czd_is_built_from_the_cad_and_the_signature`: `compute_czd` is exactly the czd of
//!   `compute_cad` and the signature.
//! - `the_cad_ignores_whitespace`: it is canonical. Key order is NOT ignored: `coz` canonicalizes
//!   by stripping whitespace and keeping the pay's field order (a signature covers that order), so
//!   the frame's "invariant under key reordering" does not hold of the primitive `compute_czd`
//!   wraps, and `compute_cad` must not diverge from it.
//! - `the_cad_is_the_one_signing_computes`: it equals the `cad` that `coz::sign_json` returns.
//! - `an_unknown_alg_has_no_cad`: `None`, as `compute_czd`.
//!
//! Red at the commit these were written on: `compute_cad` does not exist.

use cyphr::parsed_coz::{compute_cad, compute_czd};
use proptest::prelude::*;

const ALGS: [&str; 2] = ["Ed25519", "ES256"];

/// Distinct field names with simple values: a pay, as ordered pairs.
fn fields() -> impl Strategy<Value = Vec<(String, String)>> {
    prop::collection::btree_map("[a-z]{1,6}", "[A-Za-z0-9]{0,8}", 1..6)
        .prop_map(|m| m.into_iter().collect())
}

/// The pairs as a JSON object, in the order given, `pad` spaces around
/// every token.
fn render(pairs: &[(String, String)], pad: usize) -> Vec<u8> {
    let sp = " ".repeat(pad);
    let body: Vec<String> = pairs
        .iter()
        .map(|(k, v)| format!("{sp}\"{k}\"{sp}:{sp}\"{v}\"{sp}"))
        .collect();
    format!("{sp}{{{}}}{sp}", body.join(",")).into_bytes()
}

proptest! {
    /// `compute_czd` is the czd of the cad and the signature, for any pay
    /// and any signature bytes: the czd step reads no pay but through the
    /// cad.
    #[test]
    fn czd_is_built_from_the_cad_and_the_signature(
        pairs in fields(),
        sig in prop::collection::vec(any::<u8>(), 64),
        alg in prop::sample::select(ALGS.to_vec()),
    ) {
        let pay = render(&pairs, 0);
        let cad = compute_cad(&pay, alg).expect("known alg has a cad");
        prop_assert_eq!(
            compute_czd(&pay, &sig, alg),
            coz::czd_for_alg(&cad, &sig, alg)
        );
    }

    /// Spacing the tokens does not change the cad.
    #[test]
    fn the_cad_ignores_whitespace(
        pairs in fields(),
        pad in 1usize..4,
        alg in prop::sample::select(ALGS.to_vec()),
    ) {
        prop_assert_eq!(
            compute_cad(&render(&pairs, 0), alg),
            compute_cad(&render(&pairs, pad), alg)
        );
    }

    /// Other pays have other cads: a cad that ignored the pay would pass
    /// the properties above.
    #[test]
    fn a_different_pay_has_a_different_cad(
        pairs in fields(),
        extra in "[A-Z]{1,6}",
    ) {
        let mut other = pairs.clone();
        other.push((extra, "x".to_string()));
        prop_assert_ne!(
            compute_cad(&render(&pairs, 0), "Ed25519"),
            compute_cad(&render(&other, 0), "Ed25519")
        );
    }
}

/// The cad `compute_cad` gives is the one signing returns, so a pay's
/// signer and its verifier agree on it.
#[test]
fn the_cad_is_the_one_signing_computes() {
    for alg in [coz::Alg::Ed25519, coz::Alg::ES256] {
        let k = alg.generate_keypair();
        let pay = br#"{"alg":"x","now":1,"tmb":"y"}"#;
        let (sig, cad) =
            coz::sign_json(pay, alg.name(), &k.prv_bytes, &k.pub_bytes).expect("sign");
        assert_eq!(compute_cad(pay, alg.name()), Some(cad.clone()));
        assert_eq!(
            compute_czd(pay, &sig, alg.name()),
            coz::czd_for_alg(&cad, &sig, alg.name())
        );
    }
}

#[test]
fn an_unknown_alg_has_no_cad() {
    for alg in ["", "nope", "ed25519", "RS256"] {
        assert_eq!(compute_cad(br#"{"a":"b"}"#, alg), None, "alg {alg:?}");
    }
}
